import type {
  CategoryScore,
  ConfigCheckItem,
  RepoAnalysis,
  SecretFinding,
  SecurityScorecard,
  Severity,
  VulnerabilityFinding,
} from "@/lib/types";
import type { RepoFileContent } from "./github";

function gradeFromScore(score: number): SecurityScorecard["grade"] {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function calculateSecurityScorecard(params: {
  analysis: RepoAnalysis;
  vulnerabilities: VulnerabilityFinding[];
  secrets: SecretFinding[];
  files: RepoFileContent[];
  treePaths: string[];
}): SecurityScorecard {
  const { analysis, vulnerabilities, secrets, files, treePaths } = params;

  // 1. Dependencies (35%)
  const vulnCounts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  let depScore = 100;
  const depDeductions: string[] = [];

  for (const v of vulnerabilities) {
    vulnCounts[v.severity] += 1;
  }

  if (vulnCounts.CRITICAL > 0) {
    const pts = vulnCounts.CRITICAL * 25;
    depScore -= pts;
    depDeductions.push(`${vulnCounts.CRITICAL} critical vulnerability(ies) (-${pts})`);
  }
  if (vulnCounts.HIGH > 0) {
    const pts = vulnCounts.HIGH * 14;
    depScore -= pts;
    depDeductions.push(`${vulnCounts.HIGH} high vulnerability(ies) (-${pts})`);
  }
  if (vulnCounts.MEDIUM > 0) {
    const pts = vulnCounts.MEDIUM * 7;
    depScore -= pts;
    depDeductions.push(`${vulnCounts.MEDIUM} medium vulnerability(ies) (-${pts})`);
  }
  if (vulnCounts.LOW > 0) {
    const pts = vulnCounts.LOW * 2;
    depScore -= pts;
    depDeductions.push(`${vulnCounts.LOW} low vulnerability(ies) (-${pts})`);
  }
  if (vulnCounts.UNKNOWN > 0) {
    const pts = vulnCounts.UNKNOWN * 4;
    depScore -= pts;
    depDeductions.push(`${vulnCounts.UNKNOWN} unrated advisory(ies) (-${pts})`);
  }
  if (analysis.dependencies.length === 0) {
    depScore = 70;
    depDeductions.push("No parseable dependency manifest found (baseline 70/100)");
  }
  depScore = Math.max(0, Math.min(100, depScore));

  // 2. Secrets (25%)
  let secScore = 100;
  const secDeductions: string[] = [];
  let highConfidenceSecrets = 0;

  for (const s of secrets) {
    if (s.confidence === "HIGH") highConfidenceSecrets += 1;
    const penalty = s.severity === "CRITICAL" ? 45 : s.severity === "HIGH" ? 30 : 15;
    secScore -= penalty;
    secDeductions.push(`${s.category} in ${s.filePath}:${s.lineNumber} (-${penalty})`);
  }
  secScore = Math.max(0, Math.min(100, secScore));

  // 3. Configuration (20%)
  const lowerPaths = treePaths.map((p) => p.toLowerCase());
  const hasCommittedDotEnv = lowerPaths.some((p) => {
    const base = p.split("/").pop() || "";
    return base === ".env" || base === ".env.production" || base === ".env.local";
  });

  const checks: ConfigCheckItem[] = [
    {
      id: "cfg-gitignore",
      category: "configuration",
      label: ".gitignore present",
      passed: analysis.hasGitignore,
      pointsEarned: analysis.hasGitignore ? 25 : 0,
      maxPoints: 25,
      detail: analysis.hasGitignore
        ? "Repository includes .gitignore to prevent untracked build/secret leaks."
        : "Missing .gitignore — increases risk of committing secrets or build artifacts.",
    },
    {
      id: "cfg-env-example",
      category: "configuration",
      label: ".env.example template",
      passed: analysis.hasEnvExample,
      pointsEarned: analysis.hasEnvExample ? 25 : 0,
      maxPoints: 25,
      detail: analysis.hasEnvExample
        ? "Environment variable contract documented in .env.example."
        : "Missing .env.example template for safe onboarding.",
    },
    {
      id: "cfg-no-env-file",
      category: "configuration",
      label: "No committed .env files",
      passed: !hasCommittedDotEnv,
      pointsEarned: !hasCommittedDotEnv ? 30 : 0,
      maxPoints: 30,
      detail: !hasCommittedDotEnv
        ? "No raw .env files detected in repository tree."
        : "Committed .env file found in repository — remove from Git and rotate secrets.",
    },
    {
      id: "cfg-ci",
      category: "configuration",
      label: "CI workflow configured",
      passed: analysis.hasCiWorkflow,
      pointsEarned: analysis.hasCiWorkflow ? 20 : 0,
      maxPoints: 20,
      detail: analysis.hasCiWorkflow
        ? "Automated CI workflow detected under .github/workflows/."
        : "No GitHub Actions CI workflow found.",
    },
  ];

  const cfgScore = checks
    .filter((c) => c.category === "configuration")
    .reduce((acc, c) => acc + c.pointsEarned, 0);
  const cfgDeductions = checks
    .filter((c) => c.category === "configuration" && !c.passed)
    .map((c) => `${c.label} missing (-${c.maxPoints})`);

  // 4. Docker (10%)
  const dockerfile = files.find((f) => f.path.toLowerCase().split("/").pop() === "dockerfile");
  const hasDockerignore = lowerPaths.some((p) => p.split("/").pop() === ".dockerignore");
  let dockerScore = 0;
  const dockerDeductions: string[] = [];

  if (!dockerfile) {
    dockerScore = 40;
    dockerDeductions.push("No Dockerfile in repository (baseline 40/100; generated in Studio)");
    checks.push({
      id: "docker-present",
      category: "docker",
      label: "Dockerfile readiness",
      passed: false,
      pointsEarned: 40,
      maxPoints: 100,
      detail: "No existing Dockerfile detected. Use Deployment Studio to add a hardened multi-stage Dockerfile.",
    });
  } else {
    const content = dockerfile.content;
    const hasNonRoot = /^\s*USER\s+(?!root\b)\S+/im.test(content);
    const hasMultiStage = (content.match(/^\s*FROM\s+/gim) || []).length > 1 || /\bAS\s+\w+/i.test(content);
    const usesLatest = /^\s*FROM\s+[^\s:]+:latest\b/im.test(content) || /^\s*FROM\s+[^\s:]+\s*$/im.test(content);

    const dockerChecks: ConfigCheckItem[] = [
      {
        id: "docker-nonroot",
        category: "docker",
        label: "Non-root container USER",
        passed: hasNonRoot,
        pointsEarned: hasNonRoot ? 35 : 0,
        maxPoints: 35,
        detail: hasNonRoot
          ? "Dockerfile drops privileges using a non-root USER."
          : "Dockerfile runs as root — add a non-root USER instruction.",
      },
      {
        id: "docker-multistage",
        category: "docker",
        label: "Multi-stage build",
        passed: hasMultiStage,
        pointsEarned: hasMultiStage ? 25 : 0,
        maxPoints: 25,
        detail: hasMultiStage
          ? "Multi-stage Dockerfile reduces final image attack surface."
          : "Single-stage Dockerfile increases image size and build-tool exposure.",
      },
      {
        id: "docker-pinned",
        category: "docker",
        label: "Pinned base image tag",
        passed: !usesLatest,
        pointsEarned: !usesLatest ? 20 : 0,
        maxPoints: 20,
        detail: !usesLatest
          ? "Base image uses an explicit version tag."
          : "Dockerfile uses unpinned or :latest base image tag.",
      },
      {
        id: "docker-ignore",
        category: "docker",
        label: ".dockerignore configured",
        passed: hasDockerignore,
        pointsEarned: hasDockerignore ? 20 : 0,
        maxPoints: 20,
        detail: hasDockerignore
          ? ".dockerignore prevents secrets and caches from entering build context."
          : "Missing .dockerignore — .env or node_modules may leak into Docker context.",
      },
    ];
    checks.push(...dockerChecks);
    dockerScore = dockerChecks.reduce((acc, c) => acc + c.pointsEarned, 0);
    for (const c of dockerChecks) {
      if (!c.passed) dockerDeductions.push(`${c.label} missing (-${c.maxPoints})`);
    }
  }

  // 5. Best Practices (10%)
  const hasReadme = lowerPaths.some((p) => p === "readme.md" || p.endsWith("/readme.md"));
  const bpChecks: ConfigCheckItem[] = [
    {
      id: "bp-lockfile",
      category: "best-practices",
      label: "Dependency lockfile committed",
      passed: analysis.hasLockfile,
      pointsEarned: analysis.hasLockfile ? 35 : 0,
      maxPoints: 35,
      detail: analysis.hasLockfile
        ? "Lockfile ensures deterministic, reproducible dependency resolution."
        : "No lockfile detected — builds may drift or pull compromised transitive versions.",
    },
    {
      id: "bp-tests",
      category: "best-practices",
      label: "Automated test suite present",
      passed: analysis.hasTests,
      pointsEarned: analysis.hasTests ? 35 : 0,
      maxPoints: 35,
      detail: analysis.hasTests
        ? "Test files detected in repository."
        : "No test files detected in repository structure.",
    },
    {
      id: "bp-readme",
      category: "best-practices",
      label: "Repository documentation (README)",
      passed: hasReadme,
      pointsEarned: hasReadme ? 30 : 0,
      maxPoints: 30,
      detail: hasReadme ? "README.md found." : "Missing README.md documentation.",
    },
  ];
  checks.push(...bpChecks);
  const bpScore = bpChecks.reduce((acc, c) => acc + c.pointsEarned, 0);
  const bpDeductions = bpChecks
    .filter((c) => !c.passed)
    .map((c) => `${c.label} missing (-${c.maxPoints})`);

  const categories: CategoryScore[] = [
    {
      key: "dependencies",
      label: "Dependencies",
      weight: 35,
      score: depScore,
      weightedContribution: Number(((depScore * 35) / 100).toFixed(1)),
      deductions: depDeductions,
    },
    {
      key: "secrets",
      label: "Secrets Hygiene",
      weight: 25,
      score: secScore,
      weightedContribution: Number(((secScore * 25) / 100).toFixed(1)),
      deductions: secDeductions,
    },
    {
      key: "configuration",
      label: "Configuration",
      weight: 20,
      score: cfgScore,
      weightedContribution: Number(((cfgScore * 20) / 100).toFixed(1)),
      deductions: cfgDeductions,
    },
    {
      key: "docker",
      label: "Docker Hardening",
      weight: 10,
      score: dockerScore,
      weightedContribution: Number(((dockerScore * 10) / 100).toFixed(1)),
      deductions: dockerDeductions,
    },
    {
      key: "bestPractices",
      label: "Best Practices",
      weight: 10,
      score: bpScore,
      weightedContribution: Number(((bpScore * 10) / 100).toFixed(1)),
      deductions: bpDeductions,
    },
  ];

  const overallScore = Math.round(
    categories.reduce((sum, cat) => sum + (cat.score * cat.weight) / 100, 0)
  );

  return {
    overallScore,
    grade: gradeFromScore(overallScore),
    categories,
    checks,
    methodologySummary:
      "Weighted deterministic scoring: Dependencies (35%) + Secrets Hygiene (25%) + Configuration (20%) + Docker Hardening (10%) + Best Practices (10%).",
    vulnerabilityCounts: vulnCounts,
    secretCounts: {
      total: secrets.length,
      highConfidence: highConfidenceSecrets,
    },
  };
}
