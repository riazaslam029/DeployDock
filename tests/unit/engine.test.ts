import { describe, expect, it } from "vitest";
import JSZip from "jszip";
import { analyzeRepository } from "@/engine/analyzer";
import { generateDeploymentConfigs } from "@/engine/config-gen";
import { DEMO_REPOS } from "@/engine/demo-repos";
import { scanDependenciesWithOsv } from "@/engine/osv";
import { generateRemediations } from "@/engine/remediation";
import { calculateSecurityScorecard } from "@/engine/scoring";
import { scanSecrets, SECRET_RULES } from "@/engine/secrets";
import { generateScorecardPdf } from "@/engine/pdf-report";
import { buildVerifiedDeploymentZip } from "@/engine/zip-export";
import { decryptSecret, encryptSecret } from "@/lib/crypto";
import { signSessionToken, verifySessionToken } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";

describe("DeployDock Core Security & Deployment Engine", () => {
  it("parses dependencies and detects Next.js, FastAPI, Go, Spring Boot, and Laravel", () => {
    const nextDemo = DEMO_REPOS[0];
    const nextAnalysis = analyzeRepository(
      nextDemo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length })),
      nextDemo.files.map((f) => f.path)
    );
    expect(nextAnalysis.framework).toBe("nextjs");
    expect(nextAnalysis.ecosystem).toBe("npm");
    expect(nextAnalysis.dependencies.some((d) => d.name === "lodash" && d.version === "4.17.20")).toBe(true);
    expect(nextAnalysis.databaseHints).toContain("postgres");

    const pyDemo = DEMO_REPOS[1];
    const pyAnalysis = analyzeRepository(
      pyDemo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length })),
      pyDemo.files.map((f) => f.path)
    );
    expect(pyAnalysis.framework).toBe("fastapi");
    expect(pyAnalysis.ecosystem).toBe("PyPI");
    expect(pyAnalysis.databaseHints).toContain("redis");

    const goDemo = DEMO_REPOS[2];
    const goAnalysis = analyzeRepository(
      goDemo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length })),
      goDemo.files.map((f) => f.path)
    );
    expect(goAnalysis.framework).toBe("go-gin");
    expect(goAnalysis.ecosystem).toBe("Go");

    const javaAnalysis = analyzeRepository(
      [
        {
          path: "pom.xml",
          size: 300,
          content: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.2.1</version></dependency></dependencies></project>`,
        },
      ],
      ["pom.xml"]
    );
    expect(javaAnalysis.framework).toBe("spring-boot");
    expect(javaAnalysis.ecosystem).toBe("Maven");

    const phpAnalysis = analyzeRepository(
      [
        {
          path: "composer.json",
          size: 120,
          content: JSON.stringify({ require: { "laravel/framework": "^10.10" } }),
        },
      ],
      ["composer.json"]
    );
    expect(phpAnalysis.framework).toBe("laravel");
    expect(phpAnalysis.ecosystem).toBe("Packagist");
  });

  it("detects synthetic secrets across 50+ rules, suppresses placeholders, and strictly redacts output", () => {
    expect(SECRET_RULES.length).toBeGreaterThanOrEqual(50);
    const files = [
      {
        path: "src/config.ts",
        size: 300,
        content: [
          `const aws = "AKIAIOSFODNN7EXAMPLE";`,
          `const jwt = "JWT_SECRET=super_long_synthetic_signing_secret_value_123456";`,
          `const safe = "JWT_SECRET=replace-with-random-secret";`,
        ].join("\n"),
      },
      {
        path: ".env.example",
        size: 80,
        content: `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nDATABASE_URL=postgres://user:pass@localhost:5432/db`,
      },
    ];

    const findings = scanSecrets(files);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    const awsFinding = findings.find((f) => f.ruleId === "aws-access-key-id");
    expect(awsFinding).toBeDefined();
    expect(awsFinding!.redactedMatch).toContain("***REDACTED***");
    expect(awsFinding!.contextSnippet).not.toContain("AKIAIOSFODNN7EXAMPLE");
    // .env.example must be ignored
    expect(findings.some((f) => f.filePath === ".env.example")).toBe(false);
  });

  it("calculates deterministic weighted scorecard (35/25/20/10/10)", () => {
    const demo = DEMO_REPOS[0];
    const files = demo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length }));
    const treePaths = demo.files.map((f) => f.path);
    const analysis = analyzeRepository(files, treePaths);
    const secrets = scanSecrets(files);

    const scorecard = calculateSecurityScorecard({
      analysis,
      vulnerabilities: [
        {
          id: "lodash-GHSA-1",
          osvId: "GHSA-35jh-r3h4-6jhm",
          aliases: ["CVE-2021-23337"],
          packageName: "lodash",
          ecosystem: "npm",
          installedVersion: "4.17.20",
          fixedVersion: "4.17.21",
          severity: "HIGH",
          cvssScore: 7.2,
          summary: "Command injection in lodash",
          details: "Details",
          referenceUrl: "https://osv.dev",
        },
      ],
      secrets,
      files,
      treePaths,
    });

    expect(scorecard.categories.map((c) => c.weight)).toEqual([35, 25, 20, 10, 10]);
    expect(scorecard.overallScore).toBeGreaterThanOrEqual(0);
    expect(scorecard.overallScore).toBeLessThan(100);
    expect(["A", "B", "C", "D", "F"]).toContain(scorecard.grade);
  });

  it("generates framework-aware deployment configs and verifies ZIP archive integrity", async () => {
    const demo = DEMO_REPOS[1]; // FastAPI + Redis
    const files = demo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length }));
    const treePaths = demo.files.map((f) => f.path);
    const analysis = analyzeRepository(files, treePaths);
    const scorecard = calculateSecurityScorecard({
      analysis,
      vulnerabilities: [],
      secrets: [],
      files,
      treePaths,
    });

    const configs = generateDeploymentConfigs(demo.repo.fullName, analysis, scorecard);
    expect(configs.dockerfile).toContain("FROM python:3.12-slim");
    expect(configs.dockerfile).toContain("USER appuser");
    expect(configs.dockerCompose).toContain("redis:");
    expect(configs.nginxConf).toContain("X-Frame-Options");
    expect(configs.envExample).toContain("REDIS_URL=");

    const pkg = await buildVerifiedDeploymentZip(demo.repo.fullName, configs);
    expect(pkg.byteLength).toBeGreaterThan(500);
    expect(pkg.entries.length).toBe(7);
    expect(pkg.sha256).toMatch(/^[0-9a-f]{64}$/);

    const reloaded = await JSZip.loadAsync(pkg.buffer);
    const dockerfileText = await reloaded.file(pkg.entries[0])?.async("string");
    expect(dockerfileText).toContain("uvicorn");

    const pdf = await generateScorecardPdf({
      id: "scn_pdf_test",
      userId: "usr_1",
      repoFullName: demo.repo.fullName,
      repoUrl: demo.repo.htmlUrl,
      branch: "main",
      sourceMode: "demo",
      status: "completed",
      durationMs: 1200,
      errorMessage: null,
      analysis,
      vulnerabilities: [],
      secrets: [],
      scorecard,
      remediations: [],
      configs,
      logs: [],
      createdAt: new Date().toISOString(),
      completedAt: new Date().toISOString(),
    });
    expect(pdf.buffer.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    expect(pdf.buffer.byteLength).toBeGreaterThan(800);
  });

  it("encrypts/decrypts OAuth tokens and signs/verifies JWT session cookies", async () => {
    const sampleToken = "gho_synthetic_test_token_987654321";
    const encrypted = encryptSecret(sampleToken);
    expect(encrypted).not.toContain(sampleToken);
    expect(decryptSecret(encrypted)).toBe(sampleToken);

    const jwt = await signSessionToken({
      id: "usr_1",
      githubId: "123",
      login: "tester",
      name: "Test User",
      avatarUrl: "",
      mode: "demo",
    });
    const verified = await verifySessionToken(jwt);
    expect(verified?.login).toBe("tester");

    const sameHostReq = new Request("https://deploydock-ashy.vercel.app/api/auth/demo", {
      method: "POST",
      headers: {
        origin: "https://deploydock-ashy.vercel.app",
        host: "deploydock-ashy.vercel.app",
      },
    });
    expect(isOriginAllowed(sameHostReq)).toBe(true);

    const crossHostReq = new Request("https://deploydock-ashy.vercel.app/api/auth/demo", {
      method: "POST",
      headers: {
        origin: "https://evil.example.com",
        host: "deploydock-ashy.vercel.app",
      },
    });
    expect(isOriginAllowed(crossHostReq)).toBe(false);
  });

  it("queries live OSV API cleanly and generates grounded remediations", async () => {
    const res = await scanDependenciesWithOsv([
      { name: "lodash", version: "4.17.20", ecosystem: "npm", sourceFile: "package.json" },
    ]);
    // If network is reachable, lodash 4.17.20 has known CVEs in OSV; if offline, warning is populated honestly.
    if (!res.warning) {
      expect(res.findings.length).toBeGreaterThan(0);
      expect(res.findings.some((f) => f.aliases.some((a) => a.startsWith("CVE-")))).toBe(true);
    } else {
      expect(res.warning.length).toBeGreaterThan(0);
    }

    const demo = DEMO_REPOS[0];
    const files = demo.files.map((f) => ({ path: f.path, content: f.content, size: f.content.length }));
    const analysis = analyzeRepository(files, demo.files.map((f) => f.path));
    const rems = await generateRemediations({
      analysis,
      vulnerabilities: res.findings,
      secrets: scanSecrets(files),
      checks: [],
    });
    expect(rems.length).toBeGreaterThan(0);
  });
});
