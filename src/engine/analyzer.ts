import type { Ecosystem, FrameworkId, ParsedDependency, RepoAnalysis } from "@/lib/types";
import type { RepoFileContent } from "./github";

function cleanVersion(raw: string): string {
  const trimmed = raw.trim().replace(/^["']|["']$/g, "");
  if (!trimmed || trimmed === "*" || trimmed === "latest" || trimmed.startsWith("workspace:") || trimmed.startsWith("file:")) {
    return "";
  }
  // Extract first semantic/numeric version token e.g. "^14.0.4" -> "14.0.4", ">=2.28.1,<3" -> "2.28.1"
  const match = trimmed.match(/v?(\d+(?:\.\d+){0,3}(?:-[A-Za-z0-9.]+)?)/);
  return match ? match[1] : "";
}

function parsePackageJson(file: RepoFileContent): {
  deps: ParsedDependency[];
  scripts: Record<string, string>;
  enginesNode?: string;
} {
  try {
    const pkg = JSON.parse(file.content) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      scripts?: Record<string, string>;
      engines?: { node?: string };
    };
    const deps: ParsedDependency[] = [];
    for (const [name, rawVer] of Object.entries(pkg.dependencies || {})) {
      const version = cleanVersion(rawVer);
      if (version) {
        deps.push({ name, version, ecosystem: "npm", sourceFile: file.path, isDev: false });
      }
    }
    for (const [name, rawVer] of Object.entries(pkg.devDependencies || {})) {
      const version = cleanVersion(rawVer);
      if (version) {
        deps.push({ name, version, ecosystem: "npm", sourceFile: file.path, isDev: true });
      }
    }
    return { deps, scripts: pkg.scripts || {}, enginesNode: pkg.engines?.node };
  } catch {
    return { deps: [], scripts: {} };
  }
}

function parseRequirementsTxt(file: RepoFileContent): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  for (const rawLine of file.content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0]?.trim();
    if (!line || line.startsWith("-") || line.startsWith("git+")) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)\s*([^\s,;]+)/);
    if (match) {
      const version = cleanVersion(match[2]);
      if (version) {
        deps.push({ name: match[1].toLowerCase(), version, ecosystem: "PyPI", sourceFile: file.path });
      }
    }
  }
  return deps;
}

function parsePyprojectToml(file: RepoFileContent): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  // Handles PEP 621 dependencies array & Poetry [tool.poetry.dependencies]
  const pepMatches = file.content.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*([^"'\s,;]+)["']/g);
  for (const m of pepMatches) {
    const version = cleanVersion(m[2]);
    if (version && m[1].toLowerCase() !== "python") {
      deps.push({ name: m[1].toLowerCase(), version, ecosystem: "PyPI", sourceFile: file.path });
    }
  }
  const poetryMatches = file.content.matchAll(/^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/gm);
  for (const m of poetryMatches) {
    if (["name", "version", "description", "python", "authors", "license", "readme"].includes(m[1].toLowerCase())) continue;
    const version = cleanVersion(m[2]);
    if (version) {
      deps.push({ name: m[1].toLowerCase(), version, ecosystem: "PyPI", sourceFile: file.path });
    }
  }
  return deps;
}

function parseGoMod(file: RepoFileContent): { deps: ParsedDependency[]; goVersion?: string } {
  const deps: ParsedDependency[] = [];
  const goVerMatch = file.content.match(/^go\s+(\d+\.\d+(?:\.\d+)?)/m);
  const lines = file.content.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("//") || line.startsWith("module ") || line.startsWith("go ") || line === "require (" || line === ")") {
      continue;
    }
    const clean = line.replace(/^require\s+/, "");
    const parts = clean.split(/\s+/);
    if (parts.length >= 2 && parts[0].includes(".")) {
      const ver = parts[1].replace(/\/\/.*$/, "").trim();
      if (/^v?\d+\.\d+/.test(ver)) {
        deps.push({
          name: parts[0],
          version: ver.startsWith("v") ? ver : `v${ver}`,
          ecosystem: "Go",
          sourceFile: file.path,
        });
      }
    }
  }
  return { deps, goVersion: goVerMatch?.[1] };
}

function parsePomXml(file: RepoFileContent): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  const depBlocks = file.content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g);
  for (const block of depBlocks) {
    const body = block[1];
    const groupId = body.match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/)?.[1];
    const artifactId = body.match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/)?.[1];
    const version = body.match(/<version>\s*([^<\s]+)\s*<\/version>/)?.[1];
    if (groupId && artifactId && version && !version.startsWith("${")) {
      deps.push({
        name: `${groupId}:${artifactId}`,
        version: cleanVersion(version) || version,
        ecosystem: "Maven",
        sourceFile: file.path,
      });
    }
  }
  return deps;
}

function parseBuildGradle(file: RepoFileContent): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  const matches = file.content.matchAll(/(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([^:"']+):([^:"']+):([^"']+)["']\s*\)?/g);
  for (const m of matches) {
    const ver = cleanVersion(m[3]) || m[3];
    if (ver && !ver.startsWith("$")) {
      deps.push({
        name: `${m[1]}:${m[2]}`,
        version: ver,
        ecosystem: "Maven",
        sourceFile: file.path,
      });
    }
  }
  return deps;
}

function parseComposerJson(file: RepoFileContent): ParsedDependency[] {
  try {
    const json = JSON.parse(file.content) as {
      require?: Record<string, string>;
      "require-dev"?: Record<string, string>;
    };
    const deps: ParsedDependency[] = [];
    for (const [name, rawVer] of Object.entries(json.require || {})) {
      if (name === "php" || name.startsWith("ext-")) continue;
      const version = cleanVersion(rawVer);
      if (version) deps.push({ name, version, ecosystem: "Packagist", sourceFile: file.path });
    }
    for (const [name, rawVer] of Object.entries(json["require-dev"] || {})) {
      const version = cleanVersion(rawVer);
      if (version) deps.push({ name, version, ecosystem: "Packagist", sourceFile: file.path, isDev: true });
    }
    return deps;
  } catch {
    return [];
  }
}

function extractEnvVarNames(files: RepoFileContent[]): string[] {
  const names = new Set<string>();
  for (const file of files) {
    const base = file.path.toLowerCase().split("/").pop() || "";
    if (base.startsWith(".env")) {
      for (const line of file.content.split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Z][A-Z0-9_]{1,60})\s*=/);
        if (m) names.add(m[1]);
      }
    } else {
      for (const m of file.content.matchAll(/process\.env\.([A-Z][A-Z0-9_]{1,60})/g)) {
        names.add(m[1]);
      }
      for (const m of file.content.matchAll(/os\.(?:getenv|environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,60})["']/g)) {
        names.add(m[1]);
      }
      for (const m of file.content.matchAll(/os\.Getenv\(\s*["']([A-Z][A-Z0-9_]{1,60})["']/g)) {
        names.add(m[1]);
      }
    }
  }
  names.delete("NODE_ENV");
  return Array.from(names).slice(0, 30);
}

function detectDatabaseHints(deps: ParsedDependency[], files: RepoFileContent[]): string[] {
  const hints = new Set<string>();
  const depNames = new Set(deps.map((d) => d.name.toLowerCase()));
  const joined = files.map((f) => f.content.toLowerCase()).join("\n");

  if (depNames.has("pg") || depNames.has("psycopg2") || depNames.has("psycopg2-binary") || depNames.has("asyncpg") || depNames.has("@neondatabase/serverless") || joined.includes("postgres://") || joined.includes("postgresql://")) {
    hints.add("postgres");
  }
  if (depNames.has("redis") || depNames.has("ioredis") || joined.includes("redis://")) {
    hints.add("redis");
  }
  if (depNames.has("mongoose") || depNames.has("pymongo") || depNames.has("mongodb") || joined.includes("mongodb://")) {
    hints.add("mongodb");
  }
  if (depNames.has("mysql2") || depNames.has("pymysql")) {
    hints.add("mysql");
  }
  return Array.from(hints);
}

export function analyzeRepository(files: RepoFileContent[], treePaths: string[]): RepoAnalysis {
  const allDeps: ParsedDependency[] = [];
  const depFiles = new Set<string>();
  let pkgScripts: Record<string, string> = {};
  let enginesNode: string | undefined;
  let goVersion: string | undefined;

  for (const file of files) {
    const base = file.path.toLowerCase().split("/").pop() || "";
    if (base === "package.json") {
      depFiles.add(file.path);
      const parsed = parsePackageJson(file);
      allDeps.push(...parsed.deps);
      if (file.path === "package.json" || Object.keys(pkgScripts).length === 0) {
        pkgScripts = parsed.scripts;
        enginesNode = parsed.enginesNode;
      }
    } else if (base === "requirements.txt") {
      depFiles.add(file.path);
      allDeps.push(...parseRequirementsTxt(file));
    } else if (base === "pyproject.toml") {
      depFiles.add(file.path);
      allDeps.push(...parsePyprojectToml(file));
    } else if (base === "go.mod") {
      depFiles.add(file.path);
      const parsed = parseGoMod(file);
      allDeps.push(...parsed.deps);
      goVersion = parsed.goVersion;
    } else if (base === "pom.xml") {
      depFiles.add(file.path);
      allDeps.push(...parsePomXml(file));
    } else if (base === "build.gradle" || base === "build.gradle.kts") {
      depFiles.add(file.path);
      allDeps.push(...parseBuildGradle(file));
    } else if (base === "composer.json") {
      depFiles.add(file.path);
      allDeps.push(...parseComposerJson(file));
    }
  }

  // Deduplicate dependencies by ecosystem + name + version
  const dedupedMap = new Map<string, ParsedDependency>();
  for (const dep of allDeps) {
    const key = `${dep.ecosystem}:${dep.name}:${dep.version}`;
    if (!dedupedMap.has(key)) dedupedMap.set(key, dep);
  }
  const dependencies = Array.from(dedupedMap.values());

  const lowerPaths = treePaths.map((p) => p.toLowerCase());
  const hasDockerfile = lowerPaths.some((p) => p === "dockerfile" || p.endsWith("/dockerfile"));
  const hasDockerCompose = lowerPaths.some((p) =>
    ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].includes(p.split("/").pop() || "")
  );
  const hasGitignore = lowerPaths.includes(".gitignore");
  const hasEnvExample = lowerPaths.some((p) => [".env.example", ".env.sample", ".env.template"].includes(p.split("/").pop() || ""));
  const hasCiWorkflow = lowerPaths.some((p) => p.startsWith(".github/workflows/"));
  const hasTests = lowerPaths.some(
    (p) => p.includes("test") || p.includes("__tests__") || p.endsWith(".spec.ts") || p.endsWith("_test.go")
  );
  const hasLockfile = lowerPaths.some((p) =>
    ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "pipfile.lock", "go.sum", "composer.lock"].includes(
      p.split("/").pop() || ""
    )
  );

  const existingConfigs = treePaths.filter((p) => {
    const b = p.toLowerCase().split("/").pop() || "";
    return (
      b.startsWith("dockerfile") ||
      b.includes("compose") ||
      b === "nginx.conf" ||
      b === ".dockerignore" ||
      b === ".gitignore" ||
      b === ".env.example" ||
      b === "vercel.json" ||
      p.toLowerCase().startsWith(".github/workflows/")
    );
  });

  // Determine ecosystem & framework
  const depSet = new Set(dependencies.map((d) => d.name.toLowerCase()));
  let ecosystem: Ecosystem = "Unknown";
  let primaryLanguage = "Unknown";
  let framework: FrameworkId = "unknown";
  let frameworkLabel = "Generic Application";
  let packageManager = "unknown";
  let runtimeVersion = "latest";
  let entryPoint: string | null = null;
  let port = 3000;

  if (depFiles.has("package.json") || Array.from(depFiles).some((f) => f.endsWith("package.json"))) {
    ecosystem = "npm";
    primaryLanguage = lowerPaths.some((p) => p.endsWith(".ts") || p.endsWith(".tsx")) ? "TypeScript" : "JavaScript";
    packageManager = lowerPaths.includes("pnpm-lock.yaml")
      ? "pnpm"
      : lowerPaths.includes("yarn.lock")
        ? "yarn"
        : "npm";
    runtimeVersion = enginesNode || "20-alpine";

    if (depSet.has("next")) {
      framework = "nextjs";
      frameworkLabel = "Next.js";
      port = 3000;
      entryPoint = lowerPaths.find((p) => p.endsWith("app/layout.tsx") || p.endsWith("pages/_app.tsx")) || "next start";
    } else if (depSet.has("vite") && depSet.has("react")) {
      framework = "react-vite";
      frameworkLabel = "React (Vite)";
      port = 80;
      entryPoint = lowerPaths.find((p) => p.endsWith("src/main.tsx") || p.endsWith("src/main.jsx")) || "dist/index.html";
    } else if (depSet.has("express") || depSet.has("fastify") || depSet.has("hono")) {
      framework = "express";
      frameworkLabel = depSet.has("fastify") ? "Node.js (Fastify)" : depSet.has("hono") ? "Node.js (Hono)" : "Node.js (Express)";
      port = 4000;
      entryPoint = lowerPaths.find((p) => ["src/index.ts", "src/server.ts", "server.js", "index.js", "app.js"].includes(p)) || "index.js";
    } else {
      framework = "node-generic";
      frameworkLabel = "Node.js Application";
      port = 3000;
      entryPoint = pkgScripts.start || "index.js";
    }
  } else if (Array.from(depFiles).some((f) => f.endsWith("requirements.txt") || f.endsWith("pyproject.toml"))) {
    ecosystem = "PyPI";
    primaryLanguage = "Python";
    packageManager = lowerPaths.includes("poetry.lock") ? "poetry" : "pip";
    runtimeVersion = "3.12-slim";

    if (depSet.has("fastapi")) {
      framework = "fastapi";
      frameworkLabel = "FastAPI";
      port = 8000;
      entryPoint = lowerPaths.find((p) => p.endsWith("main.py")) || "app/main.py";
    } else if (depSet.has("django")) {
      framework = "django";
      frameworkLabel = "Django";
      port = 8000;
      entryPoint = "manage.py";
    } else if (depSet.has("flask")) {
      framework = "flask";
      frameworkLabel = "Flask";
      port = 5000;
      entryPoint = lowerPaths.find((p) => p.endsWith("app.py")) || "app.py";
    } else {
      framework = "python-generic";
      frameworkLabel = "Python Service";
      port = 8000;
      entryPoint = lowerPaths.find((p) => p.endsWith(".py")) || "main.py";
    }
  } else if (Array.from(depFiles).some((f) => f.endsWith("go.mod"))) {
    ecosystem = "Go";
    primaryLanguage = "Go";
    packageManager = "go modules";
    runtimeVersion = goVersion || "1.22";
    port = 8080;
    if (depSet.has("github.com/gin-gonic/gin") || depSet.has("github.com/gofiber/fiber/v2")) {
      framework = "go-gin";
      frameworkLabel = depSet.has("github.com/gin-gonic/gin") ? "Go (Gin)" : "Go (Fiber)";
    } else {
      framework = "go-generic";
      frameworkLabel = "Go Service";
    }
    entryPoint = lowerPaths.find((p) => p.endsWith("main.go")) || "main.go";
  } else if (Array.from(depFiles).some((f) => f.endsWith("pom.xml") || f.includes("build.gradle"))) {
    ecosystem = "Maven";
    primaryLanguage = "Java";
    packageManager = lowerPaths.some((p) => p.endsWith("pom.xml")) ? "maven" : "gradle";
    runtimeVersion = "21-jdk-alpine";
    framework = "spring-boot";
    frameworkLabel = depSet.has("org.springframework.boot:spring-boot-starter-web") ? "Spring Boot" : "Java / JVM";
    port = 8080;
    entryPoint = lowerPaths.find((p) => p.endsWith("Application.java")) || "target/app.jar";
  } else if (Array.from(depFiles).some((f) => f.endsWith("composer.json"))) {
    ecosystem = "Packagist";
    primaryLanguage = "PHP";
    packageManager = "composer";
    runtimeVersion = "8.3-fpm-alpine";
    framework = "laravel";
    frameworkLabel = depSet.has("laravel/framework") ? "Laravel" : "PHP Application";
    port = 8000;
    entryPoint = "public/index.php";
  }

  return {
    primaryLanguage,
    ecosystem,
    framework,
    frameworkLabel,
    packageManager,
    runtimeVersion,
    entryPoint,
    port,
    dependencyFiles: Array.from(depFiles),
    dependencies,
    hasDockerfile,
    hasDockerCompose,
    hasGitignore,
    hasEnvExample,
    hasCiWorkflow,
    hasTests,
    hasLockfile,
    existingConfigs,
    envVarNames: extractEnvVarNames(files),
    filesScanned: files.length,
    structurePreview: treePaths.slice(0, 25),
    databaseHints: detectDatabaseHints(dependencies, files),
  };
}
