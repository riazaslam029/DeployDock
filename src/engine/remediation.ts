import { getEnvConfig } from "@/lib/config";
import { generateId } from "@/lib/crypto";
import type {
  ConfigCheckItem,
  RemediationAdvice,
  RepoAnalysis,
  SecretFinding,
  VulnerabilityFinding,
} from "@/lib/types";

function upgradeCommandFor(pkg: string, fixed: string | null, ecosystem: string): string | undefined {
  if (!fixed) return undefined;
  switch (ecosystem) {
    case "npm":
      return `npm install ${pkg}@${fixed}`;
    case "PyPI":
      return `pip install "${pkg}>=${fixed}"`;
    case "Go":
      return `go get ${pkg}@${fixed.startsWith("v") ? fixed : `v${fixed}`} && go mod tidy`;
    case "Packagist":
      return `composer require ${pkg}:^${fixed}`;
    default:
      return `Upgrade ${pkg} to ${fixed}`;
  }
}

function buildRuleBasedRemediations(params: {
  analysis: RepoAnalysis;
  vulnerabilities: VulnerabilityFinding[];
  secrets: SecretFinding[];
  checks: ConfigCheckItem[];
}): RemediationAdvice[] {
  const { analysis, vulnerabilities, secrets, checks } = params;
  const items: RemediationAdvice[] = [];

  for (const v of vulnerabilities.slice(0, 12)) {
    const cveLabel = v.aliases.find((a) => a.startsWith("CVE-")) || v.osvId;
    items.push({
      id: generateId("rem"),
      targetId: v.id,
      targetType: "vulnerability",
      title: `Upgrade ${v.packageName} (${cveLabel})`,
      severity: v.severity,
      explanation: `${v.packageName}@${v.installedVersion} is affected by ${cveLabel}: ${v.summary}`,
      impact:
        v.severity === "CRITICAL" || v.severity === "HIGH"
          ? "High exploitation risk in production dependencies; may expose application data, auth flows, or RCE/DoS vectors."
          : "Moderate or low-risk dependency flaw; recommended to patch during dependency maintenance.",
      recommendedFix: v.fixedVersion
        ? `Upgrade ${v.packageName} from ${v.installedVersion} to ${v.fixedVersion} or later, regenerate the lockfile, and re-run your test suite.`
        : `Review advisory ${v.osvId} for workarounds or migrate to a maintained alternative package.`,
      upgradeCommand: upgradeCommandFor(v.packageName, v.fixedVersion, v.ecosystem),
      source: "rule-based",
    });
  }

  for (const s of secrets.slice(0, 8)) {
    items.push({
      id: generateId("rem"),
      targetId: s.id,
      targetType: "secret",
      title: `Rotate & Remove ${s.category} in ${s.filePath}:${s.lineNumber}`,
      severity: s.severity,
      explanation: `Detected ${s.category} (${s.redactedMatch}) hardcoded in ${s.filePath} at line ${s.lineNumber}.`,
      impact: "Anyone with read access to the repository or container layers can extract and misuse this credential.",
      recommendedFix: `${s.recommendation} Note: this advisory does not auto-rotate your credential—rotate it at the provider first, then purge from git history.`,
      source: "rule-based",
    });
  }

  for (const c of checks.filter((chk) => !chk.passed).slice(0, 5)) {
    items.push({
      id: generateId("rem"),
      targetId: c.id,
      targetType: "configuration",
      title: `Harden ${c.label}`,
      severity: c.id === "cfg-no-env-file" || c.id === "docker-nonroot" ? "HIGH" : "MEDIUM",
      explanation: c.detail,
      impact: `Reduces ${analysis.frameworkLabel} deployment hardening posture and lowers overall readiness.`,
      recommendedFix: `Apply the generated hardened configuration from DeployDock's Deployment Studio and verify locally before deploying.`,
      source: "rule-based",
    });
  }

  return items;
}

async function generateWithGemini(
  apiKey: string,
  prompt: string
): Promise<Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }> | null> {
  const models = ["gemini-2.5-flash", "gemini-2.0-flash"];

  for (const model of models) {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 9000);

    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            responseMimeType: "application/json",
            temperature: 0.2,
          },
        }),
      });
      if (!res.ok) continue;

      const json = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const rawText = json.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!rawText) continue;

      const cleaned = rawText
        .trim()
        .replace(/^```(?:json)?\s*/i, "")
        .replace(/\s*```$/, "");
      const parsed = JSON.parse(cleaned) as
        | { items?: Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }> }
        | Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }>;

      if (Array.isArray(parsed)) return parsed;
      if (Array.isArray(parsed.items)) return parsed.items;
    } catch {
      // try fallback model or rule-based engine
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

async function generateWithOpenAI(
  apiKey: string,
  prompt: string
): Promise<Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }> | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);

  try {
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      signal: controller.signal,
      body: JSON.stringify({
        model: "gpt-4o-mini",
        temperature: 0.2,
        response_format: { type: "json_object" },
        messages: [
          {
            role: "system",
            content:
              "You are a principal AppSec engineer. Return JSON { \"items\": [{ \"targetId\", \"explanation\", \"impact\", \"recommendedFix\" }] }. Never claim a fix has been applied.",
          },
          { role: "user", content: prompt },
        ],
      }),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = json.choices?.[0]?.message?.content;
    if (!text) return null;
    const parsed = JSON.parse(text) as { items?: Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }> };
    return Array.isArray(parsed.items) ? parsed.items : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function generateRemediations(params: {
  analysis: RepoAnalysis;
  vulnerabilities: VulnerabilityFinding[];
  secrets: SecretFinding[];
  checks: ConfigCheckItem[];
}): Promise<RemediationAdvice[]> {
  const baseline = buildRuleBasedRemediations(params);
  if (baseline.length === 0) return [];

  const { geminiApiKey, openaiApiKey } = getEnvConfig();
  if (!geminiApiKey && !openaiApiKey) {
    return baseline;
  }

  const compactContext = baseline.slice(0, 8).map((item) => ({
    targetId: item.targetId,
    type: item.targetType,
    title: item.title,
    severity: item.severity,
    summary: item.explanation,
    upgradeCommand: item.upgradeCommand || null,
  }));

  const prompt = `Analyze these actual security scan findings for a ${params.analysis.frameworkLabel} (${params.analysis.primaryLanguage}) repository.
For each item, return concise, actionable explanation, production impact, and concrete recommendedFix (mentioning exact upgrade version or env rotation steps). Never claim the issue is already fixed.
Return JSON: { "items": [{ "targetId": string, "explanation": string, "impact": string, "recommendedFix": string }] }
Findings: ${JSON.stringify(compactContext)}`;

  let aiItems: Array<{ targetId: string; explanation: string; impact: string; recommendedFix: string }> | null = null;
  let source: "gemini" | "openai" = "gemini";

  if (geminiApiKey) {
    aiItems = await generateWithGemini(geminiApiKey, prompt);
    source = "gemini";
  } else if (openaiApiKey) {
    aiItems = await generateWithOpenAI(openaiApiKey, prompt);
    source = "openai";
  }

  if (!aiItems) return baseline;

  const byTarget = new Map(aiItems.map((x) => [x.targetId, x]));
  return baseline.map((item) => {
    const ai = byTarget.get(item.targetId);
    if (!ai) return item;
    return {
      ...item,
      explanation: ai.explanation || item.explanation,
      impact: ai.impact || item.impact,
      recommendedFix: ai.recommendedFix || item.recommendedFix,
      source,
    };
  });
}
