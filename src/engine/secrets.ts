import { generateId } from "@/lib/crypto";
import { redactSecret } from "@/lib/utils";
import type { SecretFinding } from "@/lib/types";
import type { RepoFileContent } from "./github";

interface SecretRule {
  ruleId: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  confidence: "HIGH" | "MEDIUM" | "LOW";
  regex: RegExp;
  recommendation: string;
}

const SECRET_RULES: SecretRule[] = [
  {
    ruleId: "aws-access-key",
    category: "AWS Access Key ID",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(AKIA[0-9A-Z]{16})\b/g,
    recommendation: "Revoke the IAM access key immediately in AWS IAM, rotate credentials, and inject via environment variables or IAM roles.",
  },
  {
    ruleId: "github-token",
    category: "GitHub Personal/App Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{24,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    recommendation: "Revoke this GitHub token in Developer Settings -> Personal Access Tokens and move to GitHub Actions/deployment secrets.",
  },
  {
    ruleId: "private-key-block",
    category: "Private Key Material",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)/g,
    recommendation: "Remove private key material from source control, rewrite git history if committed, and mount keys securely via secrets manager.",
  },
  {
    ruleId: "stripe-secret-key",
    category: "Stripe Live Secret Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(sk_live_[0-9a-zA-Z]{18,}|rk_live_[0-9a-zA-Z]{18,})\b/g,
    recommendation: "Roll the Stripe API key in the Stripe Dashboard immediately and store it only in runtime environment variables.",
  },
  {
    ruleId: "google-api-key",
    category: "Google / Firebase API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    recommendation: "Restrict API key HTTP referrers/IPs in Google Cloud Console, rotate the key, and load via server-side environment config.",
  },
  {
    ruleId: "slack-token",
    category: "Slack Bot / Webhook Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
    recommendation: "Regenerate the Slack app token and store it in deployment secrets.",
  },
  {
    ruleId: "openai-key",
    category: "OpenAI / AI Provider Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b/g,
    recommendation: "Revoke the API key in your AI provider dashboard and inject it exclusively through server environment variables.",
  },
  {
    ruleId: "db-connection-uri",
    category: "Database Connection String with Credentials",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']{4,}@[^\s"']+)/gi,
    recommendation: "Remove hardcoded database credentials from source code, rotate the DB user password, and read DATABASE_URL from runtime env.",
  },
  {
    ruleId: "jwt-or-app-secret",
    category: "Hardcoded JWT / Signing Secret",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|SECRET_KEY|SIGNING_SECRET|API_SECRET|PRIVATE_SECRET)\s*[:=]\s*["']([^"'\n]{16,})["']/gi,
    recommendation: "Replace hardcoded signing secrets with cryptographically random values supplied via runtime environment variables.",
  },
  {
    ruleId: "generic-api-key",
    category: "Hardcoded API Key / Bearer Secret",
    severity: "MEDIUM",
    confidence: "MEDIUM",
    regex: /(?:api_key|apikey|client_secret|aws_secret_access_key|access_token)\s*[:=]\s*["']([A-Za-z0-9_/+=-]{20,})["']/gi,
    recommendation: "Move this credential out of source code into an untracked .env file or cloud secret store.",
  },
];

const PLACEHOLDER_TERMS = [
  "replace-with",
  "your_",
  "your-",
  "changeme",
  "placeholder",
  "dummy",
  "fake_secret",
  "test_secret",
  "<your",
  "xxxxxxxx",
  "redacted",
  "process.env",
];

function isPlaceholder(matched: string, line: string): boolean {
  const lowerMatch = matched.toLowerCase();
  const lowerLine = line.toLowerCase();
  if (lowerLine.includes("deploydock-ignore")) return true;
  if (PLACEHOLDER_TERMS.some((term) => lowerMatch.includes(term))) return true;
  // Ignore obvious repeated character strings like "aaaaaaaaaaaaaaaaaaaa"
  if (/^(.)\1{8,}$/.test(matched)) return true;
  // Ignore local dev example DB URLs only when explicitly marked example
  if (lowerLine.includes("example") && !matched.startsWith("AKIA")) {
    // Keep AKIAIOSFODNN7EXAMPLE detectable as an explicit demo/AWS example key, ignore generic placeholder lines
    if (!lowerMatch.includes("akiaiosfodnn7")) return true;
  }
  return false;
}

function shouldSkipFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = lower.split("/").pop() || lower;
  if (
    base === ".env.example" ||
    base === ".env.sample" ||
    base === ".env.template" ||
    base === "package-lock.json" ||
    base === "yarn.lock" ||
    base === "pnpm-lock.yaml" ||
    base === "composer.lock" ||
    base === "go.sum"
  ) {
    return true;
  }
  if (lower.endsWith(".md") || lower.endsWith(".svg") || lower.endsWith(".css")) {
    return true;
  }
  return false;
}

function parseIgnoreFile(files: RepoFileContent[]): Set<string> {
  const ignored = new Set<string>();
  const ignoreFile = files.find((f) => f.path.toLowerCase() === ".deploydockignore");
  if (!ignoreFile) return ignored;
  for (const raw of ignoreFile.content.split(/\r?\n/)) {
    const line = raw.split("#")[0]?.trim();
    if (line) ignored.add(line);
  }
  return ignored;
}

export function scanSecrets(files: RepoFileContent[]): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const ignoredPaths = parseIgnoreFile(files);
  const seen = new Set<string>();

  for (const file of files) {
    if (shouldSkipFile(file.path) || ignoredPaths.has(file.path)) continue;

    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line || line.length > 1000) continue;

      for (const rule of SECRET_RULES) {
        rule.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = rule.regex.exec(line)) !== null) {
          const captured = match[1] || match[0];
          if (!captured || isPlaceholder(captured, line)) continue;

          const dedupKey = `${file.path}:${i + 1}:${rule.ruleId}`;
          if (seen.has(dedupKey)) continue;
          seen.add(dedupKey);

          const redacted = redactSecret(captured);
          const sanitizedLine = line.replace(captured, redacted).trim().slice(0, 140);

          findings.push({
            id: generateId("sec"),
            ruleId: rule.ruleId,
            category: rule.category,
            severity: rule.severity,
            confidence: rule.confidence,
            filePath: file.path,
            lineNumber: i + 1,
            redactedMatch: redacted,
            contextSnippet: sanitizedLine,
            recommendation: rule.recommendation,
          });
        }
      }
    }
  }

  return findings;
}
