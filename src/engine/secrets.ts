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

/**
 * 52 context-aware secret & credential detection rules with strict redaction.
 */
export const SECRET_RULES: SecretRule[] = [
  // Cloud Providers (AWS, GCP, Azure, DigitalOcean, Cloudflare, Heroku)
  {
    ruleId: "aws-access-key-id",
    category: "AWS Access Key ID",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b/g,
    recommendation: "Revoke the IAM access key in AWS IAM and replace with IAM roles or runtime env vars.",
  },
  {
    ruleId: "aws-secret-access-key",
    category: "AWS Secret Access Key",
    severity: "CRITICAL",
    confidence: "MEDIUM",
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']/gi,
    recommendation: "Rotate the AWS secret key immediately in IAM and inject via secrets manager.",
  },
  {
    ruleId: "aws-mws-auth-token",
    category: "AWS MWS Auth Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/g,
    recommendation: "Revoke the Amazon MWS token and store credentials outside source control.",
  },
  {
    ruleId: "gcp-api-key",
    category: "Google Cloud / Firebase API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    recommendation: "Restrict API key HTTP referrers/IPs in Google Cloud Console and rotate the key.",
  },
  {
    ruleId: "gcp-service-account-key",
    category: "GCP Service Account Private Key ID",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /"private_key_id"\s*:\s*"([0-9a-f]{40})"/g,
    recommendation: "Delete the service account JSON key in GCP IAM and use Workload Identity Federation.",
  },
  {
    ruleId: "gcp-oauth-client-secret",
    category: "Google OAuth Client Secret",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(GOCSPX-[A-Za-z0-9_-]{28})\b/g,
    recommendation: "Reset the Google OAuth client secret in GCP Credentials console.",
  },
  {
    ruleId: "azure-storage-connection",
    category: "Azure Storage Account Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /(AccountKey=[A-Za-z0-9+/=]{60,})/g,
    recommendation: "Regenerate Azure Storage access keys and use Managed Identity.",
  },
  {
    ruleId: "azure-sas-token",
    category: "Azure Shared Access Signature",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /(\?sv=\d{4}-\d{2}-\d{2}&[^"'\s]*sig=[A-Za-z0-9%+/=]{20,})/g,
    recommendation: "Expire the SAS token and generate short-lived tokens server-side.",
  },
  {
    ruleId: "digitalocean-pat",
    category: "DigitalOcean Personal Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(dop_v1_[a-f0-9]{64})\b/g,
    recommendation: "Revoke the DigitalOcean token in API settings.",
  },
  {
    ruleId: "digitalocean-oauth",
    category: "DigitalOcean OAuth Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(doo_v1_[a-f0-9]{64})\b/g,
    recommendation: "Revoke the DigitalOcean OAuth token immediately.",
  },
  {
    ruleId: "cloudflare-api-token",
    category: "Cloudflare API Token",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:cloudflare_api_token|cf_api_token|cf_token)\s*[:=]\s*["']([A-Za-z0-9_-]{35,})["']/gi,
    recommendation: "Roll the Cloudflare API token in My Profile -> API Tokens.",
  },
  {
    ruleId: "heroku-api-key",
    category: "Heroku API Key",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:heroku_api_key|heroku_token)\s*[:=]\s*["']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']/gi,
    recommendation: "Regenerate the Heroku API key in Account Settings.",
  },

  // Source Control & Package Registries
  {
    ruleId: "github-classic-pat",
    category: "GitHub Personal Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(ghp_[A-Za-z0-9_]{30,})\b/g,
    recommendation: "Revoke the GitHub PAT in Developer Settings and use deployment secrets.",
  },
  {
    ruleId: "github-oauth-token",
    category: "GitHub OAuth Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(gho_[A-Za-z0-9_]{30,})\b/g,
    recommendation: "Revoke the GitHub OAuth token immediately.",
  },
  {
    ruleId: "github-app-token",
    category: "GitHub App / Refresh Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b((?:ghu|ghs|ghr)_[A-Za-z0-9_]{30,})\b/g,
    recommendation: "Rotate GitHub App credentials and remove from repository.",
  },
  {
    ruleId: "github-fine-grained-pat",
    category: "GitHub Fine-Grained PAT",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(github_pat_[A-Za-z0-9_]{22,})\b/g,
    recommendation: "Revoke the fine-grained GitHub PAT in Developer Settings.",
  },
  {
    ruleId: "gitlab-pat",
    category: "GitLab Personal Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g,
    recommendation: "Revoke the GitLab PAT in User Settings -> Access Tokens.",
  },
  {
    ruleId: "gitlab-runner-token",
    category: "GitLab Runner Registration Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(GR1348941[A-Za-z0-9_-]{20,})\b/g,
    recommendation: "Reset the GitLab runner token.",
  },
  {
    ruleId: "bitbucket-app-password",
    category: "Bitbucket App Password",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:bitbucket_app_password|bitbucket_token)\s*[:=]\s*["']([A-Za-z0-9_-]{18,})["']/gi,
    recommendation: "Revoke the Bitbucket App Password and store in CI secrets.",
  },
  {
    ruleId: "npm-access-token",
    category: "npm Registry Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    recommendation: "Revoke the npm publish token immediately on npmjs.com.",
  },
  {
    ruleId: "pypi-api-token",
    category: "PyPI Upload API Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,})\b/g,
    recommendation: "Delete the PyPI API token in PyPI Account Settings.",
  },
  {
    ruleId: "docker-hub-pat",
    category: "Docker Hub Personal Access Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(dckr_pat_[A-Za-z0-9_-]{20,})\b/g,
    recommendation: "Revoke the Docker Hub PAT in Security settings.",
  },
  {
    ruleId: "nuget-api-key",
    category: "NuGet API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(oy2[a-z0-9]{43})\b/g,
    recommendation: "Revoke the NuGet API key on nuget.org.",
  },

  // AI & LLM API Keys
  {
    ruleId: "openai-api-key",
    category: "OpenAI API Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,})\b/g,
    recommendation: "Revoke the OpenAI API key and inject via server environment variables.",
  },
  {
    ruleId: "anthropic-api-key",
    category: "Anthropic Claude API Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(sk-ant-api03-[A-Za-z0-9_-]{40,})\b/g,
    recommendation: "Revoke the Anthropic key in Anthropic Console.",
  },
  {
    ruleId: "huggingface-token",
    category: "Hugging Face Access Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(hf_[A-Za-z0-9]{30,})\b/g,
    recommendation: "Invalidate the Hugging Face token in Access Tokens settings.",
  },
  {
    ruleId: "groq-api-key",
    category: "Groq API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(gsk_[A-Za-z0-9]{40,})\b/g,
    recommendation: "Rotate the Groq API key in GroqCloud Console.",
  },
  {
    ruleId: "replicate-api-token",
    category: "Replicate API Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(r8_[A-Za-z0-9]{36})\b/g,
    recommendation: "Revoke the Replicate API token in account settings.",
  },

  // Payments & Commerce
  {
    ruleId: "stripe-live-secret",
    category: "Stripe Live Secret / Restricted Key",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b((?:sk|rk)_live_[0-9a-zA-Z]{18,})\b/g,
    recommendation: "Roll the Stripe key immediately in Stripe Dashboard.",
  },
  {
    ruleId: "stripe-webhook-secret",
    category: "Stripe Webhook Signing Secret",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(whsec_[0-9a-zA-Z]{24,})\b/g,
    recommendation: "Roll the Stripe webhook endpoint secret and inject via env.",
  },
  {
    ruleId: "shopify-access-token",
    category: "Shopify Admin / Storefront Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b/g,
    recommendation: "Revoke the Shopify app credential and store in secret manager.",
  },
  {
    ruleId: "square-access-token",
    category: "Square OAuth / Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(sq0(?:atp|csp)-[0-9A-Za-z_-]{22,})\b/g,
    recommendation: "Revoke the Square credential in Square Developer Dashboard.",
  },
  {
    ruleId: "paypal-braintree-token",
    category: "PayPal / Braintree Access Token",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /\b(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})\b/g,
    recommendation: "Revoke the Braintree production token immediately.",
  },

  // Messaging, Email & Collaboration
  {
    ruleId: "slack-token",
    category: "Slack Bot / User / App Token",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
    recommendation: "Regenerate the Slack token in Slack App OAuth & Permissions.",
  },
  {
    ruleId: "slack-webhook",
    category: "Slack Incoming Webhook URL",
    severity: "MEDIUM",
    confidence: "HIGH",
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,})/g,
    recommendation: "Regenerate the Slack incoming webhook URL.",
  },
  {
    ruleId: "discord-bot-token",
    category: "Discord Bot Token",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:discord_token|discord_bot_token)\s*[:=]\s*["']([A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})["']/gi,
    recommendation: "Reset the Discord bot token in Discord Developer Portal.",
  },
  {
    ruleId: "discord-webhook",
    category: "Discord Webhook URL",
    severity: "MEDIUM",
    confidence: "HIGH",
    regex: /(https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{17,}\/[A-Za-z0-9_-]{50,})/g,
    recommendation: "Delete and recreate the Discord webhook URL.",
  },
  {
    ruleId: "telegram-bot-token",
    category: "Telegram Bot API Token",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:telegram_token|bot_token)\s*[:=]\s*["'](\d{8,10}:[A-Za-z0-9_-]{35})["']/gi,
    recommendation: "Revoke the Telegram bot token via @BotFather.",
  },
  {
    ruleId: "sendgrid-api-key",
    category: "SendGrid API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    recommendation: "Delete and rotate the SendGrid API key.",
  },
  {
    ruleId: "twilio-api-key",
    category: "Twilio API Key / Account SID",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b((?:SK|AC)[0-9a-fA-F]{32})\b/g,
    recommendation: "Revoke the Twilio API key in Twilio Console.",
  },
  {
    ruleId: "mailgun-api-key",
    category: "Mailgun API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(key-[0-9a-zA-Z]{32})\b/g,
    recommendation: "Regenerate the Mailgun API key.",
  },
  {
    ruleId: "mailchimp-api-key",
    category: "Mailchimp API Key",
    severity: "MEDIUM",
    confidence: "HIGH",
    regex: /\b([0-9a-f]{32}-us\d{1,2})\b/g,
    recommendation: "Disable and recreate the Mailchimp API key.",
  },
  {
    ruleId: "linear-api-key",
    category: "Linear API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(lin_api_[A-Za-z0-9]{36,})\b/g,
    recommendation: "Revoke the Linear API key in Workspace Settings.",
  },

  // Observability, Search & BaaS
  {
    ruleId: "sentry-dsn-with-key",
    category: "Sentry DSN",
    severity: "MEDIUM",
    confidence: "HIGH",
    regex: /(https:\/\/[0-9a-f]{32}@[a-z0-9.-]+\.ingest\.sentry\.io\/\d+)/gi,
    recommendation: "Rotate the Sentry DSN client key if private telemetry abuse is a concern.",
  },
  {
    ruleId: "datadog-api-key",
    category: "Datadog API / App Key",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:dd_api_key|datadog_api_key|dd_app_key)\s*[:=]\s*["']([a-f0-9]{32,40})["']/gi,
    recommendation: "Revoke the Datadog key in Organization Settings.",
  },
  {
    ruleId: "newrelic-license-key",
    category: "New Relic License / API Key",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b(NRAK-[A-Z0-9]{27})\b/g,
    recommendation: "Revoke the New Relic API key.",
  },
  {
    ruleId: "algolia-admin-key",
    category: "Algolia Admin API Key",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:algolia_admin_key|algolia_api_key)\s*[:=]\s*["']([a-f0-9]{32})["']/gi,
    recommendation: "Rotate the Algolia admin key and only expose search-only keys to clients.",
  },
  {
    ruleId: "supabase-service-role",
    category: "Supabase Service Role Key",
    severity: "CRITICAL",
    confidence: "MEDIUM",
    regex: /(?:supabase_service_role_key|service_role_key)\s*[:=]\s*["'](eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})["']/gi,
    recommendation: "Never expose Supabase service_role keys; keep strictly in server env.",
  },

  // Private Keys, Auth Tokens, Connection URIs & Generic Secrets
  {
    ruleId: "private-key-pem",
    category: "PEM Private Key Material",
    severity: "CRITICAL",
    confidence: "HIGH",
    regex: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----)/g,
    recommendation: "Remove private key material from source control, rewrite git history, and mount via secrets manager.",
  },
  {
    ruleId: "db-connection-uri",
    category: "Database Connection String with Credentials",
    severity: "HIGH",
    confidence: "HIGH",
    regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s"']+:[^@\s"']{4,}@[^\s"']+)/gi,
    recommendation: "Remove hardcoded database credentials, rotate the DB password, and read DATABASE_URL from runtime env.",
  },
  {
    ruleId: "jwt-signing-secret",
    category: "Hardcoded JWT / Session Secret",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|SECRET_KEY|SIGNING_SECRET|API_SECRET|PRIVATE_SECRET|NEXTAUTH_SECRET|TOKEN_ENCRYPTION_KEY)\s*[:=]\s*["']([^"'\n]{16,})["']/gi,
    recommendation: "Replace hardcoded signing secrets with cryptographically random values via runtime env.",
  },
  {
    ruleId: "hardcoded-bearer-token",
    category: "Hardcoded Authorization Bearer Token",
    severity: "HIGH",
    confidence: "MEDIUM",
    regex: /["']Bearer\s+([A-Za-z0-9._~+/-]{24,}=*)["']/g,
    recommendation: "Remove hardcoded bearer credentials and acquire tokens dynamically.",
  },
  {
    ruleId: "generic-api-key",
    category: "Hardcoded API Key / Client Secret",
    severity: "MEDIUM",
    confidence: "MEDIUM",
    regex: /(?:api_key|apikey|client_secret|access_token|auth_token|private_token|webhook_secret)\s*[:=]\s*["']([A-Za-z0-9_/+=-]{20,})["']/gi,
    recommendation: "Move this credential out of source code into an untracked .env file or secret store.",
  },
  {
    ruleId: "hardcoded-password",
    category: "Hardcoded Password Literal",
    severity: "HIGH",
    confidence: "LOW",
    regex: /(?:db_password|admin_password|root_password|smtp_password|master_password)\s*[:=]\s*["']([^"'\s]{10,})["']/gi,
    recommendation: "Remove hardcoded passwords and inject via environment variables.",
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
  if (/^(.)\1{8,}$/.test(matched)) return true;
  if (lowerLine.includes("example") && !matched.startsWith("AKIA")) {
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
