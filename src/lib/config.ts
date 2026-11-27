import crypto from "node:crypto";

const globalForSecrets = globalThis as unknown as {
  __deploydockDevSessionSecret?: string;
  __deploydockDevEncKey?: string;
};

function getOrCreateDevSecret(keyName: "__deploydockDevSessionSecret" | "__deploydockDevEncKey", bytes: number): string {
  if (!globalForSecrets[keyName]) {
    globalForSecrets[keyName] = crypto.randomBytes(bytes).toString("hex");
  }
  return globalForSecrets[keyName]!;
}

export function getEnvConfig() {
  const isProd = process.env.NODE_ENV === "production";
  const vercelUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : process.env.VERCEL_URL
      ? `https://${process.env.VERCEL_URL}`
      : "";
  const appUrl = (process.env.NEXT_PUBLIC_APP_URL || vercelUrl || "http://localhost:3000").replace(/\/+$/, "");

  const rawSessionSecret = process.env.SESSION_SECRET;
  const sessionSecret =
    rawSessionSecret && rawSessionSecret.length >= 32 && !rawSessionSecret.startsWith("replace-with")
      ? rawSessionSecret
      : isProd
        ? getOrCreateDevSecret("__deploydockDevSessionSecret", 32)
        : getOrCreateDevSecret("__deploydockDevSessionSecret", 32);

  const rawEncKey = process.env.TOKEN_ENCRYPTION_KEY;
  const tokenEncryptionKey =
    rawEncKey && /^[0-9a-fA-F]{64}$/.test(rawEncKey)
      ? rawEncKey
      : crypto.createHash("sha256").update(sessionSecret).digest("hex");

  const githubClientId = process.env.GITHUB_CLIENT_ID?.trim() || "";
  const githubClientSecret = process.env.GITHUB_CLIENT_SECRET?.trim() || "";

  return {
    appUrl,
    isProd,
    sessionSecret,
    tokenEncryptionKey,
    githubClientId,
    githubClientSecret,
    githubOAuthConfigured: Boolean(githubClientId && githubClientSecret),
    geminiApiKey: process.env.GEMINI_API_KEY?.trim() || "",
    openaiApiKey: process.env.OPENAI_API_KEY?.trim() || "",
    databaseUrl: process.env.DATABASE_URL?.trim() || "",
    scanTimeoutMs: Number(process.env.SCAN_TIMEOUT_MS || 30000),
    maxFilesPerScan: Number(process.env.MAX_FILES_PER_SCAN || 400),
    osvCacheTtlSeconds: Number(process.env.OSV_CACHE_TTL_SECONDS || 3600),
  };
}
