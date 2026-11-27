import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  GeneratedConfigBundle,
  RemediationAdvice,
  RepoAnalysis,
  ScanLogEntry,
  ScanRecord,
  ScanStage,
  SecretFinding,
  SecurityScorecard,
  SessionUser,
  VulnerabilityFinding,
} from "./types";

const globalForDb = globalThis as unknown as {
  __deploydockSqlite?: DatabaseSync;
};

function getDbPath(): string {
  const preferTmp = process.env.VERCEL === "1";
  const candidateDir = preferTmp
    ? path.join(os.tmpdir(), "deploydock-data")
    : path.join(process.cwd(), "data");
  try {
    if (!fs.existsSync(candidateDir)) {
      fs.mkdirSync(candidateDir, { recursive: true });
    }
    return path.join(candidateDir, "deploydock.db");
  } catch {
    const fallbackDir = path.join(os.tmpdir(), "deploydock-data");
    if (!fs.existsSync(fallbackDir)) {
      fs.mkdirSync(fallbackDir, { recursive: true });
    }
    return path.join(fallbackDir, "deploydock.db");
  }
}

function initSchema(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      github_id TEXT NOT NULL UNIQUE,
      login TEXT NOT NULL,
      name TEXT NOT NULL,
      avatar_url TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'oauth',
      encrypted_token TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      repo_full_name TEXT NOT NULL,
      repo_url TEXT NOT NULL,
      branch TEXT NOT NULL,
      source_mode TEXT NOT NULL,
      status TEXT NOT NULL,
      duration_ms INTEGER,
      error_message TEXT,
      overall_score INTEGER,
      grade TEXT,
      analysis_json TEXT,
      vulnerabilities_json TEXT,
      secrets_json TEXT,
      scorecard_json TEXT,
      remediations_json TEXT,
      configs_json TEXT,
      logs_json TEXT,
      created_at TEXT NOT NULL,
      completed_at TEXT,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_repo ON scans(user_id, repo_full_name, created_at DESC);
  `);
}

export function getDb(): DatabaseSync {
  if (!globalForDb.__deploydockSqlite) {
    const db = new DatabaseSync(getDbPath());
    initSchema(db);
    globalForDb.__deploydockSqlite = db;
  }
  return globalForDb.__deploydockSqlite;
}

export function checkDbHealth(): { ok: boolean; engine: string; error?: string } {
  try {
    const db = getDb();
    const row = db.prepare("SELECT 1 AS ping").get() as { ping: number } | undefined;
    return { ok: row?.ping === 1, engine: "node:sqlite" };
  } catch (error) {
    return { ok: false, engine: "node:sqlite", error: error instanceof Error ? error.message : "DB error" };
  }
}

export function upsertUser(input: {
  id: string;
  githubId: string;
  login: string;
  name: string;
  avatarUrl: string;
  mode: "oauth" | "demo";
  encryptedToken: string | null;
}): SessionUser {
  const db = getDb();
  const now = new Date().toISOString();
  const existing = db.prepare("SELECT id FROM users WHERE github_id = ?").get(input.githubId) as { id: string } | undefined;

  if (existing) {
    db.prepare(
      `UPDATE users
       SET login = ?, name = ?, avatar_url = ?, mode = ?, encrypted_token = COALESCE(?, encrypted_token), updated_at = ?
       WHERE id = ?`
    ).run(input.login, input.name, input.avatarUrl, input.mode, input.encryptedToken, now, existing.id);

    return {
      id: existing.id,
      githubId: input.githubId,
      login: input.login,
      name: input.name,
      avatarUrl: input.avatarUrl,
      mode: input.mode,
    };
  }

  db.prepare(
    `INSERT INTO users (id, github_id, login, name, avatar_url, mode, encrypted_token, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    input.id,
    input.githubId,
    input.login,
    input.name,
    input.avatarUrl,
    input.mode,
    input.encryptedToken,
    now,
    now
  );

  return {
    id: input.id,
    githubId: input.githubId,
    login: input.login,
    name: input.name,
    avatarUrl: input.avatarUrl,
    mode: input.mode,
  };
}

export function ensureUserRow(user: SessionUser): void {
  const db = getDb();
  const existingById = db.prepare("SELECT id FROM users WHERE id = ?").get(user.id) as { id: string } | undefined;
  if (existingById) return;

  const now = new Date().toISOString();
  const existingByGithub = db.prepare("SELECT id FROM users WHERE github_id = ?").get(user.githubId) as
    | { id: string }
    | undefined;
  if (existingByGithub) {
    db.prepare("UPDATE users SET id = ?, login = ?, name = ?, avatar_url = ?, mode = ?, updated_at = ? WHERE github_id = ?").run(
      user.id,
      user.login,
      user.name,
      user.avatarUrl,
      user.mode,
      now,
      user.githubId
    );
    return;
  }

  db.prepare(
    `INSERT INTO users (id, github_id, login, name, avatar_url, mode, encrypted_token, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`
  ).run(user.id, user.githubId, user.login, user.name, user.avatarUrl, user.mode, now, now);
}

export function getUserEncryptedToken(userId: string): string | null {
  const db = getDb();
  const row = db.prepare("SELECT encrypted_token FROM users WHERE id = ?").get(userId) as
    | { encrypted_token: string | null }
    | undefined;
  return row?.encrypted_token ?? null;
}

export function clearUserToken(userId: string): void {
  const db = getDb();
  db.prepare("UPDATE users SET encrypted_token = NULL, updated_at = ? WHERE id = ?").run(
    new Date().toISOString(),
    userId
  );
}

interface RawScanRow {
  id: string;
  user_id: string;
  repo_full_name: string;
  repo_url: string;
  branch: string;
  source_mode: string;
  status: string;
  duration_ms: number | null;
  error_message: string | null;
  overall_score: number | null;
  grade: string | null;
  analysis_json: string | null;
  vulnerabilities_json: string | null;
  secrets_json: string | null;
  scorecard_json: string | null;
  remediations_json: string | null;
  configs_json: string | null;
  logs_json: string | null;
  created_at: string;
  completed_at: string | null;
}

function parseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function mapScanRow(row: RawScanRow): ScanRecord {
  return {
    id: row.id,
    userId: row.user_id,
    repoFullName: row.repo_full_name,
    repoUrl: row.repo_url,
    branch: row.branch,
    sourceMode: row.source_mode as ScanRecord["sourceMode"],
    status: row.status as ScanStage,
    durationMs: row.duration_ms,
    errorMessage: row.error_message,
    analysis: parseJson<RepoAnalysis | null>(row.analysis_json, null),
    vulnerabilities: parseJson<VulnerabilityFinding[]>(row.vulnerabilities_json, []),
    secrets: parseJson<SecretFinding[]>(row.secrets_json, []),
    scorecard: parseJson<SecurityScorecard | null>(row.scorecard_json, null),
    remediations: parseJson<RemediationAdvice[]>(row.remediations_json, []),
    configs: parseJson<GeneratedConfigBundle | null>(row.configs_json, null),
    logs: parseJson<ScanLogEntry[]>(row.logs_json, []),
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

export function createScanRecord(input: {
  id: string;
  userId: string;
  repoFullName: string;
  repoUrl: string;
  branch: string;
  sourceMode: "oauth" | "public" | "demo";
}): ScanRecord {
  const db = getDb();
  const now = new Date().toISOString();
  const initialLogs: ScanLogEntry[] = [
    {
      timestamp: now,
      stage: "queued",
      level: "info",
      message: `Scan queued for ${input.repoFullName} (${input.branch})`,
    },
  ];
  db.prepare(
    `INSERT INTO scans (id, user_id, repo_full_name, repo_url, branch, source_mode, status, logs_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)`
  ).run(
    input.id,
    input.userId,
    input.repoFullName,
    input.repoUrl,
    input.branch,
    input.sourceMode,
    JSON.stringify(initialLogs),
    now
  );

  return getScanById(input.id)!;
}

export function updateScanRecord(
  id: string,
  patch: {
    status?: ScanStage;
    durationMs?: number | null;
    errorMessage?: string | null;
    analysis?: RepoAnalysis | null;
    vulnerabilities?: VulnerabilityFinding[];
    secrets?: SecretFinding[];
    scorecard?: SecurityScorecard | null;
    remediations?: RemediationAdvice[];
    configs?: GeneratedConfigBundle | null;
    logs?: ScanLogEntry[];
    completedAt?: string | null;
  }
): void {
  const db = getDb();
  const sets: string[] = [];
  const values: Array<string | number | null> = [];

  if (patch.status !== undefined) {
    sets.push("status = ?");
    values.push(patch.status);
  }
  if (patch.durationMs !== undefined) {
    sets.push("duration_ms = ?");
    values.push(patch.durationMs);
  }
  if (patch.errorMessage !== undefined) {
    sets.push("error_message = ?");
    values.push(patch.errorMessage);
  }
  if (patch.analysis !== undefined) {
    sets.push("analysis_json = ?");
    values.push(patch.analysis ? JSON.stringify(patch.analysis) : null);
  }
  if (patch.vulnerabilities !== undefined) {
    sets.push("vulnerabilities_json = ?");
    values.push(JSON.stringify(patch.vulnerabilities));
  }
  if (patch.secrets !== undefined) {
    sets.push("secrets_json = ?");
    values.push(JSON.stringify(patch.secrets));
  }
  if (patch.scorecard !== undefined) {
    sets.push("scorecard_json = ?");
    values.push(patch.scorecard ? JSON.stringify(patch.scorecard) : null);
    sets.push("overall_score = ?");
    values.push(patch.scorecard ? patch.scorecard.overallScore : null);
    sets.push("grade = ?");
    values.push(patch.scorecard ? patch.scorecard.grade : null);
  }
  if (patch.remediations !== undefined) {
    sets.push("remediations_json = ?");
    values.push(JSON.stringify(patch.remediations));
  }
  if (patch.configs !== undefined) {
    sets.push("configs_json = ?");
    values.push(patch.configs ? JSON.stringify(patch.configs) : null);
  }
  if (patch.logs !== undefined) {
    sets.push("logs_json = ?");
    values.push(JSON.stringify(patch.logs));
  }
  if (patch.completedAt !== undefined) {
    sets.push("completed_at = ?");
    values.push(patch.completedAt);
  }

  if (sets.length === 0) return;
  values.push(id);
  db.prepare(`UPDATE scans SET ${sets.join(", ")} WHERE id = ?`).run(...values);
}

export function getScanById(id: string): ScanRecord | null {
  const db = getDb();
  const row = db.prepare("SELECT * FROM scans WHERE id = ?").get(id) as RawScanRow | undefined;
  return row ? mapScanRow(row) : null;
}

export function listScansByUser(userId: string, limit = 30): ScanRecord[] {
  const db = getDb();
  const rows = db
    .prepare("SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ?")
    .all(userId, limit) as unknown as RawScanRow[];
  return rows.map(mapScanRow);
}

export function getLatestScoresByRepo(userId: string): Map<string, { id: string; score: number; grade: string; createdAt: string }> {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT id, repo_full_name, overall_score, grade, created_at
       FROM scans
       WHERE user_id = ? AND status = 'completed' AND overall_score IS NOT NULL
       ORDER BY created_at DESC`
    )
    .all(userId) as unknown as Array<{
    id: string;
    repo_full_name: string;
    overall_score: number;
    grade: string;
    created_at: string;
  }>;

  const map = new Map<string, { id: string; score: number; grade: string; createdAt: string }>();
  for (const row of rows) {
    if (!map.has(row.repo_full_name)) {
      map.set(row.repo_full_name, {
        id: row.id,
        score: row.overall_score,
        grade: row.grade,
        createdAt: row.created_at,
      });
    }
  }
  return map;
}
