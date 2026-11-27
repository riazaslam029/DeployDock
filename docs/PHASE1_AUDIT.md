# Phase 1 — Codebase Audit & Architecture Verification

## 1. Repository Audit Findings
- **Target Remote**: `https://github.com/riazaslam029/DeployDock`
- **Initial State**: Newly created empty GitHub repository (`0` commits, `0` branches) and empty local workspace (`C:\Users\User\Desktop\MLSA`).
- **Environment Verification**:
  - Node.js `v26.13.1` with npm `11.20.0` and built-in `node:sqlite`.
  - Python `3.15.2` (minimal stdlib; no preinstalled web packages or Rust toolchain).
  - Git `2.56.1` authenticated as `riazaslam029`.
  - Local `docker` and `vercel` CLIs are not installed in this environment.

## 2. Architectural Blueprint
DeployDock is engineered as a **unified Next.js (App Router, TypeScript) + Tailwind CSS** full-stack platform:

1. **Authentication & Security Layer**:
   - Real GitHub OAuth 2.0 (`repo` / `read:user` scopes) with CSRF `state` verification.
   - `jose` HS256 signed `httpOnly`, `SameSite=Lax` session cookies.
   - AES-256-GCM server-side encryption for GitHub OAuth tokens (never exposed to browser or logs).
   - Explicit Demo Workspace + Public Repository URL scanner so evaluators can run real scans without OAuth credentials if unconfigured.

2. **Database Persistence**:
   - Primary local zero-config adapter using Node's native `node:sqlite` (`./data/deploydock.db`) with normalized tables (`users`, `sessions`, `scans`, `scan_logs`, `vulnerabilities`, `secrets_findings`, `generated_configs`) and indexed foreign keys.
   - Compatible schema abstraction ready for PostgreSQL/Neon (`DATABASE_URL`).

3. **Real Scanning Pipeline (Zero Source Persistence)**:
   - Fetches repository tree and manifest/config files in memory via GitHub REST API (paginated, rate-limit aware).
   - Multi-ecosystem analyzer: JavaScript/TypeScript, Python, Java, PHP, Go.
   - Real Google OSV batch API (`https://api.osv.dev/v1/querybatch` + vulnerability detail hydration) with TTL cache and honest severity fallback.
   - Context-aware Secrets Scanner with confidence scoring, false-positive suppression, allowlisting, and strict redaction.
   - Weighted deterministic Security Score Engine (Dependencies 35%, Secrets 25%, Configuration 20%, Docker 10%, Best Practices 10%).
   - AI Remediation Engine (Gemini / OpenAI with deterministic expert fallback grounded in real scan findings).
   - Framework-aware Deployment Studio (`Dockerfile`, `docker-compose.yml`, `nginx.conf`, `.dockerignore`, `.env.example`, `deploy.sh`, `README.md`) + verified ZIP package download.
   - Live Server-Sent Events (SSE) progress stream (`Fetching → Analyzing → Scanning → Scoring`).
