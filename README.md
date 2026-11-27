# DeployDock

**From Repository to Deployment — Secured, Scored & Shipped.**

DeployDock is a developer security and deployment readiness platform built with Next.js (App Router, TypeScript), Tailwind CSS, `node:sqlite`, Google OSV API integration, and a framework-aware container studio.

## Implemented Features
- **GitHub OAuth 2.0 + Interactive Demo & Public Scanner**:
  - Secure OAuth 2.0 login (`/api/auth/github`, `/api/auth/github/callback`) with CSRF `state` cookies, `jose` signed `httpOnly` sessions, and AES-256-GCM server-side token encryption.
  - Explicit **Interactive Demo Workspace** (`POST /api/auth/demo`) and **Public GitHub Repo Inspector** (`POST /api/repos/inspect`) so any public GitHub repository URL or `owner/repo` slug can be scanned immediately.
- **Multi-Ecosystem Repository Analyzer** (`src/engine/analyzer.ts`):
  - Parses dependencies and detects frameworks across **JavaScript/TypeScript** (`package.json`), **Python** (`requirements.txt`, `pyproject.toml`), **Go** (`go.mod`), **Java** (`pom.xml`, `build.gradle`), and **PHP** (`composer.json`).
  - Zero repository source code persisted on disk after scan completion.
- **Google OSV Vulnerability Scanner** (`src/engine/osv.ts`):
  - Batch-queries `https://api.osv.dev/v1/querybatch` and hydrates CVE aliases, CVSS/severity metadata, fixed versions, and reference links with TTL caching.
- **Context-Aware Secrets Scanner** (`src/engine/secrets.ts`):
  - Detects AWS keys, GitHub tokens, private keys, Stripe/Google/OpenAI/Slack keys, database URIs, and JWT secrets with placeholder filtering, `.deploydockignore` support, and strict redaction (`***REDACTED***`).
- **Weighted Security Scorecard** (`src/engine/scoring.ts`):
  - Deterministic 0–100 score and A–F grade across Dependencies (35%), Secrets Hygiene (25%), Configuration (20%), Docker Hardening (10%), and Best Practices (10%).
- **AI & Rule-Based Remediation Engine** (`src/engine/remediation.ts`):
  - Uses `GEMINI_API_KEY` or `OPENAI_API_KEY` when configured, with deterministic security-engineer fallback grounded in actual scan findings.
- **Deployment Configuration Studio & Verified ZIP** (`src/engine/config-gen.ts`, `src/engine/zip-export.ts`):
  - Generates tailored multi-stage non-root `Dockerfile`, `docker-compose.yml`, `nginx.conf`, `.dockerignore`, `.env.example`, `deploy.sh`, and `README.md`, then verifies ZIP integrity and computes SHA-256 before download.
- **Live SSE Progress & Scan History** (`src/app/api/scans/[id]/stream/route.ts`, `/scans`):
  - Streams `Fetching → Analyzing → Scanning → Scoring` progress with live logs and historical score deltas.

## Tech Stack
- **Frontend & API**: Next.js 15 (App Router, TypeScript), React 19, Tailwind CSS v4, Framer Motion, Lucide Icons
- **Security & Auth**: `jose` (HS256 JWT), Node `crypto` (AES-256-GCM), Zod validation, sliding-window rate limiting
- **Database**: Node built-in `node:sqlite` (`./data/deploydock.db`, WAL mode)
- **Packaging & Testing**: `jszip`, Vitest, Playwright

## Local Setup
1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy environment template (optional for Demo & Public Repo Scanner; required for GitHub OAuth / AI):
   ```bash
   cp .env.example .env.local
   ```
3. Run development server:
   ```bash
   npm run dev
   ```
4. Or run production build & server:
   ```bash
   npm run build
   npm run start
   ```

## Verification Commands
```bash
npm run typecheck
npm run lint
npm test
npm run build
npm run test:e2e
```
