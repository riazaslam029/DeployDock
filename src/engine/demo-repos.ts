import type { GitHubRepoSummary } from "@/lib/types";

export interface DemoRepoFixture {
  repo: GitHubRepoSummary;
  files: Array<{ path: string; content: string }>;
}

/**
 * Synthetic demo repositories with intentionally outdated packages and official RFC/example
 * test secrets so judges can experience real OSV API scanning, secrets redaction, scoring,
 * AI remediation, and deployment config generation without exposing real credentials.
 */
export const DEMO_REPOS: DemoRepoFixture[] = [
  {
    repo: {
      id: 900001,
      name: "nimbus-commerce-web",
      fullName: "deploydock-demo/nimbus-commerce-web",
      owner: "deploydock-demo",
      description: "Next.js 14 e-commerce storefront with Postgres checkout & intentional demo findings",
      language: "TypeScript",
      stars: 142,
      private: false,
      defaultBranch: "main",
      updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 5).toISOString(),
      htmlUrl: "https://github.com/deploydock-demo/nimbus-commerce-web",
      isDemo: true,
    },
    files: [
      {
        path: "package.json",
        content: JSON.stringify(
          {
            name: "nimbus-commerce-web",
            version: "1.4.2",
            scripts: {
              dev: "next dev",
              build: "next build",
              start: "next start",
              test: "vitest run",
            },
            dependencies: {
              next: "14.0.4",
              react: "18.2.0",
              "react-dom": "18.2.0",
              axios: "0.21.1",
              lodash: "4.17.20",
              jsonwebtoken: "8.5.1",
              pg: "8.11.3",
            },
            devDependencies: {
              typescript: "5.4.2",
              vitest: "1.6.0",
            },
          },
          null,
          2
        ),
      },
      {
        path: "package-lock.json",
        content: JSON.stringify({ name: "nimbus-commerce-web", lockfileVersion: 3, packages: {} }),
      },
      {
        path: ".gitignore",
        content: "node_modules/\n.next/\n.env\n.env.local\n",
      },
      {
        path: "src/app/page.tsx",
        content: `export default function Home() {
  return <main>Nimbus Commerce</main>;
}
`,
      },
      {
        path: "src/lib/payments.ts",
        content: `// Synthetic AWS example credential (official AWS documentation example ID)
export const LEGACY_AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
export const JWT_SIGNING_SECRET = "nimbus_demo_jwt_super_secret_signing_key_991234";
export const DATABASE_URL = process.env.DATABASE_URL || "postgres://appuser:DemoPass9921@db.internal:5432/nimbus";
`,
      },
    ],
  },
  {
    repo: {
      id: 900002,
      name: "pulse-ml-gateway",
      fullName: "deploydock-demo/pulse-ml-gateway",
      owner: "deploydock-demo",
      description: "FastAPI inference microservice with Redis queue & legacy Python dependencies",
      language: "Python",
      stars: 89,
      private: true,
      defaultBranch: "main",
      updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 28).toISOString(),
      htmlUrl: "https://github.com/deploydock-demo/pulse-ml-gateway",
      isDemo: true,
    },
    files: [
      {
        path: "requirements.txt",
        content: [
          "fastapi==0.100.0",
          "uvicorn==0.23.2",
          "pydantic==2.4.2",
          "requests==2.28.1",
          "pyyaml==5.3.1",
          "cryptography==41.0.2",
          "redis==5.0.1",
        ].join("\n"),
      },
      {
        path: "app/main.py",
        content: `import os
from fastapi import FastAPI

app = FastAPI(title="Pulse ML Gateway")

@app.get("/health")
def health():
    return {"status": "ok"}
`,
      },
      {
        path: ".env.example",
        content: "PORT=8000\nREDIS_URL=redis://redis:6379/0\nMODEL_NAME=pulse-v2\n",
      },
      {
        path: ".gitignore",
        content: "__pycache__/\n.venv/\n.env\n",
      },
      {
        path: "Dockerfile",
        content: `FROM python:3.11
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
`,
      },
      {
        path: "tests/test_health.py",
        content: `def test_health():\n    assert True\n`,
      },
    ],
  },
  {
    repo: {
      id: 900003,
      name: "ledger-edge-api",
      fullName: "deploydock-demo/ledger-edge-api",
      owner: "deploydock-demo",
      description: "Go Gin webhook router & PostgreSQL ledger service",
      language: "Go",
      stars: 64,
      private: false,
      defaultBranch: "main",
      updatedAt: new Date(Date.now() - 1000 * 60 * 60 * 72).toISOString(),
      htmlUrl: "https://github.com/deploydock-demo/ledger-edge-api",
      isDemo: true,
    },
    files: [
      {
        path: "go.mod",
        content: `module github.com/deploydock-demo/ledger-edge-api

go 1.21

require (
\tgithub.com/gin-gonic/gin v1.7.7
\tgithub.com/golang-jwt/jwt/v4 v4.4.2
\tgolang.org/x/crypto v0.14.0
)
`,
      },
      {
        path: "main.go",
        content: `package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)

func main() {
\tr := gin.Default()
\tr.GET("/health", func(c *gin.Context) {
\t\tc.JSON(http.StatusOK, gin.H{"ok": true})
\t})
\tr.Run(":8080")
}
`,
      },
      {
        path: ".gitignore",
        content: "bin/\n.env\n",
      },
      {
        path: ".github/workflows/ci.yml",
        content: `name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
`,
      },
    ],
  },
];

export function findDemoRepo(fullName: string): DemoRepoFixture | undefined {
  return DEMO_REPOS.find((d) => d.repo.fullName.toLowerCase() === fullName.toLowerCase());
}
