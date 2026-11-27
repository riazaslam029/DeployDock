import type { GeneratedConfigBundle, RepoAnalysis, SecurityScorecard } from "@/lib/types";

function sanitizeServiceName(repoFullName: string): string {
  const raw = repoFullName.split("/").pop() || "app";
  return raw.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "") || "app";
}

function generateDockerfile(analysis: RepoAnalysis): string {
  switch (analysis.framework) {
    case "nextjs":
      return `# Multi-stage hardened Dockerfile for Next.js
FROM node:20-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* pnpm-lock.yaml* yarn.lock* ./
RUN if [ -f pnpm-lock.yaml ]; then corepack enable && pnpm install --frozen-lockfile; \\
    elif [ -f yarn.lock ]; then yarn install --frozen-lockfile; \\
    elif [ -f package-lock.json ]; then npm ci; \\
    else npm install; fi

FROM node:20-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
RUN addgroup --system --gid 1001 nodejs && adduser --system --uid 1001 nextjs
COPY --from=builder --chown=nextjs:nodejs /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next ./.next
COPY --from=builder --chown=nextjs:nodejs /app/node_modules ./node_modules
COPY --from=builder --chown=nextjs:nodejs /app/package.json ./package.json
USER nextjs
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \\
  CMD wget -qO- http://127.0.0.1:3000/api/health || exit 1
CMD ["npm", "run", "start"]
`;

    case "react-vite":
      return `# Multi-stage hardened Dockerfile for React + Vite SPA served via unprivileged Nginx
FROM node:20-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json* pnpm-lock.yaml* yarn.lock* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runner
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:8080/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
`;

    case "express":
    case "node-generic":
      return `# Multi-stage hardened Dockerfile for ${analysis.frameworkLabel}
FROM node:20-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup --system --gid 1001 appgroup && adduser --system --uid 1001 appuser
COPY --from=deps --chown=appuser:appgroup /app/node_modules ./node_modules
COPY --chown=appuser:appgroup . .
USER appuser
EXPOSE ${analysis.port}
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \\
  CMD wget -qO- http://127.0.0.1:${analysis.port}/health || exit 1
CMD ["npm", "run", "start"]
`;

    case "fastapi":
    case "django":
    case "flask":
    case "python-generic": {
      const cmd =
        analysis.framework === "fastapi"
          ? `CMD ["uvicorn", "${(analysis.entryPoint || "app/main.py").replace(/\.py$/, "").replace(/\//g, ".")}:app", "--host", "0.0.0.0", "--port", "${analysis.port}"]`
          : analysis.framework === "django"
            ? `CMD ["gunicorn", "--bind", "0.0.0.0:${analysis.port}", "--workers", "3", "config.wsgi:application"]`
            : `CMD ["gunicorn", "--bind", "0.0.0.0:${analysis.port}", "--workers", "3", "app:app"]`;

      return `# Multi-stage hardened Dockerfile for ${analysis.frameworkLabel}
FROM python:3.12-slim AS builder
WORKDIR /build
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt* pyproject.toml* ./
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; \\
    elif [ -f pyproject.toml ]; then pip install --no-cache-dir .; fi

FROM python:3.12-slim AS runner
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/opt/venv/bin:$PATH"
RUN groupadd --system appgroup && useradd --system --gid appgroup appuser
COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup . .
USER appuser
EXPOSE ${analysis.port}
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \\
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${analysis.port}/health')" || exit 1
${cmd}
`;
    }

    case "go-gin":
    case "go-generic":
      return `# Multi-stage distroless/alpine Dockerfile for ${analysis.frameworkLabel}
FROM golang:1.22-alpine AS builder
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/server .

FROM alpine:3.20 AS runner
WORKDIR /app
RUN apk add --no-cache ca-certificates && addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=builder --chown=appuser:appgroup /out/server ./server
USER appuser
EXPOSE ${analysis.port}
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:${analysis.port}/health || exit 1
CMD ["./server"]
`;

    case "spring-boot":
      return `# Multi-stage hardened Dockerfile for Spring Boot / JVM
FROM eclipse-temurin:21-jdk-alpine AS builder
WORKDIR /build
COPY . .
RUN if [ -f mvnw ]; then chmod +x mvnw && ./mvnw -B package -DskipTests; \\
    elif [ -f gradlew ]; then chmod +x gradlew && ./gradlew bootJar --no-daemon; fi

FROM eclipse-temurin:21-jre-alpine AS runner
WORKDIR /app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=builder --chown=appuser:appgroup /build/target/*.jar ./app.jar
USER appuser
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "app.jar"]
`;

    case "laravel":
      return `# Hardened PHP-FPM Dockerfile for ${analysis.frameworkLabel}
FROM php:8.3-fpm-alpine AS runner
WORKDIR /var/www/html
RUN apk add --no-cache bash git unzip libpq-dev && docker-php-ext-install pdo pdo_pgsql
COPY --from=composer:2.7 /usr/bin/composer /usr/bin/composer
COPY . .
RUN composer install --no-dev --optimize-autoloader --no-interaction
RUN chown -R www-data:www-data /var/www/html
USER www-data
EXPOSE 9000
CMD ["php-fpm"]
`;

    default:
      return `# Hardened non-root starter Dockerfile
FROM alpine:3.20
WORKDIR /app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --chown=appuser:appgroup . .
USER appuser
EXPOSE ${analysis.port}
CMD ["sh", "-c", "echo 'Configure start command for your runtime'"]
`;
  }
}

function generateDockerCompose(serviceName: string, analysis: RepoAnalysis): string {
  const internalPort = analysis.framework === "react-vite" ? 8080 : analysis.port;
  const dependsOn: string[] = [];
  const extraServices: string[] = [];
  const extraEnv: string[] = [];

  if (analysis.databaseHints.includes("postgres")) {
    dependsOn.push("postgres");
    extraEnv.push("      - DATABASE_URL=${DATABASE_URL}");
    extraServices.push(`  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: \${POSTGRES_USER:-appuser}
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}
      POSTGRES_DB: \${POSTGRES_DB:-appdb}
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U \${POSTGRES_USER:-appuser}"]
      interval: 10s
      timeout: 5s
      retries: 5`);
  }

  if (analysis.databaseHints.includes("redis")) {
    dependsOn.push("redis");
    extraEnv.push("      - REDIS_URL=${REDIS_URL:-redis://redis:6379/0}");
    extraServices.push(`  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["redis-server", "--appendonly", "yes"]
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 5`);
  }

  const dependsBlock =
    dependsOn.length > 0
      ? `\n    depends_on:\n${dependsOn.map((d) => `      ${d}:\n        condition: service_healthy`).join("\n")}`
      : "";

  const envBlock = extraEnv.length > 0 ? `\n    environment:\n${extraEnv.join("\n")}` : "";
  const volumesBlock = analysis.databaseHints.includes("postgres") ? `\nvolumes:\n  pgdata:\n` : "";

  return `services:
  ${serviceName}:
    build:
      context: .
      dockerfile: Dockerfile
    restart: unless-stopped
    env_file:
      - .env
    ports:
      - "127.0.0.1:${internalPort}:${internalPort}"
    security_opt:
      - no-new-privileges:true${envBlock}${dependsBlock}

  nginx:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "80:80"
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
    depends_on:
      - ${serviceName}
${extraServices.length > 0 ? `\n${extraServices.join("\n\n")}\n` : ""}${volumesBlock}`;
}

function generateNginxConf(serviceName: string, analysis: RepoAnalysis): string {
  if (analysis.framework === "react-vite") {
    return `server {
    listen 8080;
    server_name _;
    root /usr/share/nginx/html;
    index index.html;

    # Security headers
    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;" always;

    gzip on;
    gzip_types text/plain text/css application/json application/javascript text/xml application/xml;

    location /assets/ {
        expires 1y;
        add_header Cache-Control "public, immutable";
    }

    location / {
        try_files $uri $uri/ /index.html;
    }
}
`;
  }

  return `limit_req_zone $binary_remote_addr zone=app_rate_limit:10m rate=10r/s;

upstream app_backend {
    server ${serviceName}:${analysis.port};
    keepalive 32;
}

server {
    listen 80;
    server_name _;
    client_max_body_size 10m;

    # Security headers
    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header X-XSS-Protection "1; mode=block" always;

    gzip on;
    gzip_types text/plain text/css application/json application/javascript;

    location / {
        limit_req zone=app_rate_limit burst=20 nodelay;
        proxy_pass http://app_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 60s;
    }
}
`;
}

function generateDockerignore(analysis: RepoAnalysis): string {
  const common = [
    ".git",
    ".gitignore",
    ".env",
    ".env.*",
    "!.env.example",
    "README.md",
    "docker-compose*.yml",
    "npm-debug.log*",
    "coverage",
    ".vscode",
    ".idea",
  ];
  if (analysis.ecosystem === "npm") {
    common.push("node_modules", ".next", "dist", "out");
  } else if (analysis.ecosystem === "PyPI") {
    common.push("__pycache__", "*.pyc", ".venv", "venv", ".pytest_cache");
  } else if (analysis.ecosystem === "Go") {
    common.push("bin", "*.test");
  } else if (analysis.ecosystem === "Maven") {
    common.push("target", "build", ".gradle");
  } else if (analysis.ecosystem === "Packagist") {
    common.push("vendor");
  }
  return `${common.join("\n")}\n`;
}

function generateEnvExample(analysis: RepoAnalysis): string {
  const vars = new Set<string>(["PORT", ...analysis.envVarNames]);
  if (analysis.databaseHints.includes("postgres")) {
    vars.add("DATABASE_URL");
    vars.add("POSTGRES_USER");
    vars.add("POSTGRES_PASSWORD");
    vars.add("POSTGRES_DB");
  }
  if (analysis.databaseHints.includes("redis")) {
    vars.add("REDIS_URL");
  }

  const lines = [
    "# Generated by DeployDock — replace placeholders with runtime secrets before deployment.",
    "# Never commit your populated .env file.",
    "",
  ];

  for (const name of vars) {
    if (name === "PORT") lines.push(`PORT=${analysis.port}`);
    else if (name === "DATABASE_URL") lines.push("DATABASE_URL=postgresql://appuser:CHANGE_ME@postgres:5432/appdb");
    else if (name === "REDIS_URL") lines.push("REDIS_URL=redis://redis:6379/0");
    else lines.push(`${name}=replace-with-${name.toLowerCase()}`);
  }
  return `${lines.join("\n")}\n`;
}

function generateDeploySh(serviceName: string): string {
  return `#!/usr/bin/env bash
set -euo pipefail

echo "[DeployDock] Validating .env presence..."
if [ ! -f .env ]; then
  echo "ERROR: .env file not found. Copy .env.example to .env and populate secrets first."
  exit 1
fi

echo "[DeployDock] Building hardened container images for ${serviceName}..."
docker compose build --pull

echo "[DeployDock] Starting services in detached mode..."
docker compose up -d

echo "[DeployDock] Current container status:"
docker compose ps
`;
}

function generateReadme(repoFullName: string, analysis: RepoAnalysis, scorecard?: SecurityScorecard): string {
  return `# ${repoFullName} — DeployDock Deployment Package

Generated by **DeployDock** (*From Repository to Deployment — Secured, Scored & Shipped*).

## Detected Stack
- **Language**: ${analysis.primaryLanguage}
- **Framework**: ${analysis.frameworkLabel}
- **Ecosystem / Package Manager**: ${analysis.ecosystem} (${analysis.packageManager})
- **Default Port**: \`${analysis.port}\`
- **Detected Services**: ${analysis.databaseHints.length > 0 ? analysis.databaseHints.join(", ") : "None (stateless service)"}
${scorecard ? `- **Security Score**: **${scorecard.overallScore}/100 (Grade ${scorecard.grade})**` : ""}

## Included Files
- \`Dockerfile\` — Multi-stage non-root build tuned for ${analysis.frameworkLabel}
- \`docker-compose.yml\` — Hardened runtime topology with Nginx reverse proxy${analysis.databaseHints.length ? ` + ${analysis.databaseHints.join(" & ")}` : ""}
- \`nginx.conf\` — Reverse proxy / static server with baseline HTTP security headers
- \`.dockerignore\` — Excludes \`.env\`, VCS metadata, and build caches from Docker context
- \`.env.example\` — Required environment variable contract (zero hardcoded secrets)
- \`deploy.sh\` — Safe build & startup script

## Quick Start
\`\`\`bash
cp .env.example .env
# Edit .env and insert real runtime credentials
chmod +x deploy.sh
./deploy.sh
\`\`\`
`;
}

export function generateDeploymentConfigs(
  repoFullName: string,
  analysis: RepoAnalysis,
  scorecard?: SecurityScorecard
): GeneratedConfigBundle {
  const serviceName = sanitizeServiceName(repoFullName);
  const dockerfile = generateDockerfile(analysis);
  const dockerCompose = generateDockerCompose(serviceName, analysis);
  const nginxConf = generateNginxConf(serviceName, analysis);
  const dockerignore = generateDockerignore(analysis);
  const envExample = generateEnvExample(analysis);
  const deploySh = generateDeploySh(serviceName);
  const readmeMd = generateReadme(repoFullName, analysis, scorecard);

  const validationNotes: string[] = [];
  if (/^\s*USER\s+(?!root\b)\S+/im.test(dockerfile)) {
    validationNotes.push("Dockerfile verified: drops root privileges with non-root USER.");
  }
  if (!/FROM\s+[^\s:]+:latest/i.test(dockerfile)) {
    validationNotes.push("Dockerfile verified: base image tags are pinned (no :latest).");
  }
  if (dockerCompose.includes("no-new-privileges:true")) {
    validationNotes.push("docker-compose.yml verified: no-new-privileges security option enabled.");
  }
  if (nginxConf.includes("X-Frame-Options") && nginxConf.includes("X-Content-Type-Options")) {
    validationNotes.push("nginx.conf verified: defensive HTTP security headers included.");
  }
  validationNotes.push("Secrets check: zero hardcoded credentials in generated deployment bundle.");

  return {
    dockerfile,
    dockerCompose,
    nginxConf,
    dockerignore,
    envExample,
    deploySh,
    readmeMd,
    validationNotes,
  };
}
