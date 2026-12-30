#!/usr/bin/env bash
set -euo pipefail
# Run from the repository root on a clean runner with Docker Compose, Node 24 and OpenSSL.
# Inputs: docker-compose.yml, backend/ and frontend/ Dockerfiles, smoke.spec.ts and samples/eml/.
export COMPOSE_PROJECT_NAME="phishlab-check-$$"
export FRONTEND_PORT=18080 BACKEND_PORT=18000 FRONTEND_BIND=127.0.0.1
export CORS_ORIGINS=http://127.0.0.1:18080 E2E_BASE_URL=http://127.0.0.1:18080
export BOOTSTRAP_ADMIN_USERNAME=reviewadmin E2E_ADMIN_USERNAME=reviewadmin
export BOOTSTRAP_ADMIN_EMAIL=reviewadmin@example.com
export POSTGRES_PASSWORD="$(openssl rand -hex 24)" SECRET_KEY="$(openssl rand -hex 48)"
export BOOTSTRAP_ADMIN_PASSWORD="Az!7$(openssl rand -hex 24)" E2E_ADMIN_PASSWORD=""
export E2E_ADMIN_PASSWORD="$BOOTSTRAP_ADMIN_PASSWORD"
export VIRUSTOTAL_API_KEY='' ABUSEIPDB_API_KEY=''
mkdir capture
trap 'docker compose down -v --remove-orphans' EXIT
docker compose version
docker compose up --build -d --wait --wait-timeout 200
docker compose ps --format '{{.Service}} {{.State}} {{.Health}}' | sort | tee capture/services.txt
test "$(grep -c 'running healthy' capture/services.txt)" = 5
curl -fsS "$E2E_BASE_URL/api/v1/system/health" | jq -e '{status,database,version,timestamp} | select(.status=="ok" and .database=="ok")' | tee capture/health.json
(
  cd frontend
  npm ci --no-audit --no-fund
  npx playwright install --with-deps chromium > /dev/null
  npx playwright --version
  PLAYWRIGHT_JUNIT_OUTPUT_NAME=../capture/browser.xml npx playwright test --reporter=list,junit --retries=0
)
node evidence/scripts/investigate.cjs
git rev-parse HEAD
date -u
