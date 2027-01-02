#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_ARG="${1:-}"
FRONTEND_ARG="${2:-}"

echo "[verify-deploy] Validating docker compose configs..."
docker compose -f "$REPO_ROOT/docker-compose.yml" config >/dev/null
echo "  OK: docker-compose.yml"

SECRET_KEY="${SECRET_KEY:-ci-dummy-secret-key-for-config-check}" \
POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-ci-dummy-postgres-password-for-config-check}" \
  docker compose -f "$REPO_ROOT/docker-compose.prod.yml" config >/dev/null
echo "  OK: docker-compose.prod.yml"

SECRET_KEY="${SECRET_KEY:-ci-dummy-secret-key-for-config-check}" \
POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-ci-dummy-postgres-password-for-config-check}" \
  docker compose -f "$REPO_ROOT/docker-compose.prod.cn.yml" config >/dev/null
echo "  OK: docker-compose.prod.cn.yml"

SECRET_KEY="${SECRET_KEY:-ci-dummy-secret-key-for-config-check}" \
POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-ci-dummy-postgres-password-for-config-check}" \
REDIS_PASSWORD="${REDIS_PASSWORD:-ci-dummy-redis-password-for-config-check}" \
  docker compose -f "$REPO_ROOT/docker-compose.hardened.yml" config >/dev/null
echo "  OK: docker-compose.hardened.yml"

if [ -d "$REPO_ROOT/frontend/dist" ]; then
  echo "[verify-deploy] Checking frontend/dist bundle guards..."
  node "$REPO_ROOT/frontend/scripts/check_dist_cycles.mjs" --dist "$REPO_ROOT/frontend/dist"
else
  echo "[verify-deploy] Skipping frontend/dist check (directory not found)."
fi

normalize_health_url() {
  local raw="$1"
  local suffix="$2"
  local trimmed="${raw%/}"
  case "$trimmed" in
    *"$suffix") printf '%s' "$trimmed" ;;
    *) printf '%s%s' "$trimmed" "$suffix" ;;
  esac
}

if [ -n "$BACKEND_ARG" ]; then
  BACKEND_HEALTH_URL="$(normalize_health_url "$BACKEND_ARG" "/health")"
  echo "[verify-deploy] Checking backend health: $BACKEND_HEALTH_URL"
  curl -fsS --max-time 10 "$BACKEND_HEALTH_URL" >/dev/null
  echo "  OK: backend /health"
fi

if [ -n "$FRONTEND_ARG" ]; then
  FRONTEND_HEALTH_URL="$(normalize_health_url "$FRONTEND_ARG" "/healthz")"
  echo "[verify-deploy] Checking frontend health: $FRONTEND_HEALTH_URL"
  curl -fsS --max-time 10 "$FRONTEND_HEALTH_URL" >/dev/null
  echo "  OK: frontend /healthz"
fi

echo "[verify-deploy] All checks passed."
