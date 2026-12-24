#!/usr/bin/env bash
# End-to-end test of the complete Meridian stack.
#
# Builds and starts every service (PostgreSQL, MongoDB, API, dashboard) plus
# a mock upstream API on a private network and a real meridian-agent, then:
#   1. go test -tags e2e ./e2e   drives the scenarios through the agent and
#                                checks the ranked causes through the API;
#   2. node e2e/ui/incidents.mjs checks the dashboard shows them (skipped
#                                when MERIDIAN_E2E_UI=0).
#
# Environment: COMPOSE_FILE (extra compose files, colon-separated) and
# KEEP=1 to leave the stack running afterwards. Artifacts go to e2e-artifacts/.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-meridian-e2e}
export COMPOSE_FILE=${COMPOSE_FILE:-docker-compose.yml:e2e/compose.e2e.yml}
artifacts=e2e-artifacts
mkdir -p "$artifacts"

finish() {
  status=$?
  docker compose logs --no-color api agent mockapi > "$artifacts/compose.log" 2>&1 || true
  if [ "$status" -ne 0 ]; then
    echo "e2e failed; last service logs:"
    tail -n 60 "$artifacts/compose.log" || true
  fi
  if [ "${KEEP:-0}" != 1 ]; then
    docker compose --profile agent down -v --remove-orphans > /dev/null 2>&1 || true
  fi
  exit "$status"
}
trap finish EXIT

# Start from empty databases every time, so runs are independent.
docker compose --profile agent down -v --remove-orphans > /dev/null 2>&1 || true
docker compose up -d --build --wait postgres mongo api dashboard mockapi
docker compose build agent
for _ in $(seq 60); do
  curl -fsS http://localhost:8080/readyz > /dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://localhost:8080/readyz
echo

MERIDIAN_E2E_FACTS="$PWD/$artifacts/facts.json" go test -tags e2e -count=1 -v -timeout 20m ./e2e/

if [ "${MERIDIAN_E2E_UI:-1}" != 0 ]; then
  node e2e/ui/incidents.mjs "$artifacts/facts.json" "$artifacts"
fi
