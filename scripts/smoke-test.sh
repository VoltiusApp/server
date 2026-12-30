#!/usr/bin/env bash
# Starts a server image with the self-hosting compose.yml and an empty database, then checks that
# it migrates, becomes ready and keeps closed what has to be closed.
# Usage: scripts/smoke-test.sh <image>
set -euo pipefail

image=${1:?usage: $0 <image>}
export HOST_PORT=${HOST_PORT:-14390}
export JWT_SECRET=smoke-test-secret-that-protects-nothing
export COMPOSE_PROJECT_NAME="voltius-smoke-$$"
base="http://127.0.0.1:${HOST_PORT}"
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)

# Its own container names, so the test can run beside a real stack.
cat > "$work/override.yml" <<YAML
services:
  db:
    container_name: ${COMPOSE_PROJECT_NAME}-db
  server:
    image: ${image}
    pull_policy: never
    container_name: ${COMPOSE_PROJECT_NAME}-server
YAML

# --env-file keeps a .env in the checkout from changing what is tested.
: > "$work/empty.env"
compose() { docker compose --env-file "$work/empty.env" -f "$root/compose.yml" -f "$work/override.yml" "$@"; }

trap 'compose down -v >/dev/null 2>&1; rm -rf "$work"' EXIT

fail() {
  echo "FAIL: $1"
  compose logs server
  exit 1
}

# expect <description> <status> <curl args...>
expect() {
  local what=$1 want=$2 got
  shift 2
  got=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$@") || true
  [ "$got" = "$want" ] || fail "$what: expected $want, got $got"
  echo "ok: $what"
}

compose up -d >/dev/null 2>&1 || fail "the stack does not start"
for _ in $(seq 60); do
  curl -sf -o /dev/null -m 2 "$base/ready" && break
  sleep 1
done

expect "ready with a migrated database" 200 "$base/ready"
expect "health answers" 200 "$base/health"
meta=$(curl -s -m 10 "$base/v1/meta") || true
[[ $meta == *'"self_hosted":true'* ]] || fail "not in self-hosted mode"
echo "ok: self-hosted mode"
expect "sync refuses visitors" 401 "$base/v1/sync/devices"
expect "admin API is off without ADMIN_SECRET" 503 "$base/v1/admin/overview"
