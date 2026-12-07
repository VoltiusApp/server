#!/usr/bin/env bash
# Deploy sha-<short> one instance at a time. See docs/runbooks/deploy-server.md, "Rolling deploy".
#   scripts/rolling-deploy.sh [--dry-run] sha-<short>
set -euo pipefail

TREE=${TREE:-$(cd "$(dirname "$0")/.." && pwd)}
ENV_FILE=$TREE/.env.prod
IMAGE=${IMAGE:-ghcr.io/voltiusapp/voltius-server}
PUBLIC_HEALTH=${PUBLIC_HEALTH:-https://api.voltius.app/health}
READY_WITHIN=${READY_WITHIN:-120}
DRY_RUN=0

log() { echo "[rolling-deploy] $*"; }
die() { echo "[rolling-deploy] error: $*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then echo "would run: $*"; else "$@"; fi; }
compose() { docker compose -p voltius --env-file "$ENV_FILE" -f "$TREE/compose.prod.yml" "$@"; }
# Only these two keys are ever read: the file holds every production secret.
env_value() { grep -m1 "^$1=" "$ENV_FILE" | cut -d= -f2- || true; }
set_tag() { run sed -i "s/^SERVER_TAG=.*/SERVER_TAG=$1/" "$ENV_FILE"; }

port_of() { case "$1" in server) echo 14373 ;; server-b) echo 14374 ;; esac; }

status_of() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" || true; }

# /ready, then the same checks as the runbook's Verify step, on the instance's own port.
instance_passes() {
  local base deadline=$((SECONDS + READY_WITHIN))
  base=http://127.0.0.1:$(port_of "$1")
  until [ "$(status_of "$base/ready")" = 200 ]; do
    [ "$SECONDS" -lt "$deadline" ] || { log "$1: /ready not 200 after ${READY_WITHIN}s"; return 1; }
    sleep 2
  done
  [ "$(status_of "$base/health")" = 200 ] || { log "$1: /health not 200"; return 1; }
  [ "$(status_of "$base/v1/billing/subscription")" = 401 ] || { log "$1: /v1/billing/subscription not 401"; return 1; }
}

recreate() {
  local service=$1 profile=()
  [ "$service" = server-b ] && profile=(--profile multi)
  run compose "${profile[@]}" up -d --no-deps "$service"
}

deploy_instance() {
  local service=$1 tag=$2 previous=$3
  log "recreating $service on $tag"
  recreate "$service"
  if [ "$DRY_RUN" = 1 ]; then
    echo "would wait for 127.0.0.1:$(port_of "$service")/ready, /health 200 and /v1/billing/subscription 401"
    return
  fi
  instance_passes "$service" && return
  log "$service failed its checks on $tag; putting it back on $previous"
  set_tag "$previous"
  recreate "$service"
  instance_passes "$service" || log "$service also fails on $previous: look at it now"
  die "stopped after $service failed. Any instance recreated before it still runs $tag: run this script with $previous to bring it back"
}

main() {
  if [ "${1:-}" = --dry-run ]; then DRY_RUN=1; shift; fi
  local tag=${1:-} previous instances=(server)
  [[ "$tag" =~ ^sha-[0-9a-f]{7,40}$ ]] || die "usage: $0 [--dry-run] sha-<short>"
  [ -r "$ENV_FILE" ] || die "$ENV_FILE is not readable"
  previous=$(env_value SERVER_TAG)
  [ -n "$previous" ] || die "SERVER_TAG is unset in $ENV_FILE"
  # Turning the second instance on is a separate decision: only one that already exists is redeployed.
  if [ "$(env_value ALLOW_MULTIPLE_INSTANCES)" = true ] && docker inspect voltius-server-b >/dev/null 2>&1; then
    instances+=(server-b)
  fi
  log "leaving $previous for $tag; instances: ${instances[*]}"

  local platforms
  platforms=$(docker buildx imagetools inspect "$IMAGE:$tag" | grep -o 'linux/\(amd64\|arm64\)' | sort -u | tr '\n' ' ')
  [ "$platforms" = "linux/amd64 linux/arm64 " ] || die "$IMAGE:$tag is not published for both linux/amd64 and linux/arm64 (found: ${platforms:-nothing})"
  log "pulling $IMAGE:$tag"
  SERVER_TAG=$tag run compose pull -q server

  set_tag "$tag"
  for service in "${instances[@]}"; do
    deploy_instance "$service" "$tag" "$previous"
  done

  if [ "$DRY_RUN" = 1 ]; then
    echo "would check 127.0.0.1:14372/health and $PUBLIC_HEALTH"
    return
  fi
  [ "$(status_of http://127.0.0.1:14372/health)" = 200 ] || die "/health through voltius-lb is not 200"
  [ "$(status_of "$PUBLIC_HEALTH")" = 200 ] || die "$PUBLIC_HEALTH is not 200"
  log "done: ${instances[*]} on $tag. Re-pack the secrets bundle (deploy-server.md, step 6)"
}

main "$@"
