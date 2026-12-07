#!/usr/bin/env bash
# Deploy sha-<short> one instance at a time. See docs/runbooks/deploy-server.md, "Rolling deploy".
#   scripts/rolling-deploy.sh [--dry-run] sha-<short>
set -Eeuo pipefail

TREE=${TREE:-$(cd "$(dirname "$0")/.." && pwd)}
ENV_FILE=$TREE/.env.prod
COMPOSE_FILE=${COMPOSE_FILE:-$TREE/compose.prod.yml}
PROJECT=${PROJECT:-voltius}
PORT_A=${PORT_A:-14373}
PORT_B=${PORT_B:-14374}
LB_PORT=${LB_PORT:-14372}
B_CONTAINER=${B_CONTAINER:-voltius-server-b}
IMAGE=${IMAGE:-ghcr.io/voltiusapp/voltius-server}
PUBLIC_HEALTH=${PUBLIC_HEALTH:-https://api.voltius.app/health}
READY_WITHIN=${READY_WITHIN:-120}
TAG_RE='^sha-[0-9a-f]{7,40}$'
DRY_RUN=0
multi=0 tag="" previous="" current=""
deployed=()

# shellcheck source=scripts/env-file.sh
. "$(dirname "${BASH_SOURCE[0]}")/env-file.sh"

log() { echo "[rolling-deploy] $*"; }
die() { echo "[rolling-deploy] error: $*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then echo "would run: $*"; else "$@"; fi; }
compose() { docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"; }
set_tag() { run sed -i -E "s/^[[:space:]]*SERVER_TAG[[:space:]]*=.*/SERVER_TAG=$1/" "$ENV_FILE"; }

port_of() { case "$1" in server) echo "$PORT_A" ;; server-b) echo "$PORT_B" ;; esac; }
other_of() { case "$1" in server) echo server-b ;; server-b) echo server ;; esac; }
status_of() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" || true; }
is_ready() { [ "$(status_of "http://127.0.0.1:$(port_of "$1")/ready")" = 200 ]; }

instance_passes() {
  local base deadline=$((SECONDS + READY_WITHIN))
  base=http://127.0.0.1:$(port_of "$1")
  until is_ready "$1"; do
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

b_serving() {
  [ "$(docker inspect --type container -f '{{.State.Running}}' "$B_CONTAINER" 2>/dev/null)" = true ] && is_ready server-b
}

rollback() {
  trap - ERR INT TERM
  set +e
  log "$1"
  set_tag "$previous"
  if [ -n "$current" ]; then
    log "putting $current back on $previous"
    recreate "$current"
    [ "$DRY_RUN" = 1 ] || instance_passes "$current" || log "$current also fails on $previous: look at it now"
  fi
  if [ ${#deployed[@]} -gt 0 ]; then
    log "${deployed[*]} passed on $tag and stays on it on purpose, although .env.prod says $previous again"
    log "retry with: $0 $tag    or put ${deployed[*]} back with: $0 $previous"
  fi
  exit 1
}

deploy_instance() {
  local service=$1 other
  other=$(other_of "$service")
  if [ "$multi" = 1 ] && ! is_ready "$other"; then
    rollback "$other is not ready on 127.0.0.1:$(port_of "$other"); not taking $service down as well"
  fi
  current=$service
  log "recreating $service on $tag"
  recreate "$service"
  if [ "$DRY_RUN" = 1 ]; then
    echo "would wait for 127.0.0.1:$(port_of "$service")/ready, /health 200 and /v1/billing/subscription 401"
  elif ! instance_passes "$service"; then
    rollback "$service failed its checks on $tag"
  fi
  deployed+=("$service")
  current=""
}

final_check() {
  [ "$(status_of "$1")" = 200 ] && return
  log "$1 is not 200. Nothing was rolled back: ${deployed[*]} run $tag and passed on their own ports, and .env.prod says $tag"
  die "$2. Once it answers, re-pack the secrets bundle (deploy-server.md, step 6); to go back instead, run: $0 $previous"
}

main() {
  if [ "${1:-}" = --dry-run ]; then DRY_RUN=1; shift; fi
  tag=${1:-}
  local instances=(server) manifest platforms
  [[ "$tag" =~ $TAG_RE ]] || die "usage: $0 [--dry-run] sha-<short>"
  [ -r "$ENV_FILE" ] || die "$ENV_FILE is not readable"
  previous=$(env_value "$ENV_FILE" SERVER_TAG)
  [[ "$previous" =~ $TAG_RE ]] || die "SERVER_TAG in $ENV_FILE is '$previous', not sha-<short>: set it by hand first"
  if multi_instances_on "$ENV_FILE"; then
    if b_serving; then
      instances+=(server-b)
      multi=1
    else
      log "leaving server-b alone: $B_CONTAINER is not running or 127.0.0.1:$PORT_B/ready is not 200"
    fi
  fi
  if [ "$multi" = 1 ] && ! is_ready server; then
    die "server is not ready on 127.0.0.1:$PORT_A; recreating either instance now would leave nothing serving"
  fi
  log "leaving $previous for $tag; instances: ${instances[*]}"

  manifest=$(docker buildx imagetools inspect "$IMAGE:$tag" 2>&1) || die "cannot inspect $IMAGE:$tag: $manifest"
  platforms=$(grep -o 'linux/\(amd64\|arm64\)' <<<"$manifest" | sort -u | tr '\n' ' ') || true
  [ "$platforms" = "linux/amd64 linux/arm64 " ] || die "$IMAGE:$tag is not published for both linux/amd64 and linux/arm64 (found: ${platforms:-nothing})"
  log "pulling $IMAGE:$tag"
  SERVER_TAG=$tag run compose pull -q server

  trap 'rollback "a command failed, or the deploy was interrupted (line $LINENO)"' ERR INT TERM
  set_tag "$tag"
  for service in "${instances[@]}"; do
    deploy_instance "$service"
  done
  trap - ERR INT TERM

  if [ "$DRY_RUN" = 1 ]; then
    echo "would check 127.0.0.1:$LB_PORT/health and $PUBLIC_HEALTH"
    return
  fi
  final_check "http://127.0.0.1:$LB_PORT/health" "Look at the load balancer: docker compose -p $PROJECT -f $COMPOSE_FILE logs lb"
  final_check "$PUBLIC_HEALTH" "Look at the tunnel (docker logs cloudflared-tunnel) and Cloudflare"
  log "done: ${instances[*]} on $tag. Re-pack the secrets bundle (deploy-server.md, step 6)"
}

main "$@"
