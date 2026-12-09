#!/usr/bin/env bash
# The multi-instance smoke checks, against compose.multi.yml. Every client runs in a container.
#   SERVER_IMAGE=ghcr.io/voltiusapp/voltius-server:sha-<short> scripts/multi-instance-smoke.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROJECT=${MULTI_PROJECT:-voltius-multi-smoke}
CLIENT_IMAGE=$PROJECT-client
WORK=$(mktemp -d)
FAILS=0
export SERVER_IMAGE="${SERVER_IMAGE:?set SERVER_IMAGE to the image under test}"

log() { echo "[smoke] $*"; }
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
expect() { local what=$1; shift; if "$@" >/dev/null; then pass "$what"; else fail "$what"; fi; }
compose() { docker compose -p "$PROJECT" -f "$ROOT/compose.multi.yml" "$@"; }
sql() { compose exec -T db psql -U voltius -d voltius -tAq -v ON_ERROR_STOP=1 -c "$1"; }
uuid() { cat /proc/sys/kernel/random/uuid; }

# Prints the query's first result that is neither empty nor 0, or fails after $1 seconds.
sql_until() {
  local deadline=$((SECONDS + $1)) out
  until out=$(sql "$2") && [ -n "$out" ] && [ "$out" != 0 ]; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.5
  done
  echo "$out"
}

cleanup() {
  docker ps -aq --filter "label=$PROJECT" | xargs -r docker rm -f >/dev/null
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker image rm "$CLIENT_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ready() { compose exec -T "$1" wget -qO- http://127.0.0.1:8080/ready >/dev/null 2>&1; }

both_ready() {
  compose start server-a server-b >/dev/null
  local deadline=$((SECONDS + 90))
  until ready server-a && ready server-b; do
    [ "$SECONDS" -lt "$deadline" ] || { log "instances not ready"; return 1; }
    sleep 1
  done
  # Caddy marks an upstream healthy after its next /ready probe.
  sleep 3
}

service_of() { local url=${1#http://}; echo "${url%:8081}"; }

# Business users sharing one team; the first owns it.
seed_team() {
  local team users=() members=() u
  team=$(uuid)
  for u in "$@"; do
    users+=("('$u', '$u@smoke.local', gen_random_uuid(), 'smoke', 'smoke', 'smoke-${u:0:8}', 'business')")
    members+=("('$team', '$u')")
  done
  sql "INSERT INTO users (id, email, account_id, auth_hash, public_key, handle, subscription_tier)
         VALUES $(IFS=,; echo "${users[*]}");
       INSERT INTO teams (id, name, owner_id) VALUES ('$team', 'smoke', '$1');
       INSERT INTO team_members (team_id, user_id) VALUES $(IFS=,; echo "${members[*]}");" >/dev/null
}

client() {
  local name=$PROJECT-$1; shift
  docker rm -f "$name" >/dev/null 2>&1 || true
  JWT_SECRET=$JWT docker run -d --name "$name" --label "$PROJECT" --network "${PROJECT}_default" -e JWT_SECRET \
    -v "$ROOT/scripts/multi-instance-smoke.py:/smoke.py:ro" -v "$WORK:/work:ro" "$CLIENT_IMAGE" python /smoke.py "$@" >/dev/null
}

await_line() {
  local name=$PROJECT-$1 deadline=$((SECONDS + $3))
  until docker logs "$name" 2>&1 | grep -q "^$2"; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ] || [ "$SECONDS" -ge "$deadline" ]; then
      docker logs "$name" 2>&1 | tail -20 >&2
      return 1
    fi
    sleep 0.5
  done
}

finished() {
  local name=$PROJECT-$1 code
  code=$(docker wait "$name")
  [ "$code" = 0 ] || docker logs "$name" 2>&1 | tail -20 >&2
  return "$code"
}

check_cross_instance_event() {
  local u t; u=$(uuid); t=$(uuid)
  seed_team "$u" "$t"
  client cross cross "$u" "$t"
  expect "a stream on A hears an event caused on B" finished cross
}

check_forwarded_for() {
  local u; u=$(uuid)
  seed_team "$u"
  client forwarded forwarded "$u"
  finished forwarded || true
  if sql_until 10 "SELECT count(*) FROM rate_limit_counters WHERE bucket = 'auth' AND key = '203.0.113.7'" >/dev/null; then
    pass "the client address reaches the server through the load balancer"
  else
    fail "the client address reaches the server through the load balancer (keys seen: $(sql "SELECT string_agg(key, ' ') FROM rate_limit_counters WHERE bucket = 'auth'"))"
  fi
}

check_drain_with_stream() {
  local u t holder other
  u=$(uuid); t=$(uuid)
  seed_team "$u" "$t"
  client drain drain-sse "$u" "$t" 45
  await_line drain U_OPEN 20 || { fail "a stream survives its instance stopping (never opened)"; return; }
  holder=$(sql_until 15 "SELECT i.internal_url FROM presence_streams s JOIN server_instances i ON i.id = s.instance_id
                          WHERE s.user_id = '$u' AND s.closed_at IS NULL") \
    || { fail "a stream survives its instance stopping (no instance holds it)"; return; }
  holder=$(service_of "$holder")
  if [ "$holder" = server-a ]; then other=server-b; else other=server-a; fi
  echo "http://$other:8080" > "$WORK/observer"
  await_line drain READY 20 || { fail "a stream survives its instance stopping (observer never opened)"; return; }
  log "stopping $holder, which holds the stream"
  compose stop "$holder" >/dev/null
  touch "$WORK/stopped"
  # Read while the client still holds the stream: its exit closes the row.
  expect "the stream reconnected to $other" sql_until 15 "SELECT count(*) FROM presence_streams s JOIN server_instances i
    ON i.id = s.instance_id WHERE s.user_id = '$u' AND s.closed_at IS NULL AND i.internal_url = 'http://$other:8081'"
  expect "no failed request and no offline while $holder drained" finished drain
}

check_terminal() {
  local host guest session owner killed
  host=$(uuid); guest=$(uuid); session=$(uuid)
  seed_team "$host" "$guest"
  sql "INSERT INTO terminal_sessions (id, host_user_id, connection_name, visibility) VALUES ('$session', '$host', 'smoke', 'direct');
       INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ('$session', '$guest', '$host');" >/dev/null
  client terminal terminal "$session" "$host" "$guest"
  if await_line terminal FLOWING 60; then pass "terminal frames flow both ways, host on A and guest on B"; else fail "terminal frames flow both ways"; return; fi

  compose stop server-a >/dev/null
  touch "$WORK/owner-stopped"
  await_line terminal REHOMED 90 || { fail "the session re-homes to B and the guest gets output after a snapshot"; return; }
  owner=$(sql "SELECT i.internal_url FROM terminal_sessions ts JOIN server_instances i ON i.id = ts.owner_instance WHERE ts.id = '$session'")
  if [ "$owner" = http://server-b:8081 ]; then
    pass "the session re-homes to B and the guest gets output after a snapshot"
  else
    fail "the session re-homes to B (owner is '$owner')"
  fi

  both_ready
  compose kill server-b >/dev/null
  killed=$SECONDS
  touch "$WORK/owner-killed"
  finished terminal || true
  # A dead owner's sessions end once its 15 s lease and the 45 s grace have run out, at the next 5 s sweep.
  if sql_until 75 "SELECT 1 FROM terminal_sessions WHERE id = '$session' AND ended_at IS NOT NULL" >/dev/null \
    && [ $((SECONDS - killed)) -le 70 ]; then
    pass "a killed owner's session ends after $((SECONDS - killed)) s"
  else
    fail "a killed owner's session ends within 70 s (checked for $((SECONDS - killed)) s)"
  fi
}

check_half_open() {
  local host guest session since frozen
  host=$(uuid); guest=$(uuid); session=$(uuid)
  seed_team "$host" "$guest"
  sql "INSERT INTO terminal_sessions (id, host_user_id, connection_name, visibility) VALUES ('$session', '$host', 'smoke', 'direct');
       INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ('$session', '$guest', '$host');" >/dev/null
  client half-open half-open "$session" "$host" "$guest"
  await_line half-open FLOWING 60 || { fail "sockets that stop answering are dropped (never flowing)"; return; }
  since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  docker pause "$PROJECT-half-open" >/dev/null
  frozen=$SECONDS
  until compose logs --since "$since" server-a server-b 2>&1 | grep -q "WS participant silent"; do
    [ $((SECONDS - frozen)) -le 90 ] || { compose logs --since "$since" server-a server-b 2>&1 | grep -E "WS|relay|Terminal|warn|WARN" | tail -15; fail "a direct socket that stops answering is dropped within 90 s"; return; }
    sleep 1
  done
  pass "a direct socket that stops answering is dropped after $((SECONDS - frozen)) s"
  until compose logs --since "$since" server-a server-b 2>&1 | grep -q "Terminal relay closed"; do
    [ $((SECONDS - frozen)) -le 90 ] || { fail "a relayed socket that stops answering is dropped within 90 s"; return; }
    sleep 1
  done
  pass "a relayed socket that stops answering is dropped after $((SECONDS - frozen)) s"
}

main() {
  log "image $SERVER_IMAGE, project $PROJECT"
  docker build -q -t "$CLIENT_IMAGE" - >/dev/null <<'DOCKERFILE'
FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
RUN pip install --no-cache-dir websockets==13.1
DOCKERFILE
  compose up -d --wait >/dev/null
  JWT=$(compose exec -T server-a printenv JWT_SECRET)

  for check in ${ONLY:-check_cross_instance_event check_forwarded_for check_drain_with_stream check_half_open check_terminal}; do
    both_ready || { fail "both instances ready before $check"; break; }
    rm -f "$WORK"/*
    "$check"
  done

  if [ "$FAILS" -eq 0 ]; then log "all checks passed"; else log "$FAILS check(s) failed"; exit 1; fi
}

main "$@"
