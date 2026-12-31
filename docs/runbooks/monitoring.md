# Monitoring and the backup heartbeat

Three independent mechanisms, none of which cover the others:

| Mechanism | Watches | From | Alerts by |
|---|---|---|---|
| Instatus status page | `/health/deep` | outside the box | probe failure → configured channels |
| `backup-watch` (`voltius-backup-watch`) | WAL archiving, base backup age, dump age, disk | inside the box, against Postgres and the filesystem | **silence** — a missed heartbeat GET |
| `/metrics` | request rate/latency, DB pool, `sync_blobs` size, build info | pulled on demand | nothing. It answers questions during an investigation; nothing scrapes or evaluates it on a schedule |

`/health` is not an Instatus target — it is the container healthcheck (`compose.prod.yml`), polled
locally by Docker every 5s to decide whether to restart the container.

`backup-watch` exists specifically because none of the HTTP endpoints can see a stalled WAL-G
archiver or a full disk — every status-page probe stays green while the recovery point silently
ages. See "Deployment status" below: this mechanism is not live yet.

## Reading `/metrics`

```sh
curl -s -H "x-admin-key: $ADMIN_SECRET" https://api.voltius.app/metrics
```

`$ADMIN_SECRET` comes from the server's own `.env` on the box (the same value the admin API uses),
not `.env.db`.

Through the tunnel or the load balancer (`127.0.0.1:14372`), `/metrics` comes from whichever
instance Caddy picked. Every series carries a `server_instance` label with that instance's id
(`server_instances.id`, also in `/ready`), so two dumps can be told apart. Read one instance on its
own loopback port: `127.0.0.1:14373` for `voltius-server` (and `14374` for a second instance, once
there is one), or read them all at once with `/v1/admin/instances` below.

Gated by the same `require_admin_key` middleware as the admin API (`src/routes/metrics.rs`,
`src/auth/mod.rs`): wrong or missing `x-admin-key` → 401, `ADMIN_SECRET` unset on the server → 503.
Output is Prometheus text exposition (`text/plain; version=0.0.4`).

| Metric | Type | Labels | Answers |
|---|---|---|---|
| `voltius_http_requests_total` | counter | `method`, `path`, `status` | Which routes are taking traffic, and their status-code mix |
| `voltius_http_request_duration_seconds` | histogram | `method`, `path` | Latency distribution per route (buckets: 5, 10, 25, 50, 100, 250, 500ms, 1, 2.5, 5, 10s) |
| `voltius_db_pool_connections` | gauge | `state` (`in_use`, `idle`) | Is the pool exhausted, at the moment of the scrape |
| `voltius_sync_blobs_bytes` | gauge | — | On-disk size of `sync_blobs`, refreshed every 5 minutes |
| `voltius_build_info` | gauge, always `1` | `version`, `sha` | Which binary is running. `sha` reads `unknown` until `GIT_SHA` is wired into the Docker build — it is not yet |

Every metric also carries the `server_instance` label described above (not `instance`, which
Prometheus sets to the scrape target).

`path` is the route pattern (`/v1/users/{id}`), never the raw request URI — user and object ids
never become label values (`src/observability.rs`). `method` is similarly collapsed to the known
HTTP verbs plus `<other>`, since a client can send an arbitrary token as its request method.

The busiest `path` will be `/health`, not real traffic: the container healthcheck polls it every 5s
(`compose.prod.yml`), roughly 17k requests/day, against roughly 4k/day of actual traffic at the
current ~0.05 req/s.

For the WebSocket and SSE routes (e.g. `/v1/terminal-sessions/{id}/ws`), `voltius_http_request_duration_seconds`
times the handshake/upgrade, not the connection's lifetime — `next.run(req).await` returns once the
response head is ready, before the socket does any further work — and `voltius_http_requests_total`
counts connections opened, not messages carried. A sub-millisecond p99 on a websocket route means the
upgrade was fast, not that the session was short.

`/v1/auth/external/approvals/{id}/wait` is the opposite: a long poll that answers after up to 20 s when
nothing happens, so its latency says how long people take, not how slow the server is.

All of these are counters and gauges since **process start**: nothing scrapes them on a schedule,
so a `curl` five minutes after a restart shows five minutes of traffic, not history. There is no
dashboard. Reading `/metrics` is for an investigation already underway, not for noticing one.

## Every instance at once: `/v1/admin/instances`

```sh
curl -s -H "x-admin-key: $ADMIN_SECRET" https://api.voltius.app/v1/admin/instances
```

Admin-key guarded like the rest of `/v1/admin`. The instance that answers lists every row of
`server_instances` with a fresh lease and asks each one for its numbers on its internal listener
(`GET /internal/stats` on port 8081, `src/peers.rs`), all at once with a 2 s timeout; its own
numbers it reads in-process. One JSON object per instance:

| Field | Meaning |
|---|---|
| `id`, `internal_url`, `started_at`, `lease_until`, `draining` | its `server_instances` row |
| `serving` | `true` for the instance that answered this request |
| `version`, `sha` | the binary it runs, as in `voltius_build_info` |
| `pool_size`, `pool_idle` | its database pool, as in `/health/deep` |
| `requests_total`, `errors_5xx` | sums of its `voltius_http_requests_total`, all statuses and `5xx` only |
| `metrics` | its full `/metrics` text |
| `error` | set, and every field from `version` on missing, when it did not answer |

An `error` entry means that instance's internal listener did not answer: the same checks as a
relay to an unreachable owner below apply (`INTERNAL_URL`, port 8081, equal `JWT_SECRET`, clocks).
During a rolling deploy an instance still on a release without `/internal/stats` answers
`404 Not Found`.

`/internal/stats`, `/internal/billing/freshness` and `/internal/billing` take a token in
`x-voltius-peer`, signed with a key derived from `JWT_SECRET` like the relay identity and valid for
30 s; without one they answer 401. They are only for peers: the admin dashboard reads
`/v1/admin/instances`. A peer answer over 8 MiB is refused.

## Billing summary

Each instance keeps the billing numbers in memory. Every 30 s one instance at a time
(`jobs::Job::Billing`) asks each peer only when it last refreshed and last tried
(`/internal/billing/freshness`). If nobody has tried Stripe in the last 5 minutes it
calls Stripe itself; otherwise it copies the cache (`/internal/billing`) of each peer
that is newer than its own, keeping the numbers from the newest successful refresh and the error
from the latest attempt. So Stripe is called about once every 5 minutes whatever the number
of instances, and the cache with its customer emails crosses the internal network only when it
changed.

`GET /v1/admin/billing/summary` answers from the answering instance's own cache, at most about
30 s behind the newest; a new instance has a peer's numbers after its first job run.
`?refresh=true` calls Stripe on the answering instance first.

## `/health` versus `/health/deep`

- `GET /health` — `src/routes/health.rs`, returns the literal string `ok\n`, never touches Postgres.
  This is the container healthcheck (`compose.prod.yml`) and it must stay static: if it queried
  Postgres, a transient database hiccup would mark the container unhealthy and Docker would
  restart a server process that was otherwise fine, turning a blip into an outage.
- `GET /health/deep` — runs `SELECT 1` against the pool, returns JSON
  (`{"database": "ok"|"unreachable", "pool_size": N, "pool_idle": N}`), 200 on success, 503 on
  failure.

The server's public hostname is `api.voltius.app` — the Cloudflare tunnel ingress
(`deploy-server.md`) and the client's `DEFAULT_SERVER_URL`. `sync.voltius.app` has no DNS record;
an Instatus component carrying that name is not probing this server, whatever uptime it reports.

The Instatus monitor for the server must point at `https://api.voltius.app/health/deep`, not
`/health`. `/health` is a static string — the status page can read 100% uptime while the database
is completely unreachable. This repoint is an operator action in the Instatus dashboard; nothing
in this repo does it.

## `/ready`

`GET /ready` (`src/routes/health.rs`) is for a load balancer deciding whether to route to this
instance; `voltius-lb` asks it every second. It is neither the container healthcheck nor the
Instatus probe. It answers 200 with
`{"ready": true, "instance": "<id>"}`, or 503 with `{"ready": false, "reason": ...}`, checking in
this order:

- `draining`: the process received SIGTERM. It keeps serving for `READY_DRAIN_DELAY_SECS`
  (default 3), then stops accepting connections and waits up to `SHUTDOWN_GRACE_SECS`.
- `lease`: its row in `server_instances` has not been renewed for 15 s, usually because Postgres
  was unreachable. It recovers on the next successful renewal, without a restart.
- `listener`: the event bus listener is down (see below).
- `database`: `SELECT 1` failed.

## Event bus

Every sync event (blob pushed, membership, presence, terminal session shared or ended, sign-outs,
access rechecks) is published with `pg_notify('voltius_events', <json>)` and reaches the SSE streams
and terminal sockets of every instance, the emitting one included, only through a dedicated
`LISTEN` connection named `voltius-listener-<8 hex>` in `pg_stat_activity`.

- `Event listener connection lost`, `Event listener failed`, `Event listener could not connect`,
  or `Event listener heard nothing, not even a heartbeat` (every instance publishes a heartbeat
  every 30 s; 90 s of silence means a dead connection): the listener is down, and `/ready` answers
  503 with reason `listener` until it is back. Each attempt waits at most 5 s for a connection,
  with a backoff capped at 5 s between attempts.
- `Event listener connected; closing streams so clients catch up`: every SSE stream on that
  instance is closed and every app reconnects and runs its full catch-up, and terminal sockets
  whose login session ended meanwhile are closed. Expect a burst of stream reconnects in the logs.
  At boot it closes nothing.
- `Bus event not published; dropped, closing streams so clients catch up` and
  `voltius_bus_events_dropped_total`: `pg_notify` kept failing for 5 s, or Postgres rejected it.
  The instance then does what a listener reconnect does, so no client keeps a stale view.
- `voltius_bus_listener_reconnects_total` counts listener losses.

## Presence

Each open sync stream is a row in `presence_streams`. A user is online while one of their streams
is open or closed less than 30 s ago, so a reconnect (a deploy, a network blip, a listener
reconnect) never shows them offline to teammates. `user_presence.online` is what teammates were
last told; `connection_usage` holds the connections a user announced as in use.

A sweeper runs every 5 s on one instance at a time. It closes the open streams of another instance
whose lease expired more than 30 s ago (at the lease expiry) or whose row is gone (now), turns users
with no live stream offline, clears their connection usage, and deletes closed streams older than
30 s. Apps re-post their connection usage on every stream open, so a usage row older than the
user's oldest open stream that was not re-posted within 15 s (an app that quit and relaunched) is
dropped and its viewers told.

- `Presence sweep turned users offline` (info, with `users`): normal.
- `Presence sweep failed` (error): usually Postgres unreachable; the next sweep retries.
- `Presence stream not recorded; refusing the stream so the app retries` (error): the stream is
  answered 503 and the app reconnects a few seconds later.
- `Presence stream not marked closed; retrying until it is` (warn), then `Presence stream marked
  closed after retries` (info): the user shows online until the close lands.

Read-only check:

```sql
SELECT count(*) FILTER (WHERE online) AS online, count(*) AS known FROM user_presence;
SELECT instance_id, count(*) FROM presence_streams WHERE closed_at IS NULL GROUP BY 1;
```

## Shared terminal sessions

The instance that creates a shared session owns it (`terminal_sessions.owner_instance`) and holds its
sockets in memory; who is attached is in `terminal_session_participants`, and whom the host removed in
`terminal_session_removed`. Other instances reach the owner through `SessionCommand` events on the bus.

A sweeper runs every 5 s on one instance at a time. A live session whose owner's lease expired, or
whose owner row is gone or was never set, gets `host_gone_at` (the lease expiry, or now) and is ended
45 s later the way its host's "end session" does. A crashed or killed server's sessions therefore end
about 60 s after it died; a draining one keeps a fresh lease and is never swept.

- `Session sweep ended sessions whose server is gone` (info, with `sessions`): normal after a crash,
  a kill or a restart.
- `Session sweep failed` (error): usually Postgres unreachable; the next sweep retries.

Hosts whose app sends `resume=1` keep their session across a restart and a short disconnect. On
drain the owner releases such a session (`owner_instance` NULL, `host_gone_at` set) instead of ending
it, and the first socket for it on another instance claims it. When such a host's socket closes
otherwise, the owner tells guests `host_away` and waits 45 s for them before ending the session.
Apps send `resume=1` from the first release after 0.92.0. Hosts on 0.92.0 or older never send it,
so their sessions still end on drain and on host disconnect.

- `Session released for the next server` (info): normal during a drain.
- `Session claimed from a server that is gone` (info): normal after a restart; a session released or
  orphaned by its last server was picked up.
- `Session host away; waiting for them to return` / `Session host returned` (info): a resuming host's
  connection dropped and, for the second line, came back within 45 s.
- `Session ended: host did not return` (info): the 45 s ran out.
- `Failed to claim a session` (error, closes the socket with 1011) and `Failed to release a session`
  (error): Postgres was unreachable. An unreleased session is claimable once that server's lease
  expires, 15 s later, and the sweeper ends it 45 s after that if nobody does.

A socket the server refuses after the upgrade closes with 4404 (session ended or unknown) or 4403
(not admitted, removed, guest cap reached). A draining server closes a socket for a session it does
not hold with 1012, and so does any server for a session whose owner is draining, so an app from
the first release after 0.92.0 tries again; older apps do not.

A socket that reaches a server while another live, non-draining server owns its session is relayed:
the edge authenticates the token, then opens `/internal/terminal/{id}/attach` on the owner's internal
listener (port 8081, `server_instances.internal_url`) with a signed identity valid for 30 s, and pipes
frames both ways. The owner admits it like a direct socket, and its close codes and frames reach the
app unchanged. A relayed socket is never relayed again: an owner that no longer holds the session
closes it with 1012 (or 4404 if it ended). With one instance nothing is relayed.

- `Terminal socket relayed to the session's server` / `Terminal relay closed` (info, with `owner` and
  the close code): normal with more than one instance.
- `Could not reach the session's server; closing with 1012` (warn): the owner's internal listener did
  not answer within 5 s. Check `INTERNAL_URL` and that port 8081 is reachable between instances.
- `Relay attach refused: missing or invalid identity` (warn): something other than an instance called
  the internal listener, or the instances' `JWT_SECRET` differ, or their clocks are more than 30 s apart.

Every 15 s, and after each listener reconnect, each instance also reconciles its own sessions
without a job lock: it ends locally the ones whose row has ended or is gone (an `End` the bus lost)
or that another instance has claimed (dropped without ending the row),
and ends through the normal path the live rows it owns, older than 30 s, that it does not hold
(a failed creation or a failed end). A lost `End` is therefore caught up within about 15 s once
Postgres answers.

- `Ended sessions this server no longer holds` (info, with `sessions`): a creation or an end failed
  halfway earlier; normal in small numbers.
- `Terminal sessions not checked against the database` (warn, with `error`): the reconcile failed or
  took over 10 s; the next one, 15 s later, retries.

Read-only check:

```sql
SELECT s.id, s.owner_instance, i.lease_until > now() AS owner_live, s.host_gone_at,
       (SELECT count(*) FROM terminal_session_participants p WHERE p.session_id = s.id) AS attached
FROM terminal_sessions s LEFT JOIN server_instances i ON i.id = s.owner_instance
WHERE s.ended_at IS NULL;
```

## Short-window rate limits in Postgres

The short-window limiters (auth, refresh, passkey ceremony, enrollment resolve and policy, search,
audit client, sync) are also counted in the `UNLOGGED` table `rate_limit_counters`, with an
approximate sliding window. `RATE_LIMIT_SHORT_SOURCE` says who decides:

- `shadow` (default): memory decides at once and Postgres is asked in the background. When memory
  admits a request that Postgres would have refused, the server logs `Rate limit shadow
  disagreement` (info, with `bucket`, `key_hash`, `memory_count`, `estimate`, `limit`) and
  increments `voltius_rate_limit_shadow_disagreements_total{bucket}`.
- `postgres`: Postgres decides, so every instance shares one budget. Memory still refuses first
  during a flood and is the fallback when Postgres errors (`Shared rate limit check failed`) or
  takes more than 500 ms (`Shared rate limit check timed out`).
- `memory`: Postgres is not used.

Postgres weighs the previous window by how much of it is still inside the sliding window, so it
over-counts a key whose earlier hits were bunched at the start of that window. A disagreement whose
`memory_count` is near `limit` is that approximation; one with `memory_count` far below `limit`
(outside the first minutes after a restart, when memory starts empty) is the signal to look into.
Production ran `shadow` until 2026-12-08 and has run `postgres` since. To read the counters:

```sql
-- the counters for a bucket right now
SELECT key, window_start, count FROM rate_limit_counters WHERE bucket = 'auth' ORDER BY count DESC LIMIT 20;
```

Windows older than two hours are swept every minute. The table is unlogged: a Postgres crash
empties it, which only resets these limits.

## Instance registry

Each server process inserts a row in `server_instances` at boot (random `id`, its
`internal_url`, `started_at`), renews `lease_until` every 5 s for 15 s, sets `draining` on SIGTERM
and deletes its row on a clean exit. A row whose lease ran out belongs to a process that crashed or
was killed; it is deleted an hour after expiry. To read it:

```sh
docker exec voltius-db sh -c "PGOPTIONS='-c default_transaction_read_only=on' psql -U voltius -d voltius \
  -c 'SELECT id, internal_url, started_at, lease_until > now() AS live, draining FROM server_instances'"
```

Periodic jobs (the daily retention run, the 60 s team reconcile, the instance, presence and session
sweeps) each take a Postgres advisory lock (`src/jobs.rs`), so two instances never run the same job
at the same time.
Each instance still keeps its own schedule, so with N instances a job runs about N times per
period; every job is idempotent.

## The heartbeat

`voltius-backup-watch` (service `backup-watch` in `compose.db.yml`) loops every
`BACKUP_WATCH_INTERVAL` seconds (default 900 = 15 min, `.env.db.example`), runs four checks, and
`GET`s `INSTATUS_HEARTBEAT_URL` only if every check passes. A failing round withholds the ping and
logs which check failed — nothing pages on a single check by name, the alert is Instatus reporting
a missed heartbeat.

When creating the Instatus "Cron / Heartbeat" monitor, set its expected interval to match
`BACKUP_WATCH_INTERVAL` (15 min) and grace comfortably above it — one slow or delayed round should
not page before a real outage does. Creating this monitor is an operator action in the Instatus
dashboard; see "Deployment status" below for whether the service sending the pings is even running.

The four checks (`pg-walg/backup-watch.sh`):

| Check | Threshold | Env var (default) |
|---|---|---|
| `check_archiver` | `archive_mode` on, something has been archived, `last_failed_time` not newer than `last_archived_time`, and — only while `pg_wal/archive_status` holds `.ready` files — `last_archived_time` under the limit | `ARCHIVE_MAX_AGE_SECONDS` (600s) |
| `check_base_backup` | Newest `wal-g backup-list` entry under the limit | `BACKUP_MAX_AGE_SECONDS` (172800s / 48h) |
| `check_dump` | Newest `*.sql.gz` under `DUMP_DIR` under the limit | `BACKUP_MAX_AGE_SECONDS` (same, 48h) |
| `check_disk` | Free space on `DATA_DIR` at or above the minimum | `DISK_FREE_MIN_PERCENT` (15%) |

The archiver query runs with `PGCONNECT_TIMEOUT=10` and a 10s `statement_timeout`; the base-backup
check wraps `wal-g backup-list` in `timeout 30s`. A hung Postgres or a hung WAL-G call fails the
round instead of hanging the loop.

Archive age is judged only while segments are actually waiting. Postgres does not switch a WAL
segment when nothing has been written, so on a quiet database `last_archived_time` recedes past any
threshold with no WAL at risk — the old unconditional age check failed a healthy idle database, which
is a page for nothing. `.ready` files in `pg_wal/archive_status` are the real signal: they mean a
completed segment is queued for `archive_command`. Because the check would otherwise read "nothing
waiting" as healthy even with archiving switched off, `archive_mode` is now asserted explicitly.

This keeps the case the age check exists for. When `archive_command` exits 127 — the WAL-G binary
missing, as in #27 — Postgres does not update `last_failed_time`, so age is the only evidence; the
`.ready` file stays put and ages, and the round fails with the count of waiting segments.

A refused connection is retried for `DB_CONNECT_WAIT_SECONDS` (120s) before the round fails. That
window exists for host reboots: Docker starts every restart-policy container at once and ignores
`depends_on`, so `voltius-backup-watch` can run its first round seconds before Postgres accepts
connections and withhold a heartbeat for no reason. A Postgres that is genuinely down stays down far
longer than the window, so the check still fails when it should.

`BACKUP_MAX_AGE_SECONDS` (172800s / 48h) must stay above both producers it measures: `base-backup`'s
own interval, `BASEBACKUP_INTERVAL` (86400s / 24h, `compose.db.yml`), and `dump`'s `BACKUP_SCHEDULE`
(`@daily`, `compose.db.yml`). Nothing enforces that relationship — raising either producer's cadence
past 48h without also raising `BACKUP_MAX_AGE_SECONDS` silently arms a permanent `check_base_backup`
or `check_dump` failure, even though backups are still running on schedule.

On this deployment, the Postgres data volume and the `./backups` bind mount both live on the same
filesystem (`/`, `/home` and `/var/lib/docker` are all `/dev/sda1`), so `check_disk` against
`DATA_DIR` also covers the backups. An operator who later splits them onto separate volumes should
know `check_disk` narrows to only the one it's pointed at.

**`backup-watch` requires the Debian `PG_BASE`.** `pg-walg/Dockerfile` builds on either
`postgres:17-trixie` (Debian, the default) or `postgres:17-alpine`, but `backup-watch.sh` is itself
a bash script, and `check_base_backup`/`check_dump` use `find -printf`, `date -d`, and `check_disk`
uses `df --output` — none of which busybox provides on the Alpine base (`.env.db.example`). Building
this image with `PG_BASE=postgres:17-alpine` makes the `backup-watch` container **fail to start**
(no bash to run its entrypoint) and crash-loop, not run with silently broken checks.

### The exit-127 archiver quirk — the age check is load-bearing

PostgreSQL does **not** update `pg_stat_archiver.last_failed_time` when `archive_command` fails
because the command itself could not be found (shell exit 127 — "command not found"). This was
found empirically on PostgreSQL 17.11 during verification of this script: removing the `wal-g`
binary entirely caused repeated logged archiver failures and postmaster respawns, but
`pg_stat_archiver.failed_count` and `last_failed_time` never moved, even after 40+ seconds and
several respawns. Only a command that runs and then exits non-zero updates those columns.

Practically: if the `wal-g` binary goes missing from the image (a bad rebuild, a regression in
`pg-walg/Dockerfile`), the "`last_failed_time` newer than `last_archived_time`" half of
`check_archiver` can never fire, no matter how long the binary stays missing. The **age check**
(`last_archived_time` older than `ARCHIVE_MAX_AGE_SECONDS`) is what catches that case, because no
WAL segment archives successfully either way. Do not rely on the failure-newer-than-success half
of this check on its own — it is confirmation when it fires, not the primary signal.

## When the heartbeat alerts

Triage order:

1. Read the log:
   ```sh
   docker logs --tail 50 voltius-backup-watch
   ```
2. Find the `FAIL` line — it names the check and the measured value, e.g.
   `FAIL archiver: last archived 900s ago, limit 600s`.
3. Apply the matching remedy:

   - **`FAIL archiver`** — WAL-G cannot reach R2, or the binary/command is broken (see the exit-127
     quirk above — an age failure with no failure-newer-than-success half still means the archiver
     is stuck). Check R2 credentials (`WALG_S3_PREFIX`, `AWS_*` / `R2_*` in `.env.db`) and:
     ```sh
     docker exec voltius-db psql -U voltius -d voltius -c "SELECT * FROM pg_stat_archiver;"
     ```
   - **`FAIL base backup`** — `voltius-base-backup` is wedged or its last `wal-g backup-push`
     failed. Check its own log:
     ```sh
     docker logs --tail 50 voltius-base-backup
     ```
   - **`FAIL dump`** — `voltius-dump` (the independent `pg_dump` path) or `voltius-dump-mirror`
     is wedged. Check both:
     ```sh
     docker logs --tail 50 voltius-dump
     docker logs --tail 50 voltius-dump-mirror
     ```
   - **`FAIL disk`** — find the consumer before deleting anything. WAL-G retention
     (`wal-g delete retain FULL`) runs inside `voltius-base-backup`'s own loop, not `backup-watch`;
     do not manually delete files under the data or backups volumes without confirming what still
     needs them.

If the underlying data is in doubt after resolving the alert, the restore drill in
`restore-database.md` proves whether it is actually recoverable — a heartbeat resuming does not by
itself prove that.

## Rebuilding the database stack images

`pg-walg/Dockerfile` has two targets with two tags: `db` (`pg-walg:<pg>-<walg>`, used by `db` and
`base-backup`) and `watch` (`pg-walg-watch:<pg>-<walg>`, adds curl, python3 and
`backup-watch.sh`). A change to the watchdog is therefore deployed without touching Postgres:

```sh
docker compose -f compose.db.yml --env-file .env.db build backup-watch
docker compose -f compose.db.yml --env-file .env.db up -d backup-watch
```

**Never run a bare `build` or `up -d --build` on this stack outside a database maintenance
window.** Every build of the `db` target yields a new image ID, even from an unchanged
Dockerfile, and a new ID makes the next `up -d` recreate `voltius-db`.

Recreating `voltius-db` costs about a minute, not the few seconds a clean shutdown suggests: on
2026-09-22 Postgres shut down at 09:59:37 and the new postmaster started at 10:00:38, the gap being
the daemon materialising the 747 MB image. `voltius-server` answers 500 with `failed to lookup
address information` while no container holds the name on the `cloudflare` network, and recovers by
itself once Postgres is back.

Check what is actually running before trusting this document:

```sh
docker ps --filter label=com.docker.compose.project=voltius-db --format '{{.Names}}\t{{.Image}}'
```

See `restore-database.md` for the database stack's layout, the drill that proves a restore works,
and where the live copy currently lives.
