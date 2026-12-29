# Working on voltius-server

## No new cross-request in-process state

Anything that must be visible to more than one request — fan-out, presence, counters, caches
with correctness meaning — goes in Postgres, not in a `DashMap`, a `broadcast::channel` or a
`Mutex<HashMap>` on the app.

Several instances can share one database (`ALLOW_MULTIPLE_INSTANCES=true`, see
`docs/runbooks/deploy-server.md`, "Two instances"). Two pieces of state still live partly in the process:

| State | Where | What a second instance does |
|---|---|---|
| `TerminalManager` | `src/terminal_manager.rs` | a shared session's sockets, relay and replay history live on the instance that created it, so every participant must land there. Ownership, invitees, removals and participants are in Postgres (`terminal_sessions`, `terminal_session_*`), routes reach the owner with `SyncEvent::SessionCommand`, and a sweeper ends sessions whose owner is gone. On drain the owner releases the sessions of hosts that sent `resume=1` (`owner_instance = NULL`), and the first socket to reach another instance claims and rebuilds them; history restarts empty until the host answers `snapshot_request`. A socket landing on another live instance is relayed to the owner's internal listener (`src/terminal_relay.rs`, identity signed with a key derived from `JWT_SECRET`) and never relayed again |
| Short-window rate limiters | `src/rate_limit.rs` | N instances means N times auth, sync and search; the hour/day limits are already counted in Postgres via `.durable()`. The short ones are also counted in `rate_limit_counters` via `.shared()`; Postgres decides only with `RATE_LIMIT_SHORT_SOURCE=postgres` (the default, `shadow`, lets memory decide) |

Sync events already go through Postgres (`pg_notify` on `voltius_events`, see `src/sync_notifier.rs`):
a command another instance must act on is a new `SyncEvent` variant, not a local channel.
Presence and connection usage live in `presence_streams`, `user_presence` and `connection_usage`
(see `src/presence.rs`).

Every one added between now and that migration is another item on it. Four is a weekend;
twelve is a rewrite. The rule costs nothing to follow and is what "designed so it *can* be
scaled" means in practice.

`src/single_instance.rs` makes an instance without `ALLOW_MULTIPLE_INSTANCES=true` hold a database lock
and refuse to start while another such instance holds it; an instance with the flag neither takes nor
checks the lock, so set it on every instance or on none. Since 2026-12-08 production counts the
short-window limits in Postgres (`RATE_LIMIT_SHORT_SOURCE=postgres`) and runs one instance behind
`voltius-lb`; `server-b` is not started yet.

Periodic jobs run through `jobs::exclusive` so that two instances never run one at the same
time; a new job gets its own `jobs::Job` key and must be idempotent.

State that is genuinely per-process and carries no correctness — a metrics handle, a cached
compiled regex — is fine.

## Migrations

From 079 on, every migration must leave the database usable by the binary deployed before it:
during a rolling deploy the new instance migrates while the old one is still serving, and a
rollback reverts the binary, never the schema.

- Expand first: nullable or defaulted columns, new tables, and any backfill in a later migration.
- Contract later: a drop, rename, `NOT NULL` without a default or type change ships only in a
  release after the one that stopped using the object has been deployed.
- Build indexes with `CREATE INDEX CONCURRENTLY` in a migration marked `-- no-transaction`.

The `migrations` workflow enforces this on every PR that touches `migrations/`: squawk lints the
files from 079 on, and `schema-compat` runs `main`'s tests against the new schema; before a
deploy, the same job is dispatched by hand for the deployed sha (see `docs/runbooks/deploy-server.md`). A
deliberate contract migration disables the squawk rule inline and carries the
`contract-migration` label, and its PR names the release that expanded the object.
