# Vault history — server — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The server keeps encrypted vault versions (hourly for 24 h, daily for 30 days, restore points kept 30 days) and serves them to Pro users.

**Architecture:** A new table `sync_blob_versions` fed inside `put_blob`'s transaction (copy of the uploading device's previous live row), two read-only Pro routes next to the blob routes, and a pruning step in the daily retention job. The server never decrypts anything.

**Tech Stack:** Rust, axum, sqlx (Postgres 17), existing `test_pool_or_skip!` DB tests.

**Spec:** `docs/superpowers/specs/2026-12-13-vault-history-design.md` (§5, §8).

**Repo / branch:** `VoltiusApp/server`, new branch `feat/vault-history` from `origin/main` (worktree, never in the prod tree `~/fourretout/voltius-server`). Tests: `TEST_DATABASE_URL=postgres://voltius:voltius@127.0.0.1:55432/voltius_test cargo test` against a throwaway `postgres:17-alpine` container (recreate it; none is kept on Oracle). Never `sudo`/`apt` on Oracle.

## Global Constraints

- Server stores and returns opaque blobs only: no decryption, no diff, no parsing of `blob`.
- History window: 30 days (`VAULT_HISTORY_DAYS`, default `30`); hourly granularity for the last 24 h; daily (newest of the UTC day) beyond; `pre_restore` versions never thinned, only expired at 30 days.
- Versions are captured only on uploads that already passed `require_pro` (blob routes are Pro-only). No tier change, no sweep of user tiers anywhere (manual business grants must stay untouched).
- Migration number: next free one at implementation time (today `083`); if the Stripe branch (PR #166) lands first, rebase and renumber.
- Do not change the existing `PUT /v1/sync/blob` contract for installed apps: `snapshot_before` is optional and defaults to false.

## Review Focus

1. A user who syncs from two devices within one hour → only one `auto` version that hour, and it is the state before the first change (not one per device, not one per upload).
2. A device's very first upload → no version, no error.
3. A lapsed Pro (now free) calling the version routes → `402` like the blob routes, and their versions are still in the table afterwards.
4. Another user's version id passed to `GET /v1/sync/versions/:id` → `404`, never the blob.
5. Account deletion → its versions disappear (FK cascade), and the admin storage figure includes version bytes.

---

### Task 1: Table and capture in `put_blob`

**Files:**
- Create: `migrations/083_sync_blob_versions.sql`
- Create: `src/vault_history.rs` (declare `mod vault_history;` in `src/main.rs`)
- Modify: `src/routes/sync.rs` (`PutBlobRequest`, `put_blob`, existing tests building `PutBlobRequest`)

**Interfaces:**
- Produces:
  - table `sync_blob_versions(id uuid pk default gen_random_uuid(), user_id uuid not null references users(id) on delete cascade, device_id text not null, blob bytea not null, metadata jsonb not null, size_bytes int not null, captured_at timestamptz not null, created_at timestamptz not null default now(), reason text not null check (reason in ('auto','pre_restore')))`, index `(user_id, captured_at desc)`.
    `captured_at` = when that state was live (the old row's `updated_at`); `created_at` = when the server saved it (used for the hourly rule).
  - `pub async fn capture_before_put(tx: &mut sqlx::PgConnection, user_id: Uuid, device_id: &str, snapshot_before: bool) -> sqlx::Result<()>` in `src/vault_history.rs`.
  - `PutBlobRequest { device_id, blob, metadata, #[serde(default)] snapshot_before: bool }`.

- [ ] **Step 1: Write the failing tests** in `src/vault_history.rs` (`#[cfg(test)]`, `test_pool_or_skip!`, `seed_user`), calling `put_blob` as the existing sync tests do:
  - `first_upload_of_a_device_stores_no_version` — one put → `count(*) = 0`.
  - `second_upload_saves_the_previous_state` — put `b"v1"` then `b"v2"` (same device) → one row, `blob = b"v1"`, `reason = 'auto'`, `captured_at` = the v1 row's `updated_at`.
  - `one_auto_version_per_hour_per_user` — put v1, v2, v3 on device A and w1, w2 on device B in the same hour → exactly one `auto` row for the user.
  - `next_hour_saves_again` — after the first version, `UPDATE sync_blob_versions SET created_at = now() - interval '61 minutes'`, then another put → two `auto` rows.
  - `snapshot_before_always_saves_the_devices_previous_row` — put v1, v2 (auto saved), then put v3 with `snapshot_before: true` in the same hour → a `pre_restore` row with `blob = b"v2"`.
  - `versions_are_per_user` — two users, same `device_id` string → each user's version holds only their own bytes.

- [ ] **Step 2: Run them to see them fail**
  Run: `cargo test vault_history` → FAIL (table / fn missing).

- [ ] **Step 3: Write the migration and `capture_before_put`.** Called in `put_blob` inside one transaction, before the existing upsert (turn the upsert into `&mut *tx`). Logic: read the device's live row (`SELECT … FROM sync_blobs WHERE user_id=$1 AND device_id=$2 FOR UPDATE`); none → return. If `snapshot_before` → insert it with `reason='pre_restore'`. Else insert with `reason='auto'` only if no `auto` row for the user has `created_at >= date_trunc('hour', now())`. Serialize concurrent uploads of one user with `pg_advisory_xact_lock(hashtext('vault_history:' || user_id))` so two devices in the same second can't both pass the hourly check. Add `snapshot_before: false` to every existing `PutBlobRequest { … }` literal in tests.

- [ ] **Step 4: Run the tests**
  Run: `cargo test` → all pass (existing sync tests included).

- [ ] **Step 5: Commit** `feat(sync): keep the previous vault state as a version on upload`

### Task 2: Version routes

**Files:**
- Modify: `src/routes/sync.rs` (`pro_routes`, two handlers, tests in `authz_tests`)

**Interfaces:**
- Consumes: table from Task 1.
- Produces (both behind the existing `pro_routes` layers, so free users get `402` from `require_pro`):
  - `GET /v1/sync/versions` → `200 { "versions": [{ "id": uuid, "captured_at": rfc3339, "device_id": str, "metadata": json, "size_bytes": int, "reason": "auto"|"pre_restore" }] }`, newest `captured_at` first, no blob.
  - `GET /v1/sync/versions/:id` → `200 { "blob": base64, "metadata": json, "captured_at": rfc3339, "reason": str }`; `404` if absent or not the caller's.

- [ ] **Step 1: Write the failing tests** in `authz_tests`: `list_versions_newest_first_without_blobs` (serialize the JSON, assert no `"blob"` key, order by `captured_at`), `get_version_returns_the_bytes`, `get_version_of_another_user_is_404`, `get_version_unknown_id_is_404`.
- [ ] **Step 2: Run** `cargo test list_versions get_version` → FAIL.
- [ ] **Step 3: Implement `list_versions` and `get_version`** (same extractor style as `get_blob`) and register both routes in `pro_routes`.
- [ ] **Step 4: Run** `cargo test` → PASS. Also check the router test (if any) that lists Pro routes / route inventory still passes.
- [ ] **Step 5: Commit** `feat(sync): list and fetch vault versions (Pro)`

### Task 3: Retention and storage metric

**Files:**
- Modify: `src/vault_history.rs` (prune fn + tests), `src/main.rs` (`run_daily_retention` signature and call, env var next to `SYNC_BLOB_RETENTION_DAYS`), `src/routes/admin.rs:269-271` (storage sum), `.env.example` / deploy docs where `SYNC_BLOB_RETENTION_DAYS` is documented.

**Interfaces:**
- Produces: `pub async fn prune(pool: &PgPool, days: i64) -> sqlx::Result<u64>`; env `VAULT_HISTORY_DAYS` (i64, default 30).

- [ ] **Step 1: Write the failing tests** (rows inserted directly with explicit `captured_at`/`created_at`/`reason`):
  - `prune_deletes_versions_past_the_window` — `auto` and `pre_restore` at 31 days → gone; at 29 days → kept (pre_restore) / kept if newest of its day (auto).
  - `prune_keeps_every_auto_version_of_the_last_24h` — 5 `auto` rows within the last 23 h → all kept.
  - `prune_keeps_the_newest_auto_per_utc_day_after_24h` — 3 `auto` rows on the same UTC day 3 days ago (08:00, 12:00, 21:00) → only 21:00 left.
  - `prune_never_thins_pre_restore` — 2 `pre_restore` + 1 `auto` on one day 5 days ago → all 3 kept.
  - `prune_is_per_user` — same day, two users → each keeps its own newest.
- [ ] **Step 2: Run** `cargo test prune` → FAIL.
- [ ] **Step 3: Implement `prune`** as two statements: delete `captured_at < now() - days`; delete `auto` rows with `captured_at < now() - interval '24 hours'` that are not the newest `auto` of `(user_id, date_trunc('day', captured_at at time zone 'UTC'))` (window function or `DISTINCT ON`). Call it from `run_daily_retention` with logging in the same style as the stale-blob cleanup. Admin storage: `SELECT (SELECT COALESCE(SUM(size_bytes),0) FROM sync_blobs) + (SELECT COALESCE(SUM(size_bytes),0) FROM sync_blob_versions)`.
- [ ] **Step 4: Run** `cargo test` and `cargo clippy --all-targets -- -D warnings` → PASS, no warnings.
- [ ] **Step 5: Commit** `feat(retention): thin and expire vault versions`

### Task 4: Ship check (no code)

- [ ] Open a PR to `main` titled `feat: vault version history (server)`, body linking the spec, **not merged without the owner's go** (merge to main publishes the image). Note in the PR: history starts filling at deploy for all Pro users, no app change needed; storage estimate ≈ 4 MB per Pro user max.
