# Vault version history — design

Date: 2026-12-13 · Status: approved UI, design awaiting owner review
Repos touched: `server` (storage, routes, retention), `voltius` app (desktop + mobile UI), `web`/docs (plan copy, later).

## 1. Why

Voltius has strong usage (DAU/MAU 45 %, Oct cohort 51 % active at 30 d) but almost no willingness to pay: 1 paying user for 251 MAU, 0 of 12 opt-in Pro trials converted (2026-12-11). Owner decision: **add value to the paid plans, never remove anything from Free.**

Vault version history is the first such addition: a server-backed feature (a free plugin cannot copy it) that makes cloud sync safer and therefore more worth paying for.

The vault already has an in-app Ctrl+Z (`historyStore`, 50 entries, in memory, per device). Version history covers what Ctrl+Z cannot:

1. A mistake noticed later (after a restart, days later).
2. A mistake made on another device, or propagated by sync.
3. Looking up an old value (old IP, old password) without restoring anything.
4. A disaster (bad import, corrupted or compromised device) that sync spread to every device and that overwrote the cloud backup. Today nothing saves this case. This is the main selling point: "a 30-day time machine for your vault, from any device".

## 2. Goals, non-goals, anti-goals

Goals
- The server keeps encrypted vault versions: one per hour for the last 24 h, then one per day up to 30 days.
- Pro (and above) users can browse versions, compare one with the current vault, view an old value, recover one item, or restore the whole vault to that date, on desktop and mobile.
- Any restore can itself be undone (the pre-restore state is always kept as a version).
- History starts accumulating as soon as the server ships, for every installed app version, before the new UI exists.

Non-goals (this cycle)
- Team vault history (`team_sync_blobs`). Same idea later, as a Teams selling point, with per-member permissions.
- Per-item history ("every version of this connection").
- Named / manual snapshots ("before my import"). Possible later on top of this.
- Synced command history (separate project, next).

Anti-goals
- Never weaken end-to-end encryption: the server stores and returns opaque encrypted blobs only, never decrypts, never diffs.
- Never take anything away from Free. The existing local incident copies (`VaultBackups`, quarantine) stay as they are, for everyone.
- Never touch the owner's hand-granted business accounts in any migration or sweep (see manual plan grants).

## 3. How it works today (facts the design builds on)

- Personal sync = one encrypted blob per device: `sync_blobs (user_id, device_id, blob, metadata, size_bytes, updated_at)`, upserted by `PUT /v1/sync/blob` (`server/src/routes/sync.rs`), max 5 MB. Blob routes are Pro-only (auth → sync rate limit → tier check). Prod: 655 blobs, 74 KB average, 1.5 MB max.
- A blob is a full encrypted export of the device's vault state: entity arrays with per-entity timestamps plus deletion tombstones, and per-secret clocks (`src-tauri/src/commands/sync.rs`, `src/services/sync.ts`, `src/services/crdt`). Merge is last-writer-wins per entity/secret.
- The app can already decrypt any blob (`backup_decrypt` with `sessionBlobKeys()` candidates: active vault key, kek, dek) and export the local state in the same shape (`state_export_raw`), so it can compare two states.
- A daily retention job (`run_daily_retention` in `main.rs`) deletes stale device blobs; jobs run under `jobs::exclusive` (multi-instance safe).
- Account deletion cascades from `users`.

## 4. Approaches considered

- **A. Server keeps the previous state on each sync (chosen).** On every blob upload, the server stores a version when the hourly slot has none yet; a daily job thins old versions. Pros: history fills from the server deploy onwards for every app version (mobile included), no change to the sync protocol, a restore is itself an upload so the pre-restore state is kept. Cons: a version is the state one device had at that time.
- B. The app uploads explicit snapshots. More control (named snapshots) but nothing happens until users update, more client code, and mobile apps don't run in the background. Rejected; may be added later for named snapshots.
- C. Per-item change log. Finest granularity but requires redoing the sync model. Rejected: dated versions cover all four situations.

Owner picked A on 2026-12-13.

## 5. Server design

### 5.1 Storage
New table `sync_blob_versions` (next free migration number at implementation time):
- `id uuid pk`, `user_id uuid not null references users(id) on delete cascade`, `device_id text not null`, `blob bytea not null`, `metadata jsonb not null`, `size_bytes int not null`, `captured_at timestamptz not null` (when that state was live: the copied row's `updated_at`), `created_at timestamptz not null default now()` (when the server saved it; drives the hourly rule), `reason text not null default 'auto'` (`'auto' | 'pre_restore'`).
- Index `(user_id, captured_at desc)`.

### 5.2 Capturing versions
A version is the vault **as it was before a change**, so the last good state survives even when the damaging upload is the first one of an hour. In `put_blob`, in the same transaction as the upsert (designer's call, see §8):
- Before overwriting, if this user has no `auto` version whose `created_at` (when the server saved it) falls in the current UTC hour, copy the **uploading device's current live row** (the state it pushed last, `captured_at` = that row's `updated_at`) into `sync_blob_versions` with `reason = 'auto'`. The first ever upload of a device has no previous row and stores nothing.
- `PutBlobRequest` gets an optional `snapshot_before: bool`. When true, the server copies the uploading device's live row with `reason = 'pre_restore'`, regardless of the hourly rule, but capped at 5 per user per 24 h (beyond that the upload follows the normal auto rule); prune keeps the newest 10 `pre_restore` per user. A device whose live row is older than the history window is not versioned as `auto` (it would be pruned at once). The app always pushes its current state with a normal upload first, then sends the restored state with `snapshot_before: true` (two uploads), so the pre-restore version is exactly "my vault right before the restore", including this device's latest edits.
- Each device pushes only after pulling and merging the other devices' blobs (`syncNow`: `pullAndMerge` then `push`), so a live row is a merged view of the whole personal vault, with one exception handled in §6.4: objects this device excludes from sync are absent from its blob.
- Versions are only captured for uploads that pass the existing Pro tier check (blob routes are already Pro-only), so no extra gating is needed here.

### 5.3 Retention
Run at startup and in the daily retention job (both under `jobs::exclusive`):
- Delete versions older than 30 days.
- For `auto` versions older than 24 h: keep only the newest per user per UTC day (the vault as it was at the end of that day).
- `pre_restore` versions are never thinned by day (only the newest 10 per user are kept): they live up to 30 days, so a restore stays undoable for the history window.
- Configurable through env (`VAULT_HISTORY_DAYS`, default 30), like `SYNC_BLOB_RETENTION_DAYS`.

Cost: at most ~64 versions per user (54 auto + 10 pre_restore) × ~74 KB ≈ 4 MB per Pro user; negligible at current scale. Admin storage metrics should count the new table.

### 5.4 Routes (Pro-only, same middleware stack as blob routes)
- `GET /v1/sync/versions` → `{ "versions": [{ id, captured_at, device_id, metadata, size_bytes, reason }] }`, newest first. Metadata only, no blob.
- `GET /v1/sync/versions/:id` → `{ blob (base64), metadata, captured_at, reason }`; 404 if not the caller's.
- No delete route this cycle.
- When a user drops to Free, versions are kept until they expire normally; the routes answer 402 like the other blob routes, and the app shows the upsell (5.5). If they come back to Pro within 30 days, their history is still there.

### 5.5 What a Free user sees
The entry points stay visible to Free users with a Pro badge; opening one shows the existing paywall/trial flow (`startTrialOrCheckout('pro', 'vault_history')`, new promo source). This is a selling surface, not a hidden feature.

## 6. App design (approved UI, 2026-12-13)

Reference screenshots of the approved UI (real app components, mock data): https://claude.ai/artifact/CjVDm7h2oKA4vWiXYKto48

### 6.1 Entry points
- Desktop: Settings › Account, a "Vault history" row next to the existing local backups; command palette entry "Vault history".
- Mobile: Settings › Account › Vault history (full-screen page).

### 6.2 Desktop: one dialog (`Modal` + `ModalCard solid`, ~780 px)
- Header: history icon, "Vault history", subtitle "Encrypted versions on Voltius Cloud · last 30 days", PRO badge, close.
- Timeline: 30 bars, one per day, height = number of changes that day, selected day in accent; under it, the selected day's hourly versions as chips.
- "N changes since <date>" list. Each row: type tile (connection / key / snippet / identity …) with a change badge (removed / modified / added), name, one-line detail, and actions:
  - removed → "Recover"
  - modified → "Compare" (expands a field table: field, value then, value now; differing values highlighted; secrets masked with an eye toggle) and "Revert to this version"
  - added since → no action, "Created since"
- Footer: "Your current vault is kept as a version: a restore can be undone." + primary "Restore the whole vault to this date".
- Restore-all opens a confirmation summarising counts (items coming back, items reverted, items removed) and "All your devices will update. You can undo from the history."

### 6.3 Mobile (Android/iOS shell)
- Page 1 — versions grouped by day (Today / Yesterday / Older), each row "HH:MM" or the date + "N changes since".
- Page 2 — changes since the chosen version (same rows as desktop, chevron), sticky primary "Restore the whole vault to this date".
- Item → bottom sheet: change badge, each field with old value / today's value (struck through), eye toggle for secrets, primary "Revert to this version" (or "Recover").

### 6.4 Comparing
- Download the version blob, decrypt with `sessionBlobKeys()`, compare with `state_export_raw()` per entity id and per secret.
- Entities carry `updated_at`, optional `deleted_at` (tombstone) and per-field `clocks` (`src/services/crdt.ts`). Classification:
  - **removed since**: live in the version, tombstoned in the current state;
  - **modified**: live in both, different content;
  - **added since**: live now, absent from the version, and its earliest clock is after the version's `captured_at`;
  - **not in this version**: live now, absent from the version, but older than it (typically an object the uploading device excludes from sync). Not shown, and never touched by a restore.
- A version therefore never causes a false "removed": an object only counts as removed when the current state holds its tombstone.
- Ignore objects excluded from sync on this device (`getExcludedObjectIds()`), device-scoped secrets, and live sessions / settings bundle: the history covers vault objects only.
- Scope: the personal blob holds every personal vault of the account (team vaults sync separately and are out of scope). The history covers all personal vaults at once; each row shows its vault name when the account has more than one personal vault. A per-vault filter is optional (builder's call).
- Field-level display for modified items uses each type's existing field labels (connection form, key form, snippet editor).
- "Changes per day" for the timeline: computed lazily from the version list (count of versions in the day is an acceptable proxy if a full diff per day is too costly — builder's call, see §8).

### 6.5 Restoring
- **Recover / revert one item:** write the version's entity (and its secrets) back into the local state with a fresh timestamp so it wins the last-writer-wins merge over the tombstone or newer edit, then the normal sync push propagates it. It must be undoable with the normal Ctrl+Z entry like any edit.
- **Restore all:** (1) normal push of the current state; (2) locally, removed-since items come back, modified items revert, added-since items get tombstoned, all with fresh timestamps; "not in this version" items are left alone; (3) push with `snapshot_before: true`. Devices converge through normal sync.
- After a restore, the list refreshes; the toast offers to open the history (which now holds the pre-restore version).

## 7. Risks and checks

- **Keys:** blobs are decrypted with kek / dek candidates. If an old version was encrypted with a key the session no longer holds (password change before the kek/dek split), show that version as "can't be read with your current keys" rather than failing. Verify which key `exportLocalBlob` uses today.
- **Clock skew between devices:** fresh timestamps for restored items must beat any device's clock; reuse whatever the CRDT merge already does for local edits.
- **Huge vaults:** blobs up to 5 MB; decrypt + diff must not block the UI (do it off the main render path, show progress).
- **Stripe migration (PR #166) is pending:** both touch the server and admin dashboard; pick migration numbers at implementation time and rebase on whichever lands first.
- **Manual business grants:** nothing in this feature sweeps or changes user tiers.

## 8. Designer's calls (settled after the builder review, owner may overrule)
1. A version is the state **before** a change (copy of the device's previous live row), at most one `auto` per hour, so a damaging first upload of an hour never erases the last good state.
2. Absent-from-version objects are only "added since" when created after the version; otherwise they are ignored, so blobs missing excluded objects never cause false removals or tombstones.
3. History and restore-all cover all personal vaults together; rows show their vault name.
4. Restore-all = push current state, then push restored state with `snapshot_before`; the server snapshots the uploading device's own previous row.
5. `pre_restore` versions are kept the full 30 days.

## 9. Left to the builder
- Exact component split and file placement, following existing patterns (`AdaptiveDialog`/`Modal`, `MobileScreenHeader`, `BottomSheet`, `DialogButton`).
- The timeline's per-day change count (exact diff vs proxy).
- i18n keys and translations for all locales the app ships (English source; the screenshots used French copy).
- Tests: server (capture rule, pre_restore, retention thinning, Pro gating, isolation between users), app (diff classification incl. exclusions and tombstones, restore one / restore all).
- Docs page and pricing line ("30-day vault history") in `web/shared/plans.ts`: after the feature ships, with the owner's OK.
