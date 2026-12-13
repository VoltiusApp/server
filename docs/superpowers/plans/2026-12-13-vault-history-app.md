# Vault history — app — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pro users browse their vault versions, compare one with the current vault, recover one item or restore the whole vault, on desktop and mobile; Free users see the entry with a Pro badge that opens the trial/checkout.

**Architecture:** A small service layer (`src/services/vaultHistory/`: API, pure diff, pure restore + apply) under two thin UIs (desktop dialog, mobile pages) reachable from Settings › Account and the command palette. Comparing and restoring reuse the existing blob format (`BlobPayload`), decryption (`backup_decrypt` + `sessionBlobKeys()`), local export/import (`state_export_raw` / `state_import`) and CRDT helpers (`isAlive`, `stamped`, `tombstoned`).

**Tech Stack:** React + TypeScript, zustand, Tailwind v4 tokens, vitest + Testing Library, Tauri invoke.

**Spec:** `docs/superpowers/specs/2026-12-13-vault-history-design.md` (§6, §7, §8). Approved UI (real app, mock data): https://claude.ai/artifact/CjVDm7h2oKA4vWiXYKto48

**Repo / branch:** `VoltiusApp/voltius`, branch `feat/vault-history` from `dev`, PR into `dev`. Depends on the server plan being deployed (routes `GET /v1/sync/versions[/:id]`, `snapshot_before` on `PUT /v1/sync/blob`). UI checks follow the repo skill `iterating-on-voltius-ui` (headless rig on Oracle); vitest runs in a throwaway `tauri-mcp` container (see owner notes), never install anything on the host.

## Global Constraints

- History covers vault objects only: the `ENTITY_FILES` entity arrays (except `lan_group.json`) and their secrets; never settings, live sessions, plugin config.
- Classification (spec §6.4): removed since = live in version, tombstoned now; modified = live in both, different entity content **or** different secret values; added since = live now, absent from version, earliest clock after `captured_at`; anything else absent from the version is ignored and never touched by a restore.
- Objects in `getExcludedObjectIds()` and device-scoped secrets are ignored on both sides.
- Restores write fresh timestamps (`new Date().toISOString()`) so they win the LWW merge; restore-all = normal push, local apply, push with `snapshot_before: true`.
- Secrets are masked by default; revealed only by the eye toggle.
- Free tier: entry points visible with a PRO badge; opening them calls `startTrialOrCheckout("pro", "vault_history")`. Never remove or gate anything that is free today.
- Copy: English source strings in `src/i18n/locales/en/*.json`, French in `fr`; other locales follow the repo's i18n rule (see repo `CLAUDE.md`). Minimal code comments.

## Review Focus

1. An object the current device excludes from sync but another device synced → never listed, and restore-all leaves it alive (owned by Task 2 and Task 3 tests).
2. A password changed with no other field change (secret-only change) → listed as modified with the "Password" field differing (Task 2).
3. A version that no session key can decrypt → shown as unreadable in the list, the dialog keeps working (Task 1, Task 4).
4. Restore-all when the first push fails (offline, 402) → nothing imported locally, error shown, vault unchanged (Task 3).
5. A 5 MB vault (≈5 000 entities) → diff completes without freezing the dialog (Task 2 timing test < 300 ms in vitest; UI shows a spinner while loading).

---

### Task 1: Version API

**Files:**
- Create: `src/services/vaultHistory/api.ts`, `src/services/vaultHistory/api.test.ts`
- Modify: `src/services/sync.ts` (export `decryptBlob` and `BlobDecryptError`; `push` gains `snapshotBefore`)

**Interfaces:**
- Produces:
  - `export interface VaultVersion { id: string; capturedAt: string; deviceId: string; reason: "auto" | "pre_restore"; sizeBytes: number }`
  - `export async function listVersions(): Promise<VaultVersion[]>` (newest first, as the server sends)
  - `export async function loadVersion(id: string): Promise<{ payload: BlobPayload; capturedAt: string } | { unreadable: true; capturedAt: string }>`
  - `export class VaultHistoryPaymentRequired extends Error` thrown on `402`.
  - `push({ signal, snapshotBefore }: { signal?: AbortSignal; snapshotBefore?: boolean } = {})` sends `snapshot_before: true` only when asked.

- [ ] **Step 1: Write failing tests** (mock `fetchWithAuth` and `invoke`): `lists_versions_mapping_snake_case`, `load_version_decrypts_with_session_keys`, `load_version_reports_unreadable_on_BlobDecryptError`, `402_throws_VaultHistoryPaymentRequired`, and in the existing sync tests `push_sends_snapshot_before_only_when_asked`.
- [ ] **Step 2: Run** `pnpm vitest run src/services/vaultHistory/api.test.ts src/services/sync` → FAIL.
- [ ] **Step 3: Implement** using `getServerUrl()`/`fetchWithAuth` like `listDevices`, base64 → bytes like the blob pull path, `decryptBlob(sessionBlobKeys(), bytes)`.
- [ ] **Step 4: Run** the same command → PASS.
- [ ] **Step 5: Commit** `feat(vault-history): version API client`

### Task 2: Diff

**Files:**
- Create: `src/services/vaultHistory/diff.ts`, `src/services/vaultHistory/diff.test.ts`

**Interfaces:**
- Consumes: `BlobPayload` (`{ files: Record<string,string>; secrets: Record<string,string>; secret_clocks: Record<string,string> }`), `isAlive` from `@/services/crdt`.
- Produces:
  - `export type VaultObjectType = "connection" | "identity" | "key" | "folder" | "snippet" | "snippetFolder" | "portForward" | "favoriteCommand" | "plugin"` (one per `ENTITY_FILES` file except `lan_group.json`).
  - `export interface VaultChange { id: string; type: VaultObjectType; file: string; kind: "removed" | "modified" | "added"; name: string; vaultId?: string; changedFields: string[]; changedSecrets: string[]; before?: Record<string, unknown>; now?: Record<string, unknown> }`
  - `export function diffVaultStates(version: BlobPayload, current: BlobPayload, opts: { capturedAt: string; excludedIds: ReadonlySet<string> }): VaultChange[]` sorted removed, modified, added, then by name.
  - `export function secretKeysFor(id: string, secrets: Record<string, string>): string[]` (keys whose second `:`-segment is `id`, e.g. `password:<id>`, `key:<id>:private`).

- [ ] **Step 1: Write failing tests**, each with tiny hand-built payloads:
  - `deleted_since_is_removed` (version live, current tombstoned → `removed`)
  - `edited_field_is_modified_with_changed_fields` (`port` 22→2222 → `changedFields: ["port"]`; `clocks`/`updated_at` never listed)
  - `secret_only_change_is_modified` (entity identical, `password:<id>` differs → `changedSecrets: ["password:<id>"]`)
  - `created_after_capture_is_added` (earliest clock > `capturedAt`)
  - `absent_from_version_but_older_is_ignored` (earliest clock < `capturedAt` → not listed)
  - `excluded_ids_are_ignored_on_both_sides`
  - `tombstoned_on_both_sides_is_ignored`, `identical_is_ignored`
  - `lan_group_file_is_ignored`
  - `diff_of_5000_entities_runs_under_300ms`
- [ ] **Step 2: Run** `pnpm vitest run src/services/vaultHistory/diff.test.ts` → FAIL.
- [ ] **Step 3: Implement** with a `Map` per file keyed by id; content comparison on the entity minus `clocks`, `updated_at`, `deleted_at` using `canonical` from `@/services/crdt`; `name` from `name ?? label ?? title ?? id`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(vault-history): classify changes between a version and the vault`

### Task 3: Restore

**Files:**
- Create: `src/services/vaultHistory/restore.ts`, `src/services/vaultHistory/restore.test.ts`

**Interfaces:**
- Consumes: `diffVaultStates`, `VaultChange`, `stamped`/`tombstoned` from `@/services/crdt`, `push`/`syncNow` and `reloadAllStores` from `@/services/sync`, `useHistoryStore` from `@/stores/historyStore`, invokes `state_export_raw`, `state_import`.
- Produces:
  - `export function restoreItems(version: BlobPayload, current: BlobPayload, changes: VaultChange[], at: string): BlobPayload` — pure: removed → version entity re-stamped alive at `at` (+ its secrets with clocks `at`); modified → version entity and secrets re-stamped at `at`; added → `tombstoned(entity, at)` and its secrets tombstoned in `secret_clocks`.
  - `export function restoreAll(version: BlobPayload, current: BlobPayload, opts: { capturedAt: string; excludedIds: ReadonlySet<string> }, at: string): BlobPayload` — `restoreItems` over every change from `diffVaultStates`.
  - `export async function applyRestore(next: BlobPayload, opts: { whole: boolean; label: string }): Promise<void>` — whole: `await push()` first (throw and stop if it fails), then `state_import`, `reloadAllStores()`, `await push({ snapshotBefore: true })`. Single item: `state_import`, `reloadAllStores()`, `syncNow(true)`, and a `useHistoryStore.push({ label, undo, redo })` entry whose undo re-imports the pre-restore payload.

- [ ] **Step 1: Write failing tests**: `restore_item_revives_a_removed_connection_with_its_password`, `restore_item_reverts_a_modified_field_and_secret`, `restore_all_tombstones_added_since_only`, `restore_all_leaves_ignored_objects_alive` (excluded + absent-but-older), `restored_entities_carry_the_new_timestamp_in_every_clock`, `apply_whole_stops_before_import_when_first_push_fails`, `apply_whole_pushes_with_snapshot_before_last`, `apply_item_records_an_undoable_history_entry`.
- [ ] **Step 2: Run** `pnpm vitest run src/services/vaultHistory/restore.test.ts` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(vault-history): restore one item or the whole vault`

### Task 4: Desktop dialog and entry points

**Files:**
- Create: `src/components/vaultHistory/VaultHistoryDialog.tsx`, `VaultTimeline.tsx`, `VaultChangeRow.tsx`, `VaultCompareTable.tsx`, `useVaultHistory.ts` (state: versions, selected version, payload, changes, loading/unreadable), tests `VaultHistoryDialog.test.tsx`
- Modify: `src/components/settings/sections/AccountSection.tsx` (row above "local backups"), `src/commands/core.commands.ts` (palette command "Vault history"), `src/services/promos.ts` (`PromoSource` += `"vault_history"`), `src/i18n/locales/{en,fr}/*.json`, the store/event that opens global dialogs (follow how `PairDeviceDialog` is opened from anywhere).

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces: `openVaultHistory()` (global opener used by the settings row, the palette command and mobile in Task 5).

Layout and copy are the approved screenshots (artifact above): `Modal` + `ModalCard solid` ~780 px; header (history icon, title, "Encrypted versions on Voltius Cloud · last 30 days", PRO badge, close); 30-day bar timeline (bar height = number of versions that day; selected = accent) with that day's hourly chips; "N changes since <date>"; rows with type tile + change badge, `Recover` / `Compare` + `Revert to this version` / "Created since"; footer note + primary `Restore the whole vault to this date`; confirmation dialog with the three counts. `pre_restore` versions get a small "Before restore" label on their chip.

- [ ] **Step 1: Write failing tests** (services mocked): `lists_changes_for_the_newest_version`, `selecting_an_hour_loads_that_version`, `compare_expands_fields_and_masks_secrets_until_eye`, `recover_calls_applyRestore_with_restoreItems_result`, `restore_all_asks_confirmation_with_counts`, `unreadable_version_shows_message_not_error`, `free_user_click_opens_trial_not_dialog` (settings row with `isPro=false` → `startTrialOrCheckout("pro","vault_history")`), `palette_command_opens_dialog`.
- [ ] **Step 2: Run** `pnpm vitest run src/components/vaultHistory` → FAIL.
- [ ] **Step 3: Implement** with existing primitives (`Modal`, `ModalCard`, `DialogButton`, `Icon`), tokens only (`--t-accent`, `--t-status-error|warning|connected`, …).
- [ ] **Step 4: Run** tests → PASS; then in the headless rig, open the dialog on a seeded Pro test account and screenshot it next to the approved screenshot (owner rule: show screenshots before any push).
- [ ] **Step 5: Commit** `feat(vault-history): desktop history dialog`

### Task 5: Mobile pages

**Files:**
- Create: `src/components/vaultHistory/VaultHistoryMobile.tsx` (+ test)
- Modify: `useVaultHistory.ts` only if mobile needs extra state; `openVaultHistory()` renders the mobile variant when `useIsMobile()`.

Pages (approved screenshots): versions grouped Today / Yesterday / Older with "N changes since" → changes page (`MobileScreenHeader`, rows with chevron, sticky primary "Restore the whole vault to this date") → item `BottomSheet` (badge, each field old value / today struck through, eye for secrets, primary `Revert to this version` / `Recover`). System Back pops one level (`useBackInterceptor`).

- [ ] **Step 1: Write failing tests**: `groups_versions_by_day`, `tapping_a_version_shows_its_changes`, `tapping_a_change_opens_the_sheet_with_masked_secret`, `back_returns_to_previous_page`.
- [ ] **Step 2: Run** `pnpm vitest run src/components/vaultHistory/VaultHistoryMobile.test.tsx` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; screenshot in the rig with the Android shell (412 px wide) and compare with the approved mobile screenshots.
- [ ] **Step 5: Commit** `feat(vault-history): mobile history pages`

### Task 6: Ship check (no code)

- [ ] Full `pnpm test` and `pnpm build` green; PR into `dev` with the screenshots; not merged/released without the owner's go (the owner releases the app himself). Pricing line ("30-day vault history") and docs page are a separate follow-up with the owner's OK (spec §9).
