# Stripe migration plan 2 — upgrade path, clients, cutover — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a paying user upgrade Pro → Teams/Business (and Teams → Business) on the same Stripe subscription after seeing the exact charge, refuse seat counts below current members, move every billing client off Lemon Squeezy, and write the cutover runbook.

**Architecture:** Two new server routes (`/v1/billing/upgrade/preview`, `/v1/billing/upgrade`) in a new `routes/billing_upgrade.rs` on top of new helpers in `billing/stripe.rs`. The web portal gets one confirmation dialog; the app hands off to it through a deep link. Dashboard, docs and legal pages are wording/field changes. Each repo gets its own branch in its own worktree on Oracle.

**Tech Stack:** Rust/axum/sqlx (server), Next.js 16 + React 19 + Tailwind (portal, landing, admin dashboard), Tauri + React + vitest + i18next (app), Zensical markdown (docs), Stripe API `2025-03-31.basil` under Managed Payments.

**Spec:** `docs/superpowers/specs/2026-12-06-stripe-migration-plan2-design.md` (mockup: `docs/superpowers/specs/2026-12-06-upgrade-confirm-mockup.html`). Plan-1 spec: `docs/superpowers/specs/2026-12-05-stripe-managed-payments-migration-design.md`.

## Global Constraints

- Host rules (`~/stripe-migration-handoff/remote-context.md`): never `sudo`/`apt`; never touch `~/fourretout/voltius-server`, `voltius-*` containers, `.env.prod`; only the `stripe-mig-testpg` container plus throwaway `tauri-mcp` node containers created by this plan.
- No `git push`, no deploy, no Stripe live-mode call. Sandbox only: `acct_1UjIWQEhMj99zb8w`, key in `~/.stripe-test/sk_test`.
- Visible UI changes (portal dialog, app message, dashboard labels): screenshots to the owner and his OK before the task is marked done.
- Stripe API version stays `2025-03-31.basil`; send no parameter Managed Payments forbids (the spike, Task 1, is the authority).
- `has_ls_subscription` stays in the API; clients read `has_paid_subscription ?? has_ls_subscription`.
- Error codes (exact strings): `NO_SUBSCRIPTION`, `PAYMENT_PENDING`, `RESUME_FIRST`, `NOT_AN_UPGRADE`, `SEATS_BELOW_MEMBERS`, `TRIAL_ACTIVE`, `UNSUPPORTED_CURRENCY`, `PREVIEW_EXPIRED`, `PAYMENT_REQUIRED`, existing `BILLING_MIGRATION_PENDING`.
- Seat floor `MIN_SEATS` = 3 for teams and business; preview validity 600 s.
- Plan order: free < pro < teams < business. Downgrades and interval changes are out of scope.
- Fine print copy (exact): "Payments are processed by Stripe, our reseller and merchant of record."
- Commits end with the two lines `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_01KQAKER2iWuZH6PFX2oqf1p`. Minimal code comments.
- Server: `export PATH=$HOME/.cargo/bin:$PATH`; tests `TEST_DATABASE_URL=postgres://voltius:voltius@127.0.0.1:55432/voltius_test JWT_SECRET=test-secret cargo test <filter>`; new migration files need `touch src/db.rs`; `cargo clippy --all-targets -- -D warnings` before commit; known flake `routes::terminal::live_revoke_tests`.
- Node (host has none): throwaway container per repo from the `tauri-mcp` image (recipe in Task 6 Step 1); git runs on the host.

## Worktrees and branches

| Repo | Worktree | Branch | From |
|---|---|---|---|
| server | `~/fourretout/voltius-dev/wt-stripe` | `feat/stripe-managed-payments` (existing) | HEAD |
| web | `~/fourretout/voltius-dev/wt-stripe-web` | `feat/stripe-billing` | `origin/main` |
| app | `~/fourretout/voltius-dev/wt-stripe-app` | `feat/stripe-billing` | `origin/dev` |
| admin-dashboard | `~/fourretout/voltius-dev/wt-stripe-admin` | `feat/stripe-billing` | `origin/main` |
| docs | `~/fourretout/voltius-dev/wt-stripe-docs` | `docs/stripe-billing` | `origin/main` |

Create each with `git -C ~/fourretout/voltius-dev/<repo> fetch origin && git -C ~/fourretout/voltius-dev/<repo> worktree add ../<worktree> -b <branch> <from>` in the first task that touches the repo.

## Review Focus

1. A preview taken, then seats changed in the dialog, then "Confirm" — the charge must use the seats and `proration_date` of the latest preview, never a stale one (portal Task 6: confirm sends the last preview's values; test in Task 3 that apply uses the request's `seats`).
2. Double click on "Confirm and pay" — must not send two upgrade calls (Task 6: button disabled while in flight).
3. A migrated LS subscription whose price is a per-subscription copy: the upgrade must target our configured price and the tier must come from the new price (Task 3 test `upgrade_migrated_sub_uses_configured_price`; Task 5 sandbox).
4. Stripe accepts the update but leaves `pending_update` (3-D Secure, decline): tier and `seat_count` must stay unchanged in the DB (Task 3 test `upgrade_pending_update_keeps_tier`).
5. Lowering seats exactly to `used` is allowed, one below is refused (Task 4 tests on both sides of the boundary).

---

### Task 1: Sandbox spike of the upgrade calls under Managed Payments

**Files:**
- Modify: `docs/superpowers/plans/billing-release-gate.md` (append section "Plan 2 spike")
- Create: `scripts/billing-test/upgrade-spike.sh`

**Interfaces:**
- Produces: the recorded facts Tasks 2–3 rely on: (a) `POST /v1/invoices/create_preview` with `subscription_details[...]` accepted under MP; (b) `POST /v1/subscriptions/{id}` with `items[0][price]` swap accepted; (c) `proration_date` accepted on both; (d) `payment_behavior=pending_if_incomplete` accepted or not; (e) shape of the preview response (`amount_due`, `subtotal`, `total_taxes` or `tax`, proration lines with `parent.subscription_item_details.proration` or `proration`); (f) where the card lives (`sub.default_payment_method` vs `customer.invoice_settings.default_payment_method`); (g) a decline/3DS result with `pending_if_incomplete` (card `4000000000000341` attached via the MP portal if the API cannot attach it); (h) currency of every sandbox subscription.

- [ ] **Step 1:** Find a live sandbox subscription: `scripts/billing-test/api.sh`-style curl with `~/.stripe-test/sk_test` on `GET /v1/subscriptions?status=active`. If none is Pro, ask the controller to have the owner pay one Pro monthly test Checkout (card 4242) through `scripts/billing-test/run.sh start` — do not create subscriptions through the API (MP forbids it).
- [ ] **Step 2:** Write `upgrade-spike.sh` running (a)–(d) against that sub with the Teams monthly sandbox price and quantity 3, printing raw JSON to `/tmp/spike-*.json`; run it.
- [ ] **Step 3:** Attach the decline card through the MP customer portal (owner, if needed), rerun (b)+(d), record (g). Then run (h) over all subs.
- [ ] **Step 4:** Append "Plan 2 spike" to the gate doc: one table row per fact (a)–(h) with PASS/FAIL and the exact JSON paths. **If (b) fails, stop and report to the controller: the plan cannot continue without the owner.** If (d) fails, record that Task 3 uses `payment_behavior=error_if_incomplete` and treats a Stripe 402 as `PAYMENT_REQUIRED` without URL.
- [ ] **Step 5:** Commit `docs(billing): plan 2 spike results`.

### Task 2: Stripe client helpers for upgrades

**Files:**
- Modify: `src/billing/stripe.rs` (helpers + tests in its `tests` module)

**Interfaces:**
- Consumes: Task 1 facts (JSON paths, `payment_behavior` value).
- Produces:
  ```rust
  pub struct UpgradeParams<'a> { pub sub_id: &'a str, pub item_id: &'a str, pub price_id: &'a str, pub quantity: u32, pub proration_date: i64 }
  pub struct Card { pub brand: String, pub last4: String }
  pub async fn preview_upgrade(p: &UpgradeParams<'_>) -> Result<Value, StripeError>; // POST /v1/invoices/create_preview
  pub async fn apply_upgrade(p: &UpgradeParams<'_>) -> Result<Value, StripeError>;   // POST /v1/subscriptions/{sub_id}, expand[]=latest_invoice
  pub async fn get_price(id: &str) -> Result<Value, StripeError>;                    // GET /v1/prices/{id}
  pub async fn card_on_file(sub: &Value) -> Result<Option<Card>, StripeError>;       // sub.default_payment_method, else customer.invoice_settings.default_payment_method
  ```

- [ ] **Step 1: Failing tests** (use the existing `mock` / `mock_routes` helpers):
  - `preview_upgrade_posts_subscription_details`: captured form contains `subscription=sub_1`, `subscription_details[items][0][id]=si_1`, `subscription_details[items][0][price]=price_t`, `subscription_details[items][0][quantity]=3`, `subscription_details[proration_behavior]=always_invoice`, `subscription_details[proration_date]=1800000000`; path `/v1/invoices/create_preview`.
  - `apply_upgrade_swaps_price_and_invoices_now`: path `/v1/subscriptions/sub_1`; form has `items[0][id]=si_1`, `items[0][price]=price_t`, `items[0][quantity]=3`, `proration_behavior=always_invoice`, `proration_date=1800000000`, `payment_behavior=<Task 1 value>`, `expand[]=latest_invoice`.
  - `card_on_file_prefers_subscription_default`: sub with `default_payment_method:"pm_1"` → GETs `/v1/payment_methods/pm_1`, returns `Card{brand:"visa",last4:"4242"}`.
  - `card_on_file_falls_back_to_customer` and `card_on_file_none_when_absent` (returns `Ok(None)`, no panic).
- [ ] **Step 2:** Run `cargo test billing::stripe::tests` → the new tests FAIL (unresolved functions).
- [ ] **Step 3:** Implement the four functions and two structs in `src/billing/stripe.rs`, reusing `request()`; ids come from DB/Stripe only (same rule as existing helpers).
- [ ] **Step 4:** Run `cargo test billing::stripe::tests` → PASS.
- [ ] **Step 5:** Clippy, commit `feat(billing): stripe helpers for plan upgrades`.

### Task 3: Upgrade routes

**Files:**
- Create: `src/routes/billing_upgrade.rs` (handlers + tests)
- Modify: `src/routes/mod.rs` (declare module; add `coded_error_with`), `src/main.rs` (two routes next to `/v1/billing/seats`, same auth layer), `src/routes/billing.rs` (make `fetch_billing_row`, `BillingRow`, `status_response`, `migration_pending_response`, `PER_SEAT_PLANS`, `MIN_SEATS`, `get_subscription` `pub(crate)` as needed)

**Interfaces:**
- Consumes: Task 2 helpers; `persist_for_user(.., LinkMode::CurrentOnly)`, `price_id_for(Plan, yearly)`, `Plan::parse`, `Plan::per_seat`, `teams::owner_seats_used(pool, owner) -> Result<i64, StatusCode>`, `billing::get_subscription` handler (returns `SubscriptionInfoResponse`).
- Produces:
  ```rust
  // routes/mod.rs
  pub fn coded_error_with(status: StatusCode, code: &str, extra: serde_json::Value) -> Response; // body = {"error": code, ..extra}
  // routes/billing_upgrade.rs
  #[derive(Deserialize)] pub struct UpgradeRequest { pub plan: String, pub seats: Option<u32>, pub proration_date: Option<i64> }
  #[derive(Serialize)] pub struct CardInfo { pub brand: String, pub last4: String }
  #[derive(Serialize)] pub struct PreviewLine { pub description: String, pub amount: i64 }
  #[derive(Serialize)] pub struct UpgradePreviewResponse {
      pub currency: String, pub amount_due: i64, pub subtotal: i64, pub tax: i64, pub credit: i64,
      pub lines: Vec<PreviewLine>, pub next_renewal_at: i64, pub next_renewal_amount: i64,
      pub interval: String, pub card: Option<CardInfo>, pub proration_date: i64,
  }
  pub async fn preview_upgrade(State<PgPool>, Extension<AuthUser>, Json<UpgradeRequest>) -> Result<Json<UpgradePreviewResponse>, Response>;
  pub async fn apply_upgrade(State<PgPool>, Extension<AuthUser>, Json<UpgradeRequest>) -> Result<Json<SubscriptionInfoResponse>, Response>;
  ```
  Routes: `POST /v1/billing/upgrade/preview`, `POST /v1/billing/upgrade`.

Shared resolution (private `async fn resolve(pool, user, &UpgradeRequest) -> Result<Resolved, Response>`), in this order:
1. self-hosted → 503; LS row → `BILLING_MIGRATION_PENDING` 409; no `billing_subscription_id` or status `expired` → 404 `NO_SUBSCRIPTION`.
2. Stored status `incomplete`/`past_due`/`unpaid` → 409 `PAYMENT_PENDING` with `invoice_url` from `get_subscription_with_invoice` (`latest_invoice.hosted_invoice_url`, omitted if absent); stored `cancelled` → 409 `RESUME_FIRST`.
3. `Plan::parse` fails → 400; target order ≤ order of `users.subscription_tier` → 422 `NOT_AN_UPGRADE`.
4. Per-seat target: seats default = current Stripe quantity if current plan is per-seat, else 3; `< 3` → 422 (bare, like checkout); `< owner_seats_used` → 422 `SEATS_BELOW_MEMBERS` with `{"used": n}`. Pro target is impossible (never an upgrade).
5. `get_subscription`: Stripe status `trialing` → 409 `TRIAL_ACTIVE`. Interval = `items.data[0].price.recurring.interval` (`year` → yearly). Price = `price_id_for(plan, yearly)` else 503. `get_price(price)` currency ≠ `sub.currency` → 409 `UNSUPPORTED_CURRENCY`.

Preview: `proration_date` = now (server clock); response from Task 1 paths: `credit` = absolute sum of negative proration line amounts; `tax` = sum of `total_taxes[].amount` (or `tax`, per Task 1); `next_renewal_at` = item `current_period_end`; `next_renewal_amount` = target `unit_amount × quantity`; `card` from `card_on_file`.

Apply: `proration_date` missing → 400; `now − proration_date > 600` or `> now` → 409 `PREVIEW_EXPIRED`. Call `apply_upgrade`. Response `pending_update` non-null → 402 `PAYMENT_REQUIRED` with `invoice_url` = `latest_invoice.hosted_invoice_url`, DB untouched. Otherwise `parse_subscription` → `persist_for_user(CurrentOnly)` → `UPDATE users SET seat_count` (only `admin_override = FALSE`, as `update_seats` does) → audit row written the same way `routes/webhooks.rs` writes its relink audit → return `get_subscription` handler output.

- [ ] **Step 1: Failing tests** in `billing_upgrade.rs` (follow `routes/billing.rs` tests: `test_pool_or_skip!`, `BillingMode::hosted()`, `mock_routes`, `verified_user`, `set_billing`, env price vars `BILLING_PRICE_TEAMS_MONTHLY=price_tm`, `BILLING_PRICE_BUSINESS_MONTHLY=price_bm`, `BILLING_PRICE_TEAMS_YEARLY=price_ty`):
  - `preview_ls_row_is_migration_pending` → 409 `BILLING_MIGRATION_PENDING`.
  - `preview_without_subscription_is_404` → 404 `NO_SUBSCRIPTION`.
  - `preview_incomplete_returns_invoice_url` → 409 `{"error":"PAYMENT_PENDING","invoice_url":"https://inv"}`.
  - `preview_cancelled_is_resume_first`, `preview_same_or_lower_plan_is_not_an_upgrade` (teams → teams and teams → pro both 422 `NOT_AN_UPGRADE`).
  - `preview_teams_two_seats_is_422`, `preview_seats_below_members_is_422_with_used` (owner with 5 members, seats 4 → `{"error":"SEATS_BELOW_MEMBERS","used":5}`).
  - `preview_trialing_is_trial_active`, `preview_currency_mismatch_is_409` (sub `currency:"eur"`, price `currency:"usd"`).
  - `preview_pro_yearly_to_teams_uses_yearly_price_and_maps_amounts`: sub item `price.recurring.interval:"year"`; asserts the preview call carried `price_ty`, and the response `amount_due=41827`, `tax=6971`, `credit=6421`, `interval="year"`, `card.last4="4242"`, `next_renewal_amount=54000` (mocked price `unit_amount` 18000 × 3 seats).
  - `apply_rejects_stale_proration_date` → 409 `PREVIEW_EXPIRED` and no Stripe call captured.
  - `apply_success_persists_tier_and_seats`: mocked updated sub with Teams product → DB tier `teams`, `seat_count=3`, response tier `teams`; captured `items[0][quantity]=3` equals the request's seats.
  - `upgrade_pending_update_keeps_tier`: response with `pending_update:{...}` → 402 `{"error":"PAYMENT_REQUIRED","invoice_url":...}`, DB tier still `pro`, `seat_count` unchanged.
  - `upgrade_migrated_sub_uses_configured_price`: sub item price `price_ls_copy` (unknown) on a Pro product → apply sends `price_tm`.
  - `teams_to_business_defaults_to_current_quantity`: no `seats` in body, current quantity 7 → sends 7.
- [ ] **Step 2:** Run `cargo test routes::billing_upgrade` → FAIL.
- [ ] **Step 3:** Implement `coded_error_with`, the module, the routes.
- [ ] **Step 4:** Run `cargo test routes::billing_upgrade routes::billing billing::` → PASS; then full suite in background, expect the previous count + new tests, only the known flake allowed.
- [ ] **Step 5:** Clippy, commit `feat(billing): upgrade preview and apply on the same subscription`.

### Task 4: Seat floor and deletion during a pending payment

**Files:**
- Modify: `src/routes/billing.rs` (`update_seats`), `src/routes/account_deletion.rs` (before the `stop_renewal` call at ~line 259)

**Interfaces:**
- Consumes: `coded_error_with` (Task 3), `teams::owner_seats_used`.
- Produces: `POST /v1/billing/seats` → 422 `{"error":"SEATS_BELOW_MEMBERS","used":n}` when `seats < used`, checked before any Stripe call; account deletion on a `stripe` row with stored status `incomplete` → 409 `PAYMENT_PENDING`.

- [ ] **Step 1: Failing tests:** `seats_equal_to_members_is_allowed` (5 members, seats 5 → 204, Stripe called), `seats_below_members_is_refused_before_stripe` (5 members, seats 4 → 422 with `used:5`, no captured Stripe request), `deletion_with_pending_first_payment_is_409` (row `stripe`/`incomplete` → 409 `PAYMENT_PENDING`, account not deleted).
- [ ] **Step 2:** Run `cargo test routes::billing routes::account_deletion` → the three FAIL.
- [ ] **Step 3:** Implement both guards.
- [ ] **Step 4:** Run the same filter → PASS; full suite in background.
- [ ] **Step 5:** Clippy, commit `feat(billing): refuse seats below members; clear error on deletion during pending payment`.

### Task 5: Sandbox validation of the routes

**Files:**
- Modify: `docs/superpowers/plans/billing-release-gate.md` (section "Plan 2 results"), `scripts/billing-test/api.sh` only if a helper is missing.

**Interfaces:**
- Consumes: the built branch, `scripts/billing-test/run.sh start|stop`.
- Produces: PASS/FAIL table the runbook cites.

- [ ] **Step 1:** `run.sh start`; through `api.sh` as the sandbox Pro user: preview Pro → Teams 3 seats; apply with the returned `proration_date`; check in Stripe the invoice total equals the preview `amount_due` and the sub keeps its id and `current_period_end`; DB tier `teams`.
- [ ] **Step 2:** Teams → Business (default seats = current); seats below members on a team with members → 422; decline card case (from Task 1) → 402 with invoice URL and tier unchanged; preview with a 700-second-old `proration_date` on apply → 409.
- [ ] **Step 3:** Relinked metadata-less sub from the plan-1 gate (unknown per-sub price) → upgrade uses the configured price, tier from the new product.
- [ ] **Step 4:** `run.sh stop`; record results; commit `test(billing): plan 2 sandbox results`.

### Task 6: Portal — upgrade dialog, paid-subscription field, error copy

**Files:**
- Create: `web/portal/app/account/UpgradeModal.tsx`
- Modify: `web/portal/lib/api.ts`, `web/portal/app/account/page.tsx`

**Interfaces:**
- Consumes: Task 3 routes and codes; Task 4 `SEATS_BELOW_MEMBERS`.
- Produces (api.ts):
  ```ts
  export interface UpgradePreview { currency: string; amount_due: number; subtotal: number; tax: number; credit: number; lines: { description: string; amount: number }[]; next_renewal_at: number; next_renewal_amount: number; interval: "month" | "year"; card: { brand: string; last4: string } | null; proration_date: number }
  export function previewUpgrade(plan: "teams" | "business", seats: number, token: string): Promise<UpgradePreview>
  export function applyUpgrade(plan: "teams" | "business", seats: number, prorationDate: number, token: string): Promise<SubscriptionInfo>
  // SubscriptionInfo gains has_paid_subscription?: boolean; billing_provider?: string | null
  // ApiError exposes the server `error` code and the parsed body (add `code` / `body` if absent)
  ```
  Deep link: `/account?upgrade=teams|business` (alongside the existing `?token=`).

- [ ] **Step 1:** Worktree + node container: `git -C ~/fourretout/voltius-dev/web worktree add ../wt-stripe-web -b feat/stripe-billing origin/main`; `docker volume create wt-stripe-web-nm`; `docker run -d --name wt-stripe-web --entrypoint sleep -v ~/fourretout/voltius-dev/wt-stripe-web:/app -v wt-stripe-web-nm:/app/portal/node_modules -w /app/portal tauri-mcp infinity`; `docker exec -u root wt-stripe-web chown -R 1001:1001 /app/portal/node_modules`; `docker exec wt-stripe-web sh -c 'CI=true pnpm install --frozen-lockfile'` (same pattern for `landing` in Task 7).
- [ ] **Step 2:** api.ts: the two functions, the type, `has_paid_subscription`/`billing_provider` on `SubscriptionInfo`, error code exposure.
- [ ] **Step 3:** `UpgradeModal.tsx` per the mockup: props `{ plan, initialSeats, minSeats, token, onClose, onUpgraded(info) }`; seat stepper (min = max(3, used_seats ?? 0)); preview on open and on seat change (debounced ~300 ms; ignore responses older than the latest request); lines "‹Plan› · N seats · ‹period›", "Unused time on ‹current›" (negative), "Tax", total "Due today", "Then $X + tax per year|month, renewing ‹date›", card line (hidden when `card` is null), buttons "Cancel" / "Confirm and pay $X" (disabled while previewing or applying), fine print (exact copy from Global Constraints). Confirm sends the seats and `proration_date` of the preview currently displayed. Money via `Intl.NumberFormat(undefined,{style:"currency",currency})` on minor units. Errors: `PAYMENT_REQUIRED` → `window.location.href = invoice_url`; `PREVIEW_EXPIRED` → re-preview, keep dialog; `SEATS_BELOW_MEMBERS` → "You have N members; remove members before lowering seats below N."; `PAYMENT_PENDING` → link "Finish your pending payment"; `TRIAL_ACTIVE` → "Upgrade when your trial ends, or contact us."; others → server message or "Upgrade failed. Try again or contact us."
- [ ] **Step 4:** page.tsx: `hasLsSubscription` → `hasPaidSubscription` (from `has_paid_subscription ?? has_ls_subscription`); `PlanCard.handleAction`: paid + higher plan → open `UpgradeModal`; paid + lower plan → no portal call, show "Contact us to switch" (mailto `contact@voltius.app`); `?upgrade=` param opens the dialog once data is loaded and the user is paid, then is removed with `history.replaceState`; seats "Update" shows `SEATS_BELOW_MEMBERS` copy; `BILLING_MIGRATION_PENDING` → "Billing is being upgraded, try again in a few minutes."; rename the `// ... no LS subscription yet` comment.
- [ ] **Step 5:** `docker exec wt-stripe-web pnpm lint && docker exec wt-stripe-web pnpm build` → both succeed.
- [ ] **Step 6: Screenshots.** Start the server from Task 5's stack (`run.sh start`) and the portal (`pnpm dev` in the container, `NEXT_PUBLIC_API_URL` → the sandbox server); with the sandbox Pro user capture: dialog loaded, after seat +1, a decline redirect target, "Contact us to switch" on a lower plan. Save PNGs under `/tmp/plan2-shots/` and hand them to the controller for the owner's OK. Do not mark the task done before that OK.
- [ ] **Step 7:** Commit on `feat/stripe-billing`: `feat(portal): upgrade dialog with exact prorated charge`.

### Task 7: Landing — legal pages and plan comments

**Files:**
- Modify: `web/landing/app/privacy/page.tsx` (~lines 49, 100, 122), `web/landing/app/terms/page.tsx` (~line 62), `web/shared/plans.ts` (comments lines ~5, ~13), `web/landing/app/plans.test.ts` (only if it asserts LS wording)

**Interfaces:** none.

- [ ] **Step 1: Failing test** in `plans.test.ts` (or a new `legal.test.ts` next to it): rendering/reading the privacy and terms page sources contains "Stripe" and does not contain "Lemon Squeezy".
- [ ] **Step 2:** `docker exec wt-stripe-web sh -c 'cd /app/landing && pnpm test'` → FAIL.
- [ ] **Step 3:** Privacy: billing paragraph → "Billing: handled by Stripe (Stripe Payments Europe, Ltd., Ireland), which acts as reseller and merchant of record for paid plans. We receive …" (keep the rest of the sentence's meaning); processing row → `"Email, Stripe customer ID"`; sub-processor entry → "Stripe — payment processing and merchant of record (Ireland/USA; …)" keeping the existing safeguards wording style; bump "Last updated" to the commit date. Terms: payment processor sentence → Stripe as reseller/merchant of record. `plans.ts` comments: "Stripe" instead of "LemonSqueezy"; Teams trial label unchanged.
- [ ] **Step 4:** `pnpm test` and `pnpm build` in landing → PASS.
- [ ] **Step 5:** Commit `docs(legal): Stripe replaces Lemon Squeezy as payment provider`.

### Task 8: App — upgrade handoff, seat error, wording

**Files:**
- Modify: `voltius/src/utils/billing.ts` (`openPortal`), `voltius/src/services/billingCheckout.ts`, `voltius/src/components/settings/BuySeatsModal.tsx`, `voltius/src/stores/subscriptionStore.ts` (type only), `voltius/src/services/billingTrial.ts` and `voltius/src/utils/deleteAccount.ts` (comments), every `voltius/src/i18n/locales/*/settings.json` (new key)
- Test: `voltius/src/utils/billing.callers.test.ts` (extend) or new `voltius/src/services/billingCheckout.test.ts`

**Interfaces:**
- Consumes: portal deep link `?upgrade=` (Task 6), `SEATS_BELOW_MEMBERS` body `{used}` (Task 4).
- Produces: `openPortal(options?: { upgrade?: "teams" | "business" }): Promise<void>` — appends `upgrade=<plan>` to the URL (with or without token); i18n key `settings.account.buySeats.errorSeatsBelowMembers` = "You have {{used}} members. Remove members before going below {{used}} seats." (translated per locale).

- [ ] **Step 1:** Worktree from `origin/dev` and node container as in Task 6 Step 1 (mount at `/app`, node_modules volume `wt-stripe-app-nm`).
- [ ] **Step 2: Failing tests:** `openBillingCheckout("teams")` with a mocked 409 `{"error":"ALREADY_SUBSCRIBED"}` calls `openUrl` with a URL containing `upgrade=teams` and returns `true`; same for `"pro"` → returns `false`, no `openUrl`; `openPortal({upgrade:"business"})` on the default server builds `https://app.voltius.app/account?token=…&upgrade=business`, on a self-hosted server `https://app.voltius.app/account?upgrade=business`.
- [ ] **Step 3:** Run `pnpm vitest run src/services/billingCheckout.test.ts src/utils/billing.callers.test.ts` → FAIL.
- [ ] **Step 4:** Implement; `BuySeatsModal`: on 422 with `error === "SEATS_BELOW_MEMBERS"` show the new key with `used`; `subscriptionStore` response type gains `has_paid_subscription?`, `billing_provider?` (no behaviour change); comments say Stripe.
- [ ] **Step 5:** Run the two test files plus `pnpm vitest run src/components/settings` and the repo's typecheck script → PASS.
- [ ] **Step 6: Screenshot** of the BuySeatsModal error (app dev build or component render in the existing screenshot tooling) → controller → owner OK.
- [ ] **Step 7:** Commit `feat(billing): hand plan upgrades to the account page; explain seat floor`.

### Task 9: Admin dashboard — Stripe summary and fields

**Files:**
- Modify: `admin-dashboard/app/lib/admin-client.ts`, `app/lib/use-meta.ts`, `app/(admin)/admin/HomeDashboard.tsx`, `app/(admin)/admin/users/UserPanel.tsx`, `app/(admin)/admin/users/[id]/page.tsx`

**Interfaces:**
- Consumes (server, already on the branch): `GET /v1/admin/billing/summary` (same shape as the old LS summary), user fields `billing_customer_id`, `billing_subscription_id`, `billing_provider`, `stripe_dashboard_url` (list rows carry `billing_customer_id`, `billing_provider`).
- Produces: `adminApi.billing.summary(opts)`; types `BillingSummaryResponse`, `BillingMetrics`, `BillingRecentOrder` (renamed from `Ls*`); `ls_customer_id`/`ls_subscription_id` replaced by the server names.

- [ ] **Step 1:** Worktree + node container (Task 6 Step 1 pattern).
- [ ] **Step 2:** Rename client types/fields and endpoint; afterwards `grep -rnE 'ls_customer|ls_subscription|LsSummary|LsMetrics|LsRecent|[Ll]emon' app/` returns nothing.
- [ ] **Step 3:** Copy: "Revenue from Stripe · activity from local DB", "Loading from Stripe…", "Recent orders · live from Stripe", link `https://dashboard.stripe.com/payments` "View in Stripe →", toasts "Stripe refresh: …"/"Stripe data refreshed"/"Stripe refresh failed", footer "Stripe data:"; user panel and detail: "Billing customer" linking to `stripe_dashboard_url` when set, plain id otherwise, plus a "Provider" fact showing `billing_provider`; admin override text "block billing webhooks from changing this tier"; `use-meta.ts` comment "whether the backend has billing (Stripe) configured".
- [ ] **Step 3b:** `pnpm lint && pnpm build` → succeed.
- [ ] **Step 4: Screenshots** of home dashboard and a user panel (dashboard dev server against the Task 5 sandbox stack, admin secret from that stack's env) → owner OK.
- [ ] **Step 5:** Commit `feat(admin): Stripe billing summary and fields`.

### Task 10: Docs

**Files:**
- Modify: `docs/docs/teams/billing.md`, `docs/docs/self-hosting/environment.md`, `docs/docs/self-hosting/quickstart.md`, `docs/docs/self-hosting/admin-dashboard.md`

**Interfaces:** none.

- [ ] **Step 1:** Worktree `wt-stripe-docs` on `docs/stripe-billing`.
- [ ] **Step 2:** `teams/billing.md`: subscriptions handled by Stripe (reseller and merchant of record, VAT/sales tax included where applicable); **Manage billing →** opens Stripe's billing portal (invoices, card, cancellation); upgrading Pro → Teams/Business or Teams → Business from the account page with the exact prorated charge shown first, same renewal date; downgrades via contact; seats: minimum 3 and never below the number of members, increases prorated per the existing wording. `environment.md`: self-hosted signal = `STRIPE_SECRET_KEY` unset; billing webhook disabled; no `LEMONSQUEEZY_*`. `quickstart.md`: "no Stripe keys". `admin-dashboard.md`: "billing (Stripe) widgets".
- [ ] **Step 3:** `grep -rni lemon docs/` → no hits outside changelog/blog; build with the repo's documented command (`uv run zensical build` if present in `pyproject.toml`) → succeeds.
- [ ] **Step 4:** Commit `docs: Stripe billing, upgrades and seat floor`.

### Task 11: Cutover runbook

**Files:**
- Create: `docs/superpowers/plans/billing-cutover-runbook.md` (server worktree)

**Interfaces:**
- Consumes: spec §6 and §7, Task 5 results, plan-1 gate.

- [ ] **Step 1:** Write the runbook with, per step: action (exact command or dashboard click path), verification, rollback, and a "GO (owner)" checkbox. Steps 0–10 exactly as spec §6 including 0 (Stripe support written answer), 5b (LS sub <LS_SUB_ID> migrated/cancelled, one Stripe sub), and these ordering facts: server and admin dashboard deploy back to back (the server already renamed `ls_customer_id` → `billing_customer_id` in admin responses, so the old dashboard breaks on user pages); web/docs can follow; the app ships in its next release (old apps keep working: they read neutral routes and `has_ls_subscription`). Env var list = names only, never values. Rollback for step 3: redeploy previous image tag; LS still processes until 2027-03-31 as long as step 5 has not run.
- [ ] **Step 2:** Commit `docs(billing): cutover runbook`.

## Addendum (2026-12-06): downgrade at renewal (spec §8)

### Task 12: Server — scheduled downgrade routes, columns, webhooks

**Files:**
- Create: `migrations/078_billing_scheduled_change.sql`, `src/routes/billing_downgrade.rs`
- Modify: `src/billing/stripe.rs` (schedule helpers), `src/routes/billing.rs` (`get_subscription` field `scheduled_change`, `update_seats` 409, `stop_renewal` releases), `src/routes/billing_upgrade.rs` (409 `DOWNGRADE_SCHEDULED`), `src/routes/webhooks.rs` (schedule events and clearing), `src/routes/admin.rs` (user detail fields), `src/main.rs` (routes), `docs/superpowers/plans/billing-cutover-runbook.md` (webhook events list; step to watch the first real downgrade)

**Interfaces:**
- stripe.rs:
  - `create_schedule_from(sub_id) -> Value`
  - `set_downgrade_phases(schedule_id, current_price, current_qty, period_end, target_price, target_qty) -> Value`
  - `release_schedule(schedule_id) -> Value`
  - Form fields exactly as in spec §8 and the spike section of billing-release-gate.md.
- Routes: `POST /v1/billing/downgrade` `{plan, seats?}`, `DELETE /v1/billing/downgrade`.
- Error codes:
  - `NOT_A_DOWNGRADE` (422)
  - `DOWNGRADE_SCHEDULED` (409)
  - `NO_SCHEDULED_CHANGE` (404)
  - plus the upgrade chain codes.
- `get_subscription.scheduled_change: {plan, seats, effective_at (unix)} | null`.

- [ ] **Step 1:** Failing tests (mocked Stripe, as in billing_upgrade tests):
  - Schedule Teams→Pro: create + phases requests with the exact fields, then DB columns set and audit written.
  - Business→Teams with seats; seats below members → 422 with `{used}`.
  - Target ≥ current → `NOT_A_DOWNGRADE`.
  - Existing schedule → release then create.
  - `admin_override` → `PLAN_MANAGED` with no Stripe call.
  - DELETE releases and clears; DELETE with nothing → 404.
  - Upgrade preview while scheduled → 409 `DOWNGRADE_SCHEDULED` with no Stripe call.
  - `update_seats` while scheduled → 409.
  - `stop_renewal` with a schedule releases it before `cancel_at_period_end`.
  - Webhooks: `customer.subscription.updated` whose new tier equals the scheduled tier clears the columns; `subscription_schedule.released` clears; sub `schedule` null clears; `deleted` clears.
  - Pro target response contains `members_losing_access`.
- [ ] **Step 2:** Implement. Run focused tests, then the full suite in background, then clippy `-D warnings`.
- [ ] **Step 3:** Commit `feat(billing): schedule plan downgrades at renewal`.

### Task 13: Sandbox validation of the downgrade routes

- [ ] Using the Task 5 stack on `sub_1UjdaAEhMj99zb8wh8w7tCJ2`:
  - upgrade it to Teams ×3;
  - schedule Teams→Pro through the route: Stripe shows a schedule with 2 phases and next invoice 1080, and the DB has the scheduled columns;
  - DELETE: the schedule is released and the columns cleared;
  - schedule again, then cancel via stop_renewal: released, then cancel_at_period_end;
  - resume.
- [ ] End with the sub at Pro ×1 and no schedule.
- [ ] Record a "Plan 2 results: downgrade" section and commit.

### Task 14: Portal — switch dialog, scheduled banner, codes

- Files: `web/portal/app/account/DowngradeModal.tsx` (new), `page.tsx`, `lib/api.ts`.
- Copy exactly as spec §8.
- Screenshots go to the owner for OK.

### Task 15: Docs and admin

- docs `teams/billing.md` downgrade text.
- admin-dashboard user detail "Scheduled: ‹plan› on ‹date›".
