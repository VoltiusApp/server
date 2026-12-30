# Stripe Managed Payments — Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Lemon Squeezy with Stripe Managed Payments in `voltius-server` in one release, with provider-neutral billing columns, without ever downgrading the existing paying customer.

**Architecture:** A `src/billing/` module owns everything billing: provider-neutral state and persistence (`mod.rs`), configuration (`config.rs`), the only Stripe HTTP client (`stripe.rs`), and admin metrics (`metrics.rs`). Routes (`billing.rs`, `webhooks.rs`, `account_deletion.rs`, `admin.rs`) call into it. Every webhook re-fetches the subscription from Stripe and persists current state, so delivery order and retries don't matter.

**Tech Stack:** Rust, axum 0.7, sqlx 0.8 (Postgres), reqwest 0.12 (form-encoded Stripe API, pinned `Stripe-Version: 2025-03-31.basil`), hmac/sha2/hex (already deps). No Stripe SDK.

**Spec:** `docs/superpowers/specs/2026-12-05-stripe-managed-payments-migration-design.md`

**Out of this plan (separate plan):** admin-dashboard, web (portal, landing terms/privacy/delete-account), docs, app. **Ops prerequisites (owner + runbook, spec §5.9/§6.1):** dedicated Stripe account with MP, sandbox spike. Tasks 1–9 only need a Stripe *test* key and run against a local mock; Task 10 needs the owner's Stripe test account.

## Global Constraints

- API version header on every Stripe call: `Stripe-Version: 2025-03-31.basil`. Base URL `https://api.stripe.com`, overridable by `STRIPE_API_BASE` (tests only).
- Env: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `BILLING_PRICE_{PRO,TEAMS,BUSINESS}_{MONTHLY,YEARLY}`, `BILLING_PRODUCT_{PRO,TEAMS,BUSINESS}` (comma-separated lists). No `LEMONSQUEEZY_*`, `LS_*` anywhere after Task 9.
- Self-hosted ⇔ `STRIPE_SECRET_KEY` unset/blank. Startup refuses when `LEMONSQUEEZY_API_KEY` is set and `STRIPE_SECRET_KEY` is not.
- Column names: `billing_provider`, `billing_customer_id`, `billing_subscription_id`, `billing_subscription_status`, `billing_price_id`. Provider values: `'stripe'`, `'lemonsqueezy'`.
- Stored statuses: `active`, `trialing`, `past_due`, `cancelled`, `expired`, `unpaid`, `incomplete`.
- Per-seat plans `teams`, `business`; seat floor 3 (unchanged).
- Every user UPDATE from billing keeps `AND admin_override = FALSE`.
- An unrecognised price/product **never changes `subscription_tier`**.
- `GET /v1/billing/subscription` keeps `has_ls_subscription` (same meaning as `has_paid_subscription`).
- Error codes: `BILLING_MIGRATION_PENDING` (409), `ALREADY_SUBSCRIBED` (409).
- Tests: DB tests use `crate::test_pool_or_skip!()` + `TEST_DATABASE_URL`; env-mutating tests hold `test_support::env_lock()`. Run on Oracle with a throwaway Postgres container (never `sudo`/`apt` on the host).
- Minimal code comments. Commit trailer per repo session rules.

## Review Focus

1. **The paying customer's row** (`billing_provider='lemonsqueezy'`, Pro, `trial_ends_at` NULL) through migration 077 and the new code: stays Pro, all ids kept, every mutating billing route answers `409 BILLING_MIGRATION_PENDING`. → tests in Tasks 1, 5, 7.
2. **Toolkit-migrated subscription arriving with an unknown price, status `trialing`, no `metadata.user_id`** → relinked by email, stored `active`, tier from product id or kept. → Task 6.
3. **Events for a subscription that is not the user's current one** (old sub after a plan switch, deleted later) → ignored, no downgrade. → Task 3.
4. **Prod env misconfigured** (LS key left, no Stripe key) → refuses to start instead of opening all gates. → Task 2.
5. **Webhook replay / stale signature / out-of-order delivery** → 401 for bad or >300 s old signatures; re-fetch makes order irrelevant. → Task 6.

---

### Task 1: Neutral billing columns (migration 077 + renames)

**Files:**
- Create: `migrations/077_billing_provider_neutral.sql`
- Modify (mechanical rename of column names and `'on_trial'`): `src/routes/billing.rs`, `src/routes/webhooks.rs`, `src/routes/account_deletion.rs`, `src/routes/admin.rs`, `src/routes/auth.rs`, `src/routes/teams.rs`, `src/entitlement.rs`, `src/test_support.rs`
- Test: `src/billing/mod.rs` (new, tests only for now) or `src/db.rs` tests — builder's choice

**Interfaces:**
- Produces: the five `billing_*` columns; `test_support::set_user_billing_status(pool, user, status)` (renamed from `set_user_ls_status`); `entitlement::OWNER_PLAN_COLUMNS` = `"u.subscription_tier, u.trial_ends_at, u.admin_override, u.billing_subscription_id"`.

- [ ] **Step 1: Write the failing test** `migration_077_keeps_lemonsqueezy_subscriber`: seed a user, then (before 077 can't be isolated, so) assert on the migrated schema: insert row with `billing_subscription_id='<LS_SUB_ID>', billing_customer_id='<LS_CUSTOMER_ID>', billing_price_id='1558912', billing_subscription_status='active', billing_provider='lemonsqueezy', subscription_tier='pro'`; assert `effective_tier_for_user == "pro"`; assert inserting `billing_provider='paddle'` fails the CHECK.
- [ ] **Step 2: Run** `cargo test migration_077` → FAIL (column does not exist).
- [ ] **Step 3: Write `077_billing_provider_neutral.sql`**: `ALTER TABLE users RENAME COLUMN ls_customer_id TO billing_customer_id` (and the three others); `ADD COLUMN billing_provider TEXT NULL CHECK (billing_provider IN ('stripe','lemonsqueezy'))`; `UPDATE users SET billing_provider='lemonsqueezy' WHERE billing_subscription_id IS NOT NULL`; `UPDATE users SET billing_subscription_status='trialing' WHERE billing_subscription_status='on_trial'`; rename any index whose name contains `ls_`. Put the down SQL in a trailing comment block (for the PR description).
- [ ] **Step 4: Rename every reference** in the listed files (`ls_subscription_status = 'on_trial'` → `billing_subscription_status = 'trialing'`; struct fields `ls_*` → `billing_*`; admin CSV header `ls_customer_id` → `billing_customer_id`). Behaviour is unchanged in this task.
- [ ] **Step 5: Run** `cargo test` (whole suite, DB on) → all PASS, including the existing `lemonsqueezy_trial_clamps_seat_cap_without_trial_ends_at` (rename it `provider_trial_clamps_seat_cap_without_trial_ends_at`).
- [ ] **Step 6: Commit** `refactor(billing): provider-neutral billing columns (migration 077)`.

### Task 2: Billing config and self-hosted detection

**Files:**
- Create: `src/billing/mod.rs` (module root), `src/billing/config.rs`
- Modify: `src/self_host.rs`, `src/main.rs` (startup guard, `mod billing`), `src/test_support.rs` (`BillingMode` swaps `STRIPE_SECRET_KEY`), `src/routes/meta.rs` (doc comment)

**Interfaces:**
- Produces:
  - `pub enum Plan { Pro, Teams, Business }` with `fn as_tier(&self) -> &'static str` and `fn parse(s: &str) -> Option<Plan>`, `fn per_seat(&self) -> bool`.
  - `pub fn price_id_for(plan: Plan, yearly: bool) -> Option<String>`
  - `pub fn tier_for(price_id: Option<&str>, product_id: Option<&str>) -> Option<&'static str>` — price match first (six `BILLING_PRICE_*`), then product lists (`BILLING_PRODUCT_*`, comma-separated, trimmed).
  - `pub fn stripe_secret_key() -> Option<String>`, `pub fn stripe_webhook_secret() -> Option<String>`
  - `pub fn startup_misconfiguration() -> Option<&'static str>` — `Some(msg)` when `LEMONSQUEEZY_API_KEY` is non-blank and `STRIPE_SECRET_KEY` is blank.

- [ ] **Step 1: Failing tests** (env lock held): `tier_for_matches_configured_prices` (`BILLING_PRICE_TEAMS_YEARLY=price_ty` → `tier_for(Some("price_ty"), None) == Some("teams")`); `tier_for_falls_back_to_product_list` (`BILLING_PRODUCT_PRO="prod_a, prod_b"` → `tier_for(Some("price_unknown"), Some("prod_b")) == Some("pro")`); `tier_for_unknown_is_none`; `price_id_for_empty_env_is_none`; `startup_refuses_ls_key_without_stripe_key` (LS set, Stripe unset → `Some(_)`; both unset → `None`; Stripe set → `None`); `self_hosted_follows_stripe_key` (non-test cfg path exercised through `BillingMode::hosted()` / `self_hosted()`).
- [ ] **Step 2: Run** `cargo test billing::config` → FAIL.
- [ ] **Step 3: Implement** the functions above; `self_host::is_self_hosted()` reads `STRIPE_SECRET_KEY`; `main` calls `startup_misconfiguration()` before binding and exits non-zero with `error!` if `Some`.
- [ ] **Step 4: Run** `cargo test` → PASS.
- [ ] **Step 5: Commit** `feat(billing): Stripe config, tier resolution, self-host detection`.

### Task 3: Provider-neutral subscription state and persistence

**Files:**
- Modify: `src/billing/mod.rs`
- Test: same file

**Interfaces:**
- Consumes: `config::tier_for`.
- Produces:
  ```rust
  pub struct SubscriptionState {
      pub provider: &'static str,          // "stripe"
      pub customer_id: Option<String>,
      pub subscription_id: String,
      pub price_id: Option<String>,
      pub product_id: Option<String>,
      pub status: String,                  // already normalised
      pub cancelled: bool,
      pub renews_at: Option<DateTime<Utc>>,
      pub ends_at: Option<DateTime<Utc>>,
      pub seat_count: Option<i32>,
  }
  pub fn normalise_stripe_status(s: &str) -> &'static str;
  pub enum PersistOutcome { Updated(Uuid), Ignored }
  pub async fn persist_for_user(pool: &PgPool, user_id: Uuid, st: &SubscriptionState, link: LinkMode) -> sqlx::Result<PersistOutcome>;
  pub enum LinkMode { CurrentOnly, FirstLink, MigrationRelink }
  pub async fn end_subscription(pool: &PgPool, subscription_id: &str, reason: &str) -> sqlx::Result<Option<Uuid>>;
  ```
- Status map: `active`→`active`, `trialing`→`trialing`, `past_due`→`past_due`, `unpaid`→`unpaid`, `incomplete`→`incomplete`, `canceled`|`incomplete_expired`→`expired`, `paused`→`past_due`; `cancel_at_period_end=true` on a live sub is reported through `cancelled`, and stored status becomes `cancelled`.

- [ ] **Step 1: Failing tests:**
  - `persist_current_only_ignores_other_subscription`: user has `billing_subscription_id='sub_new'`; persist state for `sub_old` with `CurrentOnly` → `Ignored`, row unchanged.
  - `persist_unknown_tier_keeps_stored_tier`: user `pro`; state with price/product unknown → tier still `pro`, other fields updated.
  - `persist_first_link_sets_provider_and_clears_trials`: free user with `trial_ends_at` set, `pro_trial_available=TRUE` → after `FirstLink` with Teams price: tier `teams`, `billing_provider='stripe'`, `trial_ends_at IS NULL`, `trial_used`, both `*_trial_available` FALSE, `seat_count` = state seats.
  - `migration_relink_stores_trialing_as_active`: row `billing_provider='lemonsqueezy'`; state status `trialing` → stored `active`, provider `stripe`, ids replaced, tier kept `pro` when unknown.
  - `admin_override_rows_untouched`.
  - `end_subscription_downgrades_and_records_churn`: returns `Some(uid)`, tier `free`, billing ids NULL, `last_plan_ended_kind='subscription'`, `churn_events.reason` = given reason.
  - `normalise_stripe_status_table` (each mapping above).
- [ ] **Step 2: Run** `cargo test billing::tests` → FAIL.
- [ ] **Step 3: Implement.** `CurrentOnly` adds `AND billing_subscription_id = $sub`; `FirstLink`/`MigrationRelink` set ids and provider. Tier: `COALESCE($tier, subscription_tier)`. `end_subscription` reproduces today's `handle_subscription_expired` SQL with `churn_events.reason = $reason`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(billing): neutral subscription state and persistence`.

### Task 4: Stripe HTTP client

**Files:**
- Create: `src/billing/stripe.rs`
- Test: same file, with an in-process axum mock bound to `127.0.0.1:0` and `STRIPE_API_BASE` pointed at it (env lock held)

**Interfaces:**
- Produces:
  ```rust
  pub struct CheckoutParams<'a> { pub price_id: &'a str, pub quantity: u32, pub user_id: Uuid, pub email: &'a str, pub customer_id: Option<&'a str>, pub success_url: &'a str, pub cancel_url: &'a str }
  pub async fn create_checkout_session(p: CheckoutParams<'_>) -> Result<String /* url */, StripeError>;
  pub async fn get_subscription(id: &str) -> Result<serde_json::Value, StripeError>;
  pub fn parse_subscription(v: &serde_json::Value) -> Option<SubscriptionState>;
  pub fn subscription_user_id(v: &serde_json::Value) -> Option<Uuid>;      // metadata.user_id
  pub async fn customer_email(customer_id: &str) -> Result<Option<String>, StripeError>;
  pub async fn update_quantity(sub_id: &str, quantity: u32, invoice_now: bool) -> Result<serde_json::Value, StripeError>;
  pub async fn set_cancel_at_period_end(sub_id: &str, cancel: bool) -> Result<serde_json::Value, StripeError>;
  pub async fn cancel_now(sub_id: &str) -> Result<(), StripeError>;
  pub async fn create_portal_session(customer_id: &str, return_url: &str) -> Result<String, StripeError>;
  pub fn verify_signature(body: &[u8], header: &str, secret: &str, now: i64) -> bool;
  pub enum StripeError { NotConfigured, Http(u16), Transport, Parse }
  impl From<StripeError> for axum::http::StatusCode // NotConfigured→503, others→502
  ```
- Checkout form fields: `mode=subscription`, `managed_payments[enabled]=true`, `line_items[0][price]`, `line_items[0][quantity]`, `client_reference_id=<user_id>`, `subscription_data[metadata][user_id]=<user_id>`, `customer=<id>` if known else `customer_email`, `success_url`, `cancel_url`.
- `update_quantity`: fetches the sub, then posts `items[0][id]=<first item id>`, `items[0][quantity]`, `proration_behavior=always_invoice|create_prorations`.
- `parse_subscription`: `price_id`/`product_id`/`quantity`/period end from `items.data[0]` (`current_period_end` lives on the item in basil; fall back to top level); `renews_at = None` when `cancel_at_period_end`; `ends_at = ended_at.or(cancel_at)`.
- Signature: header `t=<ts>,v1=<hex>[,v1=…]`; HMAC-SHA256 over `"{t}.{body}"`; any `v1` matching (constant-time) and `|now - t| <= 300`.

- [ ] **Step 1: Failing tests:** `checkout_posts_managed_payments_form` (mock captures form; assert each field above, `Authorization: Bearer sk_test_x`, `Stripe-Version` header; returns `url`); `checkout_uses_customer_when_known`; `update_quantity_sends_item_id_and_proration` (both modes); `set_cancel_at_period_end_posts_flag`; `http_error_maps_to_502_and_missing_key_to_503`; `parse_subscription_reads_item_period_end` (fixture JSON with item-level `current_period_end`); `verify_signature_accepts_valid_rejects_tampered_and_stale` (stale = 301 s).
- [ ] **Step 2: Run** `cargo test billing::stripe` → FAIL.
- [ ] **Step 3: Implement** with one shared `reqwest::Client` built per call (as today) and `.form(&[(k,v)])`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(billing): Stripe API client and webhook signature`.

### Task 5: Billing routes on Stripe

**Files:**
- Modify: `src/routes/billing.rs` (rewrite LS internals; keep handlers, paths, request/response types)
- Test: same file

**Interfaces:**
- Consumes: `config::{Plan, price_id_for}`, `stripe::*`, `billing::{persist_for_user, LinkMode}`.
- Produces: `SubscriptionInfoResponse` gains `has_paid_subscription: bool`, `billing_provider: Option<String>` (keeps `has_ls_subscription`). `pub(crate) async fn stop_renewal(subscription_id: &str) -> Result<(), StatusCode>` (replaces `cancel_ls_subscription`, used by Task 7).
- Success/cancel URLs: env `BILLING_RETURN_URL` (portal account page) — default `https://app.voltius.app/account` if unset. *(builder may confirm the real portal URL from `web/portal`.)*

- [ ] **Step 1: Failing tests:**
  - `checkout_refuses_when_live_subscription_exists` → 409 `ALREADY_SUBSCRIBED`.
  - `checkout_teams_below_three_seats_is_422`; `checkout_pro_sends_quantity_one` (mock).
  - `migration_pending_blocks_mutations`: row `billing_provider='lemonsqueezy'` → portal, seats, cancel, resume each 409 `BILLING_MIGRATION_PENDING`; mock receives no request.
  - `subscription_info_reports_paid_flags`: lemonsqueezy row → `has_ls_subscription=true`, `has_paid_subscription=true`, `billing_provider="lemonsqueezy"`, tier `pro`, `renews_at` unchanged.
  - `seats_update_persists_optimistically_and_calls_stripe` (`invoice_immediately=true` → `always_invoice`).
  - `cancel_then_resume_round_trip` (mock returns sub JSON; DB `subscription_cancelled` true then false).
  - existing seat tests (`effective_seats_*`, `used_seats_*`, `pro_plan_owner_cannot_change_seat_quantity`, …) still pass.
- [ ] **Step 2: Run** `cargo test routes::billing` → FAIL.
- [ ] **Step 3: Implement.** Delete `LemonSubscriptionState`, `parse_ls_subscription`, `mutate_ls_subscription`, `variant_id_for`.
- [ ] **Step 4: Run** `cargo test` → PASS.
- [ ] **Step 5: Commit** `feat(billing): checkout, portal, seats, cancel, resume on Stripe`.

### Task 6: Stripe webhook

**Files:**
- Modify: `src/routes/webhooks.rs` (replace LS handler), `src/main.rs` (route `/v1/webhooks/stripe`; remove `/v1/webhooks/lemonsqueezy`)
- Test: same file

**Interfaces:**
- Consumes: Tasks 3, 4.
- Produces: `pub async fn stripe_webhook(State<PgPool>, Extension<SyncNotifier>, HeaderMap, Bytes) -> StatusCode`.
- Flow: verify (`401` on failure) → parse → event `type`:
  - `checkout.session.completed` → `subscription` id from session; resolve + persist `FirstLink`.
  - `customer.subscription.created|updated` → re-fetch sub; resolve; persist (`FirstLink` if the row has no current sub id or it equals; `MigrationRelink` for step 3; `CurrentOnly` otherwise). Status `expired` → `end_subscription(.., "subscription_expired")`.
  - `customer.subscription.deleted` → `end_subscription(id, "subscription_expired")` (only matches current sub id).
  - `charge.refunded` → when `amount_refunded == amount`: find invoice → subscription; `cancel_now`; `end_subscription(id, "refunded")`. Partial: log only.
  - `charge.dispute.closed` with `status == "lost"` → same with reason `"dispute_lost"`.
  - other → 200.
- User resolution order (spec §5.4): `metadata.user_id` → row by `billing_subscription_id`/`billing_customer_id` → lemonsqueezy row by case-insensitive customer email (`MigrationRelink`, `info!` + `admin_audit_log` entry `billing_relinked`) → warn, 200.
- After any persist/end: `notifier.notify(uid, "token_invalidated")`; spawn `team_plan::reconcile_all_teams` (as today).
- Retries: DB error → 500 (Stripe retries); unknown user → 200.

- [ ] **Step 1: Failing tests** (mock Stripe for re-fetch; signed bodies built with a test helper `sign(body, secret, now)`):
  - `bad_signature_is_401`, `stale_signature_is_401`.
  - `checkout_completed_links_user_from_metadata` → tier from price, provider `stripe`.
  - `migrated_subscription_relinks_lemonsqueezy_row_by_email`: row `billing_provider='lemonsqueezy'`, email `First@Example.com`; Stripe sub without metadata, status `trialing`, unknown price, product in `BILLING_PRODUCT_PRO`, customer email `first@example.com` → provider `stripe`, status `active`, tier `pro`, audit row present.
  - `deleted_old_subscription_does_not_downgrade` (Review Focus 3).
  - `full_refund_ends_access`, `partial_refund_keeps_access`, `lost_dispute_ends_access`, `won_dispute_keeps_access`.
  - `out_of_order_updated_before_created_is_consistent` (both events → same final row).
  - `unknown_user_is_200_and_changes_nothing`.
- [ ] **Step 2: Run** `cargo test routes::webhooks` → FAIL.
- [ ] **Step 3: Implement**; remove `verify_ls_signature`, LS handlers and their tests.
- [ ] **Step 4: Run** `cargo test` → PASS.
- [ ] **Step 5: Commit** `feat(billing): Stripe webhook with migration relink and refund rules`.

### Task 7: Account deletion

**Files:**
- Modify: `src/routes/account_deletion.rs`
- Test: same file

- [ ] **Step 1: Failing tests:** `deletion_stops_stripe_renewal_before_commit` (injected cancel receives `sub_…`); `deletion_of_lemonsqueezy_row_is_409_migration_pending` (nothing deleted); existing deletion tests renamed (`Lemon Squeezy must not be called` → `billing provider must not be called`) still pass.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement:** the locking query selects `billing_provider` too; `'lemonsqueezy'` → new `DeleteAccountError::BillingMigrationPending` → 409 `BILLING_MIGRATION_PENDING`; live path calls `billing::stop_renewal` (sets `cancel_at_period_end`), timeout constant renamed `BILLING_CANCEL_TIMEOUT` (20 s).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(billing): account deletion stops Stripe renewal`.

### Task 8: Admin metrics and admin API

**Files:**
- Create: `src/billing/metrics.rs` (from `src/lemonsqueezy.rs`)
- Delete: `src/lemonsqueezy.rs`
- Modify: `src/routes/admin.rs`, `src/main.rs`

**Interfaces:**
- Produces: `BillingCache` (same shape as `LsCache`), `BillingMetrics` with **the same JSON field names** as `LsMetrics` (`mrr_cents`, `mrr_monthly_cents`, `mrr_annual_cents`, `paying_count`, `on_trial_count`, `past_due_count`, `cancelled_active_count`, `revenue_this_month_cents`, `refunds_30d_cents`, `failed_payments_30d`, `recent_orders`, `currency`), `BillingSummaryResponse` (same fields as `LsSummaryResponse`). Routes: `GET /v1/admin/billing/summary` and the old `/v1/admin/lemonsqueezy/summary` path both mapped to it for one release.
- Stripe sources: `GET /v1/subscriptions?status=all` (paginate `starting_after`, cap as today) for MRR/counts (yearly ÷ 12, × quantity); `GET /v1/invoices?status=paid&created[gte]=<month start>` for revenue; `GET /v1/refunds?created[gte]=<30d>`; `GET /v1/invoices?status=open` with `attempt_count>0` in 30 d for failed payments; last 10 paid invoices for `recent_orders` (`id`, `customer_email`, `status`, `total`, `currency`, `created`, `refunded = amount_paid>0 && charge refunded`).
- Admin user detail + CSV: add `billing_provider`, `billing_subscription_id`, and `stripe_dashboard_url = "https://dashboard.stripe.com/customers/{billing_customer_id}"` when provider is `stripe`.

- [ ] **Step 1: Failing tests:** `metrics_mrr_normalises_yearly_and_quantity` (mock: monthly Teams ×3 at 1000 + yearly Pro 8400 → `mrr_cents = 3000 + 700`); `summary_payload_keeps_ls_field_names` (serialize and assert keys); `user_detail_exposes_billing_provider`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement**; refresher spawned as before (in-process cache is allowed: no correctness meaning, per `CLAUDE.md`).
- [ ] **Step 4: Run** `cargo test` → PASS.
- [ ] **Step 5: Commit** `feat(admin): Stripe-backed billing metrics`.

### Task 9: Remove Lemon Squeezy leftovers

**Files:**
- Modify: `compose.prod.yml` (env block → `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, six `BILLING_PRICE_*`, three `BILLING_PRODUCT_*`, `BILLING_RETURN_URL`), `.env.example`, `README.md`/`docs/` mentions, comments in `entitlement.rs`, `teams.rs`, `meta.rs`, `shared` test helpers.

- [ ] **Step 1: Run** `git grep -n -i -E 'lemon|LS_VARIANT|LS_TEST_MODE|ls_(customer|subscription|variant)'` → lists leftovers.
- [ ] **Step 2: Remove/replace** each, except: migrations ≤ 077, the spec, and the `'lemonsqueezy'` provider value + `has_ls_subscription` field (both intentional).
- [ ] **Step 3: Run** the grep again → only the allowed hits; `cargo clippy --all-targets -- -D warnings` clean; `cargo test` PASS.
- [ ] **Step 4: Commit** `chore(billing): drop Lemon Squeezy configuration and references`.

### Task 10: Test environment and release gate (seats included)

**Files:**
- Create: `compose.billing-test.yml` (server image from the branch, fresh Postgres, `stripe/stripe-cli` running `listen --forward-to server:<port>/v1/webhooks/stripe` with the owner's **test** key), `scripts/billing-test/seed.sql` (synthetic "first customer" row: `billing_provider='lemonsqueezy'`, Pro, `billing_subscription_id='ls_fake_1'`, email `first-customer@example.invalid`, `trial_ends_at` NULL), `docs/superpowers/plans/billing-release-gate.md` (checklist below, filled with results).

Prerequisite: owner's Stripe account with MP in test mode + test products/prices (spec §5.9 step 3, test-mode copy).

- [ ] **Step 1:** Bring the stack up on Oracle; confirm logs say billing mode (not self-hosted) and that removing `STRIPE_SECRET_KEY` while keeping a dummy `LEMONSQUEEZY_API_KEY` makes the server refuse to start.
- [ ] **Step 2: Seed** the synthetic customer; call `GET /v1/billing/subscription` as him → Pro, `has_ls_subscription=true`; portal/seats/cancel/resume/delete → 409 `BILLING_MIGRATION_PENDING`.
- [ ] **Step 3: Seats gate** (Stripe test cards), each with DB check of `seat_count`, `used_seats`, `effective_seats`:
  - Teams checkout 3 seats; Business checkout 5 seats; checkout 2 seats → 422.
  - +2 seats with `invoice_immediately=true` (invoice created now) and +1 without (proration on next invoice); −1 seat; setting 2 → 422.
  - invite members up to cap, next invite refused; during an app-side trial the cap clamps to 10.
  - Pro owner seat change → refused.
- [ ] **Step 4: Lifecycle:** cancel → `subscription_cancelled` true, access kept; resume; plan switch through portal (record whether MP allows it — if not, confirm checkout answers `ALREADY_SUBSCRIBED`); full refund → access ends, churn `refunded`; partial refund → no change; test dispute lost → access ends.
- [ ] **Step 5: Relink rehearsal:** create in Stripe test a subscription without metadata for customer email `first-customer@example.invalid`, unknown price, product listed in `BILLING_PRODUCT_PRO`, then fire `customer.subscription.created` → synthetic row becomes `stripe`, `active`, still Pro.
- [ ] **Step 6:** Record every result in `billing-release-gate.md`; any failure → fix in the owning task, re-run. Tear the stack down (`compose down -v` is fine here: throwaway volumes only).
- [ ] **Step 7: Commit** `test(billing): release-gate environment and results`.
