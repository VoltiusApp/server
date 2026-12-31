# Billing migration: Lemon Squeezy → Stripe Managed Payments

Date: 2026-12-05 · Status: approved by owner 2026-12-05 · Repos: `server`, `admin-dashboard`, `web`, `docs`, `voltius` (app)

## 1. Why

Lemon Squeezy (LS) is winding down: no new sign-ups since 2026-11-16, and it **stops processing every transaction, renewals included, on 2027-03-31** (no extension). LS's official tooling migrates stores to **Stripe Managed Payments** (MP), Stripe's merchant-of-record product. Voltius must move its billing before that date.

Voltius has exactly **one paying customer** (Pro yearly, bought 2026-12-05, renews 2027-12-05, LS subscription `<LS_SUB_ID>`). Protecting that customer is the top priority: **he must not have to do anything and must not lose access at any moment.**

## 2. Goals, non-goals, anti-goals

Goals
- All new purchases (Pro / Teams / Business × monthly / yearly, per-seat for Teams & Business) go through Stripe MP checkout.
- The existing LS subscriber is moved with LS's official migration tool (no card re-entry, same price and renewal date) and his Voltius account is relinked to the Stripe subscription.
- Every LS reference is removed: server code, env vars, compose, admin dashboard (updated + redeployed), web portal, landing pages (terms, privacy, delete-account), docs, app strings.
- Provider-neutral naming in the DB and config so a future provider swap rewrites one module, not the codebase.

Non-goals
- A runtime abstraction that routes between several payment providers.
- General zero-downtime deployment for Voltius (noted as a separate future project).
- PayPal, license keys, affiliates (none used today).

Anti-goals (a "working" migration that does any of these has failed)
- The paying customer loses Pro, even for a minute, or receives anything but a heads-up email and LS's mandatory notice.
- Prod silently flips to self-hosted mode (all paid gates open) because the LS key disappeared.
- Already-installed app versions break on the billing screens.
- A webhook with an unrecognised price downgrades someone to free.

## 3. Facts the design rests on

From LS migration docs (read 2026-12-05):
- Migration Hub at app.lemonsqueezy.com/migration + "LS Migration Toolkit" installed into our Stripe account. Steps: set up (sandbox) → test → go live → migrate subscriptions.
- Each LS product+variant becomes a Stripe product; **each migrated subscription gets its own new Stripe price** (keeps amount/interval). So a migrated subscription's price id will NOT be one of our configured price ids.
- Customers are migrated first (≤72 h). Subscriptions migrate in batches after a **14-day customer notice**; migration itself charges nothing; billing-cycle timing is preserved; most cards need no re-entry.
- After a successful move, **LS cancels the subscription on its side.**
- Before subscription migration, LS blocks new orders via its API (irreversible). So all new sales must already go through Stripe.
- Mapping reports (LS customer id → Stripe customer id; subscriptions) are downloadable. Whether migrated Stripe objects carry LS ids in metadata: not stated.
- Recommended latest start: mid-January 2027. End-to-end 4–8 weeks.

From Stripe MP docs:
- France is an eligible business location; eligibility review applies. Direct integrations only.
- Integration = Checkout Sessions with `managed_payments[enabled]=true`, `mode=subscription`, API version ≥ `2025-03-31.basil`. Products need an eligible `tax_code`. Monthly and yearly prices supported. Checkout accepts a line-item `quantity`.
- **Not stated by the docs** (must be proven in the sandbox, see §6.1): changing quantity on a live MP subscription (+ proration), cancel-at-period-end / resume via API, Stripe Customer Portal on MP subscriptions. Docs say buyers manage subscriptions at link.com and that sellers "can also offer" the Customer Portal; the API cannot change a MP subscription's `default_payment_method`.
- Fees: 3.5 % + Stripe processing; migrating LS merchants get 1.5 % until 2027-12-01. Statement descriptor shows `LINK.COM* …`. Stripe may refund eligible requests within 60 days on its own.

From the code (server `main` @ `bb65d94`):
- LS lives in `src/lemonsqueezy.rs` (admin MRR metrics cache), `src/routes/billing.rs` (checkout, portal, seats, cancel, resume, subscription info), `src/routes/webhooks.rs` (created/updated/cancelled/expired), `src/routes/account_deletion.rs` (stops renewal before deleting), `src/routes/admin.rs` (LS summary endpoint, paid counts via `ls_subscription_id IS NOT NULL`, user detail/CSV export), `src/entitlement.rs` + `src/routes/teams.rs` (`ls_subscription_status = 'on_trial'`, paid flag from `ls_subscription_id`), `src/routes/auth.rs` (JWT tier), `src/self_host.rs`, `src/main.rs` (routes, cache), `src/test_support.rs`, `compose.prod.yml` (env), migrations 001/020.
- **`self_host::is_self_hosted()` = `LEMONSQUEEZY_API_KEY` unset.** Self-hosted mode bypasses every tier gate.
- `entitlement::effective_tier` only uses the paid-sub flag to stop an expired *trial* from reverting a paid user; the paying customer has `trial_ends_at = NULL`, so his Pro does not depend on the subscription id being present.
- `handle_subscription_updated` downgrades to `free` when the variant is unknown (`tier_for_subscription_update`).
- `GET /v1/billing/subscription` returns `has_ls_subscription`; clients in the field read it.
- Other repos: admin-dashboard (`HomeDashboard.tsx`, `users/UserPanel.tsx`, `users/[id]/page.tsx`, `lib/admin-client.ts`, `lib/use-meta.ts`); web (`portal/app/account/page.tsx`, `portal/lib/api.ts`, `shared/plans.ts`, `landing/app/{terms,privacy,delete-account}/page.tsx`, `landing/app/plans.test.ts`); docs (`teams/billing.md`, `self-hosting/{environment,quickstart,admin-dashboard}.md`); app (`src/services/billingTrial.ts`, `src/utils/deleteAccount.ts`, an e2e skill doc).

## 4. Approaches considered

1. **Parallel run** — add Stripe beside LS, both live until the customer is migrated, then delete LS. Safest overlap, but builds and tests code that is deleted within four months.
2. **Generic provider layer** — rename to neutral columns and put both providers behind a common interface with routing. Cleanest on paper, most work, and abstracts over a provider that is about to disappear; provider quirks (seats, portal, proration) leak through anyway.
3. **One-shot cutover with neutral naming (chosen by the owner)** — replace LS with Stripe in one release; DB columns and price env vars get provider-neutral names; everything Stripe-specific lives in one module. No LS code survives the release. The existing subscriber is safe because his tier is stored in our DB and nothing in the new code can downgrade him; he is relinked when his migrated subscription reaches Stripe.

Owner picked 3 ("bascule d'un coup"), plus the light neutral layer instead of a routing abstraction.

## 5. Design

### 5.1 Data model (new migration `077_billing_provider_neutral.sql`)

Rename, keeping data:
- `ls_customer_id` → `billing_customer_id`
- `ls_subscription_id` → `billing_subscription_id`
- `ls_subscription_status` → `billing_subscription_status`
- `ls_variant_id` → `billing_price_id`

Add `billing_provider TEXT NULL CHECK (billing_provider IN ('stripe','lemonsqueezy'))`; backfill `'lemonsqueezy'` where `billing_subscription_id IS NOT NULL`. Indexes/constraints follow the renames.

Status vocabulary stored in `billing_subscription_status` becomes provider-neutral: `active`, `trialing`, `past_due`, `cancelled` (= will not renew, still active until period end), `expired`, `unpaid`, `incomplete`. Backfill LS `on_trial` → `trialing` (none in prod today, but the migration does it). Code that tests `'on_trial'` (`teams.rs`, `entitlement.rs`, tests) switches to `'trialing'`.

`subscription_cancelled`, `subscription_renews_at`, `subscription_ends_at`, `seat_count`, `subscription_tier` keep their names and meaning.

The `'lemonsqueezy'` provider value exists only for rows waiting to be relinked (one row) and is dropped in a follow-up after 2027-03-31.

### 5.2 Configuration

- `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` (provider-specific secrets).
- `BILLING_PRICE_{PRO,TEAMS,BUSINESS}_{MONTHLY,YEARLY}` — Stripe price ids for new sales.
- `BILLING_PRODUCT_{PRO,TEAMS,BUSINESS}` — Stripe product ids; used to resolve the tier of subscriptions whose price is not one of ours (migrated ones: the Toolkit creates one product per LS variant, so up to six products may need listing — the variable accepts a comma-separated list).
- Removed: `LEMONSQUEEZY_*`, `LS_VARIANT_*`, `LS_TEST_MODE`. Test vs live is the key itself (`sk_test_` / `sk_live_`).
- **Self-hosted detection** becomes "`STRIPE_SECRET_KEY` unset". Defence in depth: at startup, if `LEMONSQUEEZY_API_KEY` is set but `STRIPE_SECRET_KEY` is not, log an error and refuse to start (prod misconfiguration, not a self-host). The deploy runbook sets the new env before switching the image.

### 5.3 Server modules

- `src/billing/mod.rs` — provider-neutral types: `SubscriptionState { provider, customer_id, subscription_id, price_id, product_id, tier, status, cancelled, renews_at, ends_at, seat_count }`, `persist_subscription_state`, tier resolution (`tier_for(price_id, product_id)`), status normalisation.
- `src/billing/stripe.rs` — the only file that talks to Stripe: create checkout session, fetch subscription, update quantity, set/unset cancel-at-period-end, create portal session, verify webhook signature, list active subscriptions for metrics. Plain `reqwest` calls with a pinned `Stripe-Version` header (consistent with today's LS code; no SDK dependency — builder may choose an SDK if it clearly helps).
- `src/routes/billing.rs` — same routes and response shapes, Stripe underneath.
- `src/routes/webhooks.rs` — `POST /v1/webhooks/stripe` replaces `/v1/webhooks/lemonsqueezy`.
- `src/lemonsqueezy.rs` → `src/billing/metrics.rs` (Stripe-backed MRR cache); admin route renamed (see 5.7).
- `src/routes/account_deletion.rs` — stops renewal through `billing::stripe`.

### 5.4 Checkout and linking

`POST /v1/billing/checkout` (same request/response): creates a Checkout Session, `mode=subscription`, `managed_payments[enabled]=true`, the configured price, `quantity` = seats for per-seat plans (floor 3, unchanged) or 1 for Pro, `client_reference_id = user_id`, `subscription_data.metadata.user_id = user_id`, `customer_email` = account email (or `customer` if the user already has a Stripe customer id), success/cancel URLs = the existing portal pages. Returns `checkout_url`.

User resolution for any subscription event, in order:
1. `metadata.user_id` on the subscription (all new sales);
2. a user row whose `billing_subscription_id` or `billing_customer_id` already matches;
3. **migration relink**: a user with `billing_provider = 'lemonsqueezy'` whose email equals the Stripe customer email (case-insensitive) → relink (set provider `stripe`, Stripe ids, state) and log/audit `billing_relinked`.
4. otherwise: log a warning, return 200, and leave nothing changed (owner fixes by hand).

### 5.5 Webhook handling

Endpoint verifies the `Stripe-Signature` header (HMAC-SHA256, 5-minute tolerance) with `STRIPE_WEBHOOK_SECRET`.

Handled events: `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `charge.refunded`, `charge.dispute.closed`. Everything else: 200 + info log.

Refunds and disputes (owner decision 2026-12-05): a **full** refund of a subscription charge, or a dispute closed as **lost**, ends access immediately — cancel the Stripe subscription now (not at period end) and apply the same downgrade as `deleted` (`churn_events.reason` = `refunded` / `dispute_lost`). A partial refund changes nothing. A dispute lost on an upgrade or on added seats ends access too (2026-12-30, from the owner's rule that nothing is granted unpaid); a full refund of such an invoice does not.

No provider-side trials: checkout never sets a Stripe trial (Voltius trials are card-free and app-side; the LS Teams trial was already off). `trialing` can therefore only appear on migrated subscriptions (handled below).

To be order- and retry-proof, every handled event **re-fetches the subscription from the Stripe API** and persists that current state (idempotent). After persisting: `token_invalidated` notification to the user and `team_plan::reconcile_all_teams` (as today).

Mapping:
- tier: from price id (our six prices) else from product id (`BILLING_PRODUCT_*`). **If neither matches, never change the stored tier**; log an error so the owner sees it. This replaces today's "unknown variant → free".
- `status` normalised (§5.1); `cancel_at_period_end` → `subscription_cancelled`; `current_period_end` → `subscription_renews_at` (null when cancelled); `cancel_at` / `ended_at` → `subscription_ends_at`; first item `quantity` → `seat_count` (per-seat plans only).
- **A subscription event only changes a user row when its subscription id equals the row's `billing_subscription_id`** (or it is the first link per §5.4). Events for any other subscription of the same customer (an old one after a plan switch) are logged and ignored, so they can never downgrade a user whose current subscription is live. *(builder's call, from review)*
- A subscription that arrives through the migration relink (§5.4 step 3) is treated as **paid** whatever its Stripe status: if the Toolkit models "billing date preserved" as `trialing`, it is stored as `active` so it is never counted or gated as a Voltius trial. *(builder's call)*
- `customer.subscription.deleted` (or status `canceled`/`incomplete_expired`) → same downgrade as today's `handle_subscription_expired`: tier `free`, clear subscription fields, `last_plan_ended_*`, `churn_events` row.
- `past_due` / `unpaid`: keep the tier (Stripe retries; Stripe ends the subscription on final failure, which arrives as `deleted`). Same behaviour as LS today.
- All updates keep the `admin_override = FALSE` guard.
- On subscription created/linked: `trial_used = TRUE`, `trial_ends_at = NULL`, `pro_trial_available = FALSE`, `teams_trial_available = FALSE` (as today).

### 5.6 Subscription management endpoints

- `GET /v1/billing/subscription`: unchanged shape; `has_ls_subscription` **stays** (now means "has a paid provider subscription", for installed app versions) and a new `has_paid_subscription` + `billing_provider` are added. New clients read the new fields.
- `GET /v1/billing/portal`: Stripe Customer Portal session URL, if §6.1 proves it works for MP subscriptions; otherwise the link.com management URL MP provides.
- `POST /v1/billing/seats`: update first item quantity; an increase always uses `proration_behavior=always_invoice` with `payment_behavior=pending_if_incomplete`, so the seats apply only once paid. It needs an active subscription, a trial or an open payment answers 409. A decrease uses `create_prorations`, or `always_invoice` with `invoice_immediately=true`. `seat_count` is written right away unless the payment is still open.
- `POST /v1/billing/cancel` / `resume`: set / unset `cancel_at_period_end`.
- **Plan / interval changes** (Pro→Teams, monthly→yearly…): through the Stripe Customer Portal configured to allow switching between our six prices, if the spike (§6.1) shows it works for MP subscriptions. Otherwise `POST /v1/billing/checkout` refuses a user who already has a live subscription (`409 ALREADY_SUBSCRIBED`) and the UI says to contact `contact@voltius.app`. Either way a user never ends up with two live subscriptions created by our checkout. *(builder's call)*
- **Seats are a release gate** (owner request): every per-seat path is verified end-to-end in the test environment before going live — checkout with 3 and >3 seats, increase, decrease with both proration modes, the 3-seat floor, `seat_count` after the webhook, invite enforcement (`owner_seat_cap`, trial clamp to 10), and the `used_seats`/`effective_seats` numbers in `GET /v1/billing/subscription`.
- **Rows with `billing_provider = 'lemonsqueezy'`** (the customer until relinked): subscription info served from the DB as today; portal, seats, cancel, resume return `409 {"error":"BILLING_MIGRATION_PENDING"}`; the portal UI shows "Your subscription is active until <date>; billing management will be back shortly" instead of a button. Account deletion for such a row returns `409` with the same code (owner handles by hand; one known user).

### 5.7 Admin

- Server: `GET /v1/admin/billing/summary` replaces `/v1/admin/lemonsqueezy/summary` (same payload shape: MRR, paying count, … computed from Stripe active subscriptions, yearly normalised /12, 5-min cache). Paid counts and trial→paid metrics switch to `billing_subscription_id`. User detail and CSV export expose `billing_provider`, `billing_customer_id`, `billing_subscription_id` (with a Stripe dashboard link).
- admin-dashboard repo: update `HomeDashboard.tsx`, `UserPanel.tsx`, `users/[id]/page.tsx`, `admin-client.ts`, `use-meta.ts` to the new endpoint/fields and labels; **redeploy** after the server release (the server keeps the old summary route path answering for one release, so dashboard and server can be deployed in either order).

### 5.8 Web, docs, app

- web portal: `account/page.tsx`, `lib/api.ts` — new fields, migration-pending state, Stripe portal link. `shared/plans.ts` comment.
- landing: `terms` (payment processor / merchant of record → Stripe, incl. Stripe's 60-day refund policy wording to be reviewed by the owner), `privacy` (processor Stripe, data shared, transfer location), `delete-account` text. These are legal texts: drafted by the builder, **approved by the owner before publish**.
- docs: `teams/billing.md` (how to manage a subscription, LINK.COM statement descriptor), self-hosting `environment.md` / `quickstart.md` / `admin-dashboard.md` (self-host is "no `STRIPE_SECRET_KEY`"; removed LS vars).
- app: `billingTrial.ts`, `deleteAccount.ts` strings/fields; e2e skill doc. App release follows the normal `dev` flow; no app change is required for the cutover to work (API kept compatible).

### 5.9 Rollout runbook (order matters)

1. **Stripe account**: create/verify, enable MP, pass eligibility (FR). Install the LS Migration Toolkit (starts the 1.5 % rate).
2. **Sandbox spike (§6.1)** — before writing the production integration.
3. Create live products (with tax code) and six prices; record ids.
4. Build + test server (TDD against recorded Stripe sandbox payloads), admin dashboard, web, docs.
4b. **Test environment** (owner left the choice; chosen because it never touches the paying customer's row): a throwaway compose stack on the Oracle host (server image from the PR, fresh Postgres, Stripe **test** keys, `stripe listen` container forwarding webhooks, so no public URL needed). Seed it with a synthetic copy of the paying customer's row shape (`billing_provider='lemonsqueezy'`, Pro yearly, fake email) to rehearse migration 077 and the relink. Run the full checkout / seats / cancel / resume / refund / dispute / relink scenarios there. Torn down afterwards. No real customer data is copied.
5. **Personal email to the customer** from `contact@voltius.app`: "we're changing payment provider, you don't have to do anything, LS will send a formal notice". Owner approves the text.
6. Deploy (one maintenance window, a few minutes of billing routes unavailable is acceptable):
   a. back up `.env.prod` (existing `.env.prod.bak-pre-<sha>` convention); add `STRIPE_*`, `BILLING_*`; remove `LEMONSQUEEZY_*`/`LS_*` in the same edit;
   b. deploy the server image (migration 077 runs); confirm logs show billing mode (not self-hosted);
   c. register the Stripe webhook endpoint (live) and send a test event;
   d. in LS dashboard, disable the LS webhook;
   e. verify in DB: customer still `pro`, `billing_provider='lemonsqueezy'`, ids preserved; `GET /v1/billing/subscription` for him OK;
   f. one real end-to-end purchase in live mode with the owner's own Voltius account, then full refund (which also exercises the refund rule);
   g. deploy web (portal + landing) and admin dashboard.
7. LS Migration Hub: block new LS orders → migrate customers → migrate subscriptions (14-day notice).
8. When the customer's subscription appears in Stripe: confirm the relink happened (DB + logs); if not, relink by hand using the subscription mapping report. Check renewal date = 2027-12-05, price unchanged.
9. After 2027-03-31: follow-up PR drops the `'lemonsqueezy'` provider value and any leftover.

Rollback: before step 7, rolling back = previous image + restored `.env.prod` (migration 077 is reversible: rename columns back; ship the down SQL in the PR description). After step 7, LS can no longer take orders, so the only direction is forward.

## 6. Open risks and how they are settled

### 6.1 Sandbox spike (blocking, first task)
Prove on a MP-enabled sandbox subscription: (a) quantity change with proration, both `always_invoice` and `create_prorations`; (b) `cancel_at_period_end` set and unset via API; (c) Customer Portal session for a MP subscription (or the link.com alternative); (d) webhook payload shapes for the four events; (e) what a Toolkit-migrated subscription looks like (metadata, customer email, product/price) using the LS sandbox migration if available.
Also (f): plan/interval switch via the Customer Portal.
If (a) fails, seat changes for Teams/Business must be redesigned (e.g. cancel + new checkout): stop and bring it back to the owner.

### 6.1b Stripe account (owner)
The owner creates a Stripe account dedicated to Voltius (not his existing personal one), enables MP, passes eligibility and installs the LS Toolkit; he tells the builder when logged in, and the builder may then use his Chrome session for dashboard steps (never entering legal/bank details). If eligibility is refused or stalls: stop and escalate to the owner; no improvised fallback.
Target: Stripe ready and spike done by mid-December, server live before mid-January, LS subscription migration started by mid-January 2027.

### 6.2 Relink by email
If the customer's Stripe email differs from his Voltius email, step 3 of §5.4 misses: covered by the manual relink in runbook step 8 using the mapping report.

## 7. Left to the builder
- Exact module/function names, SDK vs `reqwest`, test fixture layout.
- Whether the old admin summary route answers for one release or the dashboard is deployed first.
- Error-code naming beyond `BILLING_MIGRATION_PENDING`.
- PR split (suggested: server; admin-dashboard; web; docs; app), all PR'd separately; app PRs target `dev`.
