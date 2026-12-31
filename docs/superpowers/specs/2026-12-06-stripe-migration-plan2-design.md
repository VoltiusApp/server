# Stripe migration, plan 2: upgrade path, clients, cutover — design

Status: approved approach (owner, 2026-12-06). Builds on
`2026-12-05-stripe-managed-payments-migration-design.md` (plan 1, server, done at
7165812) and its release gate `docs/superpowers/plans/billing-release-gate.md`.

## Intent

Lemon Squeezy stops all processing, renewals included, on 2027-03-31. Plan 1
moved the server to Stripe Managed Payments (MP). Plan 2 finishes the job so
the cutover can happen before mid-January 2027:

1. close the two gaps the sandbox gate found on the server (no way to move a
   paying user to a bigger plan; seats can be lowered below current members);
2. move every client of the billing API (portal, app, admin dashboard, docs,
   legal pages) off Lemon Squeezy wording and fields;
3. write the cutover runbook.

The one paying customer (Pro yearly, LS sub <LS_SUB_ID>, renews 2027-12-05) must
notice nothing and do nothing.

## Goals

- A paying Pro user can move to Teams or Business, and a Teams user to
  Business, on the **same** Stripe subscription, after seeing exactly what will
  be charged today.
- Lowering seats below the number of people occupying them is refused with a
  clear error.
- No user-facing text, legal page or doc still names Lemon Squeezy as the
  payment provider (historic blog/changelog text excepted).
- The admin dashboard reads `/v1/admin/billing/summary` and says "Stripe".
- A step-by-step cutover runbook exists; each production step waits for the
  owner's explicit go.

## Non-goals

- Downgrades (Business → Teams, Teams → Pro, paid → free plan switch). Users
  cancel and resubscribe, or contact us. The UI says "contact us" for them.
- Changing billing interval (monthly ↔ yearly) on an existing subscription.
- Native upgrade UI inside the desktop/mobile app (the app hands off to the
  portal).
- Multi-provider routing, any LS code path beyond what plan 1 kept.
- PayPal, iDEAL/WeChat activation (owner's dashboard tasks).

## Anti-goals

- Charging anyone an amount they were not shown first.
- Anything that makes the migrated LS customer re-enter a card, re-accept
  terms, or see a changed renewal date or price.
- Changing a subscription's tier before its upgrade invoice is paid.
- Cancelling or replacing a subscription to perform an upgrade.

## Constraints

- Production host rules from `~/stripe-migration-handoff/remote-context.md`
  (no sudo/apt, never touch `voltius-server` / `voltius-*` containers /
  `.env.prod`); no push or deploy without the owner's go.
- Visible UI changes: screenshots to the owner and his OK before any push.
- MP restrictions: send no parameter MP forbids (checked for plan 1's calls;
  must be checked again for the new calls in the sandbox).
- Stripe API version pinned to `2025-03-31.basil` (handlers already re-fetch
  objects in that version; live webhook endpoint must be pinned to it).
- Installed apps read `has_ls_subscription`; the field stays.
- Five repos: server (`wt-stripe`, branch `feat/stripe-managed-payments`),
  `web` (portal + landing), `voltius` (app, PRs target `dev`),
  `admin-dashboard`, `docs`.

## Approaches considered (for the upgrade)

- **A. Confirmation dialog in the web portal, app hands off to it (chosen).**
  One UI to build and screenshot; shows the exact prorated amount from a
  Stripe preview; works for app users without waiting for an app release
  beyond a one-line handoff.
- B. Native confirmation in both the app and the portal. Smoother in the app,
  but two UIs and the app part ships only with the next release.
- C. No preview: checkout on a live sub silently becomes an upgrade with a
  "Confirm" button. Fastest, but charges an amount the user never saw —
  rejected by the anti-goals.

The MP customer portal cannot switch plans (gate finding), so a server route
is required in every option.

## Design

### 1. Server (same branch, `feat/stripe-managed-payments`)

**Eligibility** (shared by both routes): a row with
`billing_provider = 'stripe'`, a subscription id, status `active` (Stripe
`trialing` is stored `active`), not scheduled to cancel. Otherwise:
- LS row → existing `BILLING_MIGRATION_PENDING` 409;
- no live sub → 404 `NO_SUBSCRIPTION` (client offers checkout instead);
- `incomplete` / `past_due` → 409 `PAYMENT_PENDING` with the latest invoice's
  `hosted_invoice_url` when Stripe gives one;
- cancel scheduled → 409 `RESUME_FIRST`;
- target plan not strictly above the current tier (order free < pro < teams <
  business) → 422 `NOT_AN_UPGRADE`.

Request body for both: `{ plan: "teams" | "business", seats: u32 }`. Seats
are required for per-seat plans, floor `MIN_SEATS` (3), and also floored at
the owner's current used seats (`owner_seats_used`) → 422
`SEATS_BELOW_MEMBERS` otherwise.

**Interval**: taken from the current subscription item's
`price.recurring.interval` (year → yearly price, month → monthly price). The
portal's Annual/Monthly toggle does not apply. The target price is our
configured `BILLING_PRICE_<PLAN>_<INTERVAL>` — migrated subs carry
per-subscription prices, so the current price id is never reused.

**`POST /v1/billing/upgrade/preview`** → Stripe
`POST /v1/invoices/create_preview` with `subscription`,
`subscription_details[items][0][id]` (current item), `[price]`, `[quantity]`,
`subscription_details[proration_behavior]=always_invoice` and a
`subscription_details[proration_date]` the server fixes (now). Response:

```json
{
  "currency": "usd",
  "amount_due": 41827,          // minor units, tax included
  "subtotal": 34856,
  "tax": 6971,
  "credit": 6421,               // unused time on the current plan, positive
  "lines": [{ "description": "...", "amount": 41277 }],
  "next_renewal_at": 1828483200,
  "next_renewal_amount": 54000, // before tax
  "interval": "year",
  "card": { "brand": "visa", "last4": "4242" },   // null if none on file
  "proration_date": 1803945600
}
```

The card comes from the subscription's `default_payment_method`, else the
customer's `invoice_settings.default_payment_method` (one extra GET each,
`expand[]` where allowed).

**`POST /v1/billing/upgrade`** (body adds `proration_date` from the preview,
so the charge equals the preview; ignored if older than 10 minutes → 409
`PREVIEW_EXPIRED`, client re-previews) → Stripe `POST /v1/subscriptions/{id}`
with `items[0][id]`, `items[0][price]`, `items[0][quantity]`,
`proration_behavior=always_invoice`, `proration_date`,
`payment_behavior=pending_if_incomplete`.
- Paid immediately → persist the returned subscription (same path as
  `set_renewal`: `persist_for_user`, `LinkMode::CurrentOnly`; the existing
  `customer.subscription.updated` webhook converges anyway), update
  `seat_count`, write an audit row, return the new `SubscriptionInfoResponse`.
- Payment needs action or fails → Stripe keeps the old price (`pending_update`);
  return 402 `PAYMENT_REQUIRED` with `invoice_url` (the latest invoice's
  `hosted_invoice_url`). Tier stays until the webhook reports the new price.
- Stripe 4xx/5xx → existing `StripeError` mapping (502).

**Seat floor on `POST /v1/billing/seats`**: before calling Stripe, if
`seats < owner_seats_used` → 422 `SEATS_BELOW_MEMBERS` with
`{ "error": "SEATS_BELOW_MEMBERS", "used": n }`.

**Deletion during a pending first payment** (parked plan-1 question):
`account_deletion` on a Stripe row in `incomplete` returns 409
`PAYMENT_PENDING` (clear message: finish or let the pending payment expire),
instead of a 502 from Stripe refusing `cancel_at_period_end`.

**Sandbox verification** (extends the release gate, same script
`scripts/billing-test/run.sh`): Pro yearly → Teams 3 seats; Teams → Business;
preview amount == charged amount; declined card (`4000000000000341`) leaves
tier unchanged and returns an invoice URL; MP accepts `create_preview`,
`proration_date` and `payment_behavior=pending_if_incomplete` (if MP rejects
the latter, fall back to `error_if_incomplete` and report a decline as 402
with no URL — builder decides, records it in the gate doc); seat floor; a
migrated sub (per-sub LS price) upgrades to our configured price.

### 2. Web portal and landing (`web`, new branch from `main`)

- Account page: when the user has a paid subscription and clicks
  "Upgrade to Teams/Business", open the confirmation dialog of the approved
  mockup (`2026-12-06-upgrade-confirm-mockup.html`, next to this spec): seat stepper (min 3,
  and min used seats when known), lines "Teams · N seats · <period>",
  "Unused time on Pro" (negative), "Tax", total "Due today", "Then $X + tax
  per <interval>, renewing <date>", card on file, buttons "Cancel" /
  "Confirm and pay $X", fine print "Payments are processed by Stripe, our
  reseller and merchant of record." Changing seats re-runs the preview
  (debounced). 402 → redirect to `invoice_url`; `PREVIEW_EXPIRED` → re-preview
  silently; other codes → inline error text.
- Lower plans while subscribed: "Contact us to switch" instead of opening the
  portal.
- Deep link: `/account?upgrade=teams|business` opens the dialog after load
  (used by the app).
- Read `has_paid_subscription` (fallback `has_ls_subscription` for an older
  server) and `billing_provider`; rename state/props off `Ls`.
- Seats "Update": show `SEATS_BELOW_MEMBERS` as "You have N members; remove
  members before lowering seats below N."
- `BILLING_MIGRATION_PENDING` (only possible in the cutover window): show
  "Billing is being upgraded, try again in a few minutes."
- `shared/plans.ts`: comments off LemonSqueezy; Teams trial label stays
  "credit card required" (MP checkout takes a card).
- Landing `privacy` and `terms`: Stripe (Stripe Payments Europe Ltd., Ireland,
  acting as reseller / merchant of record under Managed Payments) replaces
  Lemon Squeezy in the billing paragraph, the processing table (email, Stripe
  customer ID) and the sub-processor list; bump "last updated". `plans.test.ts`
  updated.

### 3. App (`voltius`, branch from `dev`, ships with the next release)

- `openBillingCheckout`: on 409 `ALREADY_SUBSCRIBED` for plan teams/business,
  open `<portal>/account?upgrade=<plan>` in the browser instead of returning
  `false` silently.
- `subscriptionStore`: read `has_paid_subscription`, fallback
  `has_ls_subscription`.
- `BuySeatsModal`: show the `SEATS_BELOW_MEMBERS` message.
- Comments in `billingTrial.ts`, `deleteAccount.ts` off Lemon Squeezy.
- Visible changes → screenshots before push.

### 4. Admin dashboard (`admin-dashboard`)

- `admin-client.ts`: `billing.summary()` → `/v1/admin/billing/summary`
  (server keeps the `lemonsqueezy` alias for one release).
- `use-meta.ts`, `HomeDashboard.tsx`, `UserPanel.tsx`, `users/[id]/page.tsx`:
  labels and links "Lemon Squeezy" → "Stripe" (customer/subscription links to
  `dashboard.stripe.com`, `/test/` when the summary says sandbox),
  "LS refresh" → "Stripe refresh", show `billing_provider` on the user panel.
- Redeploy after the server (owner's go).

### 5. Docs (`docs`)

- `teams/billing.md`: Stripe checkout and portal, upgrade from the account
  page, seat floor, VAT handled by Stripe as merchant of record.
- `self-hosting/environment.md`, `quickstart.md`, `admin-dashboard.md`:
  self-hosting needs no billing keys (unset `STRIPE_SECRET_KEY` = all features
  open); remove `LEMONSQUEEZY_*`.

### 6. Cutover runbook (server repo, `docs/superpowers/plans/billing-cutover-runbook.md`)

Each step lists its command/click, how to verify, how to roll back, and waits
for the owner's go:

0. Done: exit risk accepted by the owner (see §7).
1. Prod env with LIVE ids: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`,
   `BILLING_PRODUCT_*` (two products per plan, from the LS copy),
   `BILLING_PRICE_*` (USD), `BILLING_RETURN_URL` (owner edits `.env.prod`
   himself; we never read it).
2. Live webhook endpoint pinned to `2025-03-31.basil` with the six events:
   `checkout.session.completed`, `customer.subscription.created/updated/
   deleted`, `charge.refunded`, `charge.dispute.closed`.
3. Push + deploy server (compose `:?` guards refuse to start on a missing
   key); smoke test: `/v1/billing/subscription` for the LS customer still
   shows Pro.
4. Deploy admin dashboard, web, docs.
5. Toolkit "Migrate customers", then "Migrate subscriptions" (14-day notice
   per batch). 5b: LS sub <LS_SUB_ID> shows migrated/cancelled, no future LS
   charge; exactly one Stripe subscription for the customer.
6. Verify `SELECT count(*) FROM users WHERE billing_provider='lemonsqueezy'
   AND billing_subscription_id IS NOT NULL` = 0; relink leftovers by hand.
7. Check the customer's Stripe sub: same renewal date (2027-12-05), card
   attached, Pro in the app.
8. Personal email to the customer (owner).
9. Revoke the `sk_test` key, delete `~/.stripe-test`, delete the empty
   sandbox `acct_1UjF7REMwguyidZI`.
10. Parked checks: no dev/staging DB applied the old migration 077; first
    live fee shows the 1.5 % MP promo, else contact Stripe support.

### 7. Settled after builder review (designer's calls, owner may override)

- **Spike first.** Plan task 1 is a sandbox spike of the exact upgrade calls
  under MP: `create_preview` with `subscription_details`, item price swap on a
  live sub, `proration_behavior=always_invoice`, `proration_date`,
  `payment_behavior=pending_if_incomplete`. The gate already proved quantity
  changes with both proration modes work under MP. Server upgrade tasks and the
  portal dialog depend on the spike; dashboard, docs, legal pages, seat floor
  and app wording do not. If MP refuses the price swap itself, stop and go back
  to the owner (cancel/replace is an anti-goal).
- **Currency.** Target price must match the subscription's currency. Prices are
  USD; the spike records the currency of a Toolkit-migrated sub and whether MP
  checkout ever bills in another currency. A sub whose currency has no
  configured price → 409 `UNSUPPORTED_CURRENCY` (no Stripe call).
- **Stripe trial.** Our checkout never creates trials, but a migrated paying
  LS subscription may show as Stripe `trialing` until its next renewal (the
  Toolkit carries the renewal date as a trial period, plan-1 spec §5). Upgrade
  during a Stripe trial → 409 `TRIAL_ACTIVE`; the copy is neutral ("Plan
  changes open after your next renewal, or contact us."). The card-free app-side Teams trial has no Stripe sub and keeps using
  checkout.
- **Business is per seat** (`PER_SEAT_PLANS` = teams, business; floor 3): the
  seat stepper and both floors apply to Business; Teams → Business keeps the
  current quantity as the default.
- **Old LS subscription.** The server has no LS webhook route any more, so LS
  events cannot touch a row. Runbook step 5b: after "Migrate subscriptions",
  check in LS that sub <LS_SUB_ID> is marked migrated/cancelled with no future LS
  charge (double-charge guard), and in Stripe that one subscription exists.
- **Exit risk — decided (owner, 2026-12-06).** Stripe's support assistant, citing the docs, confirmed: no automatic conversion of MP subscriptions to plain Billing (customer must reconfirm the payment method in the portal), and Link-saved credentials are excluded from PAN exports. The owner keeps Managed Payments anyway: no tax/VAT paperwork is worth more than card portability. Exit path if ever needed: each subscriber reconfirms their card, renewal date kept. Runbook step 0 becomes "decision recorded" (done), no longer blocking. The 1.5 % promo is not documented: check the first live fees.

### 8. Downgrade at renewal (added 2026-12-06, owner GO)

The owner asked for self-serve plan downgrades. The common SaaS form is used: the customer keeps what they paid for until the end of the current period, then the subscription continues on the lower plan at the lower price. Nothing is refunded and no credit is issued. Cancelling remains the existing "Cancel subscription" (access until the period end, then Free).

**Mechanism (spike "Plan 2 spike: downgrade at renewal", commit 6bf4a24).** MP accepts Subscription Schedules:
1. `POST /v1/subscription_schedules` with `from_subscription=<sub>`.
2. `POST /v1/subscription_schedules/{id}` with two phases:
   - phase 0: the current item (same price, same quantity), `end_date=<items.data[0].current_period_end>`, `proration_behavior=none`;
   - phase 1: the target price, quantity (1 for Pro, chosen seats for Teams/Business), `iterations=1`, `proration_behavior=none`;
   - `end_behavior=release`.
3. Cancelling the scheduled change is `POST /v1/subscription_schedules/{id}/release`. Never call `/cancel` on a schedule: it cancels the subscription.

The alternative, changing the price now with `proration_behavior=none`, is rejected: it takes the paid seats/tier away immediately.

**Server.**
- `POST /v1/billing/downgrade` with body `{plan: "pro"|"teams", seats?: u32}`:
  - Same eligibility chain as the upgrade routes: self-hosted, LS row, `PLAN_MANAGED`, `NO_SUBSCRIPTION`, `PAYMENT_PENDING`, `RESUME_FIRST`, `TRIAL_ACTIVE`, `UNSUPPORTED_CURRENCY`.
  - Target must be strictly below the stored tier, otherwise 422 `NOT_A_DOWNGRADE`. Free is not a target: that is cancellation.
  - Per-seat target: seats default to the current quantity. They must be `MIN_SEATS..=MAX_SEATS` and `>= owner_seats_used`, otherwise 422 `SEATS_BELOW_MEMBERS {used}`.
  - Pro target with team members: allowed. The response carries `members_losing_access: n`, which the UI shows before confirming. What happens to members at renewal is the existing behaviour when an owner's tier drops; it is not changed here.
  - Same billing interval; price from the configured prices for the target tier.
  - If a schedule already exists on the sub (`sub.schedule` non-null), it is released first (and the scheduled columns cleared at once, so a later failure leaves the DB matching Stripe) and a new one created. Changing the target is therefore "schedule again".
  - Schedule creation sends no Idempotency-Key. Stripe replays the first response stored for a key, even after that schedule was released, so a keyed re-schedule within 24 h would get a dead schedule back; the server never retries a call, so a key protects nothing here. A double submit is safe without it: the second request releases the first schedule and creates its own, leaving one live schedule.
  - Both phases carry every key of the subscription's current `metadata` (`phases[i][metadata][k]`): phase metadata replaces the subscription's metadata when the phase starts, so empty phase metadata would wipe `user_id` at renewal.
  - If setting the phases fails after the schedule was created, the new schedule is released (best effort) and the route answers 502; a schedule with only its default phase is never left behind on purpose.
  - DB: new nullable columns `billing_scheduled_tier`, `billing_scheduled_seats` (null for a Pro target, `> 0` otherwise), `billing_scheduled_at` (the `current_period_end`). They are set by the route after Stripe succeeds.
  - Audit row `billing_downgrade_scheduled`.
  - Response: the `get_subscription` output.
- `DELETE /v1/billing/downgrade` reads the Stripe sub; if it carries a schedule, it releases it, even when the DB has nothing scheduled. It then clears the columns, writes audit `billing_downgrade_cancelled`, and returns 200 with `get_subscription`. It returns 404 `NO_SCHEDULED_CHANGE` only when neither the DB nor Stripe has a schedule.
- `get_subscription` gains `scheduled_change: {plan, seats, effective_at} | null`, read from the columns, and `interval: "month" | "year" | null`.
- New nullable column `billing_interval` (`month` | `year`), set from `items.data[0].price.recurring.interval` whenever the subscription is persisted (webhook sync, upgrade apply, cancel/resume) and by the downgrade route; cleared when the subscription ends. Any other Stripe interval is stored as null.
- Webhooks:
  - `customer.subscription.updated` already maps the new price to a tier at renewal. When the stored tier equals `billing_scheduled_tier` after persisting, clear the scheduled columns and, after the commit, release the schedule (phase 1 is the last phase, so this changes nothing in billing). The release is best effort: a failure is logged as a warning (a duplicate delivery makes it harmless) and the release-before-update below is the backstop.
  - `subscription_schedule.released`, `.canceled` and `.completed` (add to the endpoint's event list and the runbook) clear the columns for that sub, unless the sub now carries a different schedule (a newer one created by a re-schedule). The sub's `schedule` field being null after a `customer.subscription.updated` also clears them.
  - `customer.subscription.deleted` clears them.
- Interactions:
  - Upgrade preview/apply while the DB has a change scheduled → 409 `DOWNGRADE_SCHEDULED`. The UI offers "Cancel the scheduled change".
  - Stripe can hold a schedule the DB does not know (a lost race, a failure after a release). Upgrade apply and `update_seats` therefore release any schedule on the Stripe sub before updating it; upgrade preview keeps only the DB-based 409 and otherwise proceeds.
  - `update_seats` while scheduled → 409 `DOWNGRADE_SCHEDULED`. This avoids the spike's phase-desync (a seat change rewrites phase 0 only).
  - `stop_renewal` (cancel) releases the schedule first, then sets `cancel_at_period_end`, and clears the columns.
  - Resume does nothing special.
- Accepted race: a re-schedule in the few seconds before the renewal webhook is processed can be dropped silently (the webhook sees the scheduled tier reached and releases whatever schedule is attached, and clears the columns). Billing and the DB stay consistent with each other: nothing is scheduled on either side, and the customer can schedule again.
- Not verifiable in the sandbox: the actual switch at renewal. Test clocks cannot attach to existing subs, and MP forbids API-created subs. The runbook gets a step to watch the first real scheduled downgrade: the invoice amount equals the lower price, and the tier changes at the renewal webhook.

**Portal.**
- On a paid account, a lower paid plan's card shows "Switch to ‹Plan›" in place of "Contact us to switch". It opens a dialog in the same style as the upgrade dialog:
  - title "Switch to ‹Plan›";
  - text "You keep ‹Current› until ‹date›. From then on you pay $X + tax per ‹interval›. No refund for the current period.";
  - a seat stepper for a per-seat target (min max(3, used));
  - for Pro with members: "‹n› members will lose access to your team on ‹date›.";
  - buttons "Cancel" / "Schedule switch".
- While a change is scheduled, a banner on the current-plan card reads "Switching to ‹Plan› on ‹date›" with a "Keep ‹Current›" button (DELETE).
- Upgrade cards and the seats "Update" show the `DOWNGRADE_SCHEDULED` copy: "You have a plan change scheduled. Cancel it before making other changes." with the same Keep button.
- Free card: unchanged ("Cancel subscription").

**App.** No change in this round. The app's account page links to the portal.

**Docs.** In billing.md, replace "downgrades by contacting contact@voltius.app" with the schedule behaviour.

**Admin dashboard.** User detail shows "Scheduled: ‹plan› on ‹date›" when set (read from the user detail fields `billing_scheduled_tier` / `billing_scheduled_at`, added to the admin API).

## Left to the builder

- Exact Rust module layout for the upgrade routes (inside
  `routes/billing.rs` or a new `routes/billing_upgrade.rs`) and the Stripe
  helpers in `billing/stripe.rs`.
- Debounce timing and loading states of the dialog, within the mockup.
- Whether the preview `lines` array is shown beyond the three summary lines
  (mockup shows three).
- Test layout per repo, following each repo's conventions.
