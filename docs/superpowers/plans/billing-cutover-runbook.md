# Billing cutover runbook: Lemon Squeezy to Stripe Managed Payments

Owner executes each step only after giving an explicit go. Tick "GO (owner)" before running it.
Stakes: one paying customer (Pro yearly, LS sub 2726018, renews 2027-12-05) must notice nothing.

Facts that drive the order:

- The server renamed `ls_customer_id` to `billing_customer_id` in admin responses, so the old admin dashboard breaks on user pages: deploy server and admin dashboard back to back (steps 3 and 4a).
- Web and docs may follow the server. The app ships in its next release; old apps keep working (they read neutral routes and `has_ls_subscription`).
- LS keeps processing until 2027-03-31 as long as step 5 has not run. Step 5 is the point of no return.
- The server has no LS webhook route any more; LS events cannot touch a row.
- Compose `:?` guards in `compose.prod.yml` are the real prod guard: the container refuses to start without the Stripe variables (the in-binary startup check is dead inside the container).
- Deploy mechanics are in `docs/runbooks/deploy-server.md` (pull, set `SERVER_TAG`, recreate, health). That runbook assumes images are built from `main`; the server branch `feat/stripe-managed-payments` must be merged (or its CI image published) first. Deploy `sha-<short>`, never `latest`.

Branches: server `feat/stripe-managed-payments`, admin-dashboard `feat/stripe-billing`, web `feat/stripe-billing`, docs `docs/stripe-billing`, app `feat/stripe-billing` (next release).

Plan 2 sandbox results: see "Plan 2 results" in `docs/superpowers/plans/billing-release-gate.md` (Task 5), plus "Plan 2 spike" there. Read it before step 3.

## Step 0: Exit risk accepted [DONE]

- [x] GO (owner): on 2026-12-06 the owner accepted the Managed Payments lock-in. Stripe support's assistant, citing the docs: no automatic conversion of MP subscriptions to plain Billing (the customer reconfirms the payment method in the portal); Link-saved credentials are excluded from PAN exports. Exit path if ever needed: each subscriber reconfirms their card, renewal date kept. Not blocking.

## Step 1: Prod env with LIVE ids

- [ ] GO (owner)

Action: owner edits `.env.prod` himself (nobody else reads or prints it; edit in place, never rewrite the file). Variable names, values live only in Stripe/`.env.prod`:

- `STRIPE_SECRET_KEY` (live key; compose refuses to start if unset)
- `STRIPE_WEBHOOK_SECRET` (from step 2; so do step 2 first, or set it right after)
- `BILLING_PRICE_PRO_MONTHLY`, `BILLING_PRICE_PRO_YEARLY`
- `BILLING_PRICE_TEAMS_MONTHLY`, `BILLING_PRICE_TEAMS_YEARLY`
- `BILLING_PRICE_BUSINESS_MONTHLY`, `BILLING_PRICE_BUSINESS_YEARLY` (all six: USD prices; the six are `:?` guarded)
- `BILLING_PRODUCT_PRO`, `BILLING_PRODUCT_TEAMS`, `BILLING_PRODUCT_BUSINESS` (two Stripe products per plan from the LS copy; the products var carries the extra Toolkit-created product so relinking matches both)
- `BILLING_RETURN_URL` (default `https://app.voltius.app/account`)
- `SERVER_TAG` (set at step 3)
- `LEMONSQUEEZY_API_KEY` must NOT be set alongside Stripe (the server refuses to start).

Verify: owner reads each price id in the Stripe live dashboard and confirms it is the matching plan/interval, currency USD, live mode (not `price_` ids from the sandbox acct `acct_1UjIWQEhMj99zb8w`).
Rollback: restore the previous `.env.prod` values (keep a copy of the old file made by the owner before editing).

## Step 2: Live webhook endpoint

- [ ] GO (owner)

Action: Stripe dashboard (live mode) → Developers → Webhooks → Add endpoint.
- URL: `https://<prod API host>/v1/webhooks/stripe` (the public server host the owner already uses)
- API version: pin to `2025-03-31.basil` (the sandbox CLI forwarded `2026-11-18.endive`; the live endpoint must be pinned, the server re-fetches with basil)
- Events (exactly six): `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `charge.refunded`, `charge.dispute.closed`
- Copy the signing secret into `STRIPE_WEBHOOK_SECRET` in `.env.prod`.

Verify: endpoint page shows the pinned API version and six events. After step 3, send a test event from the dashboard and check Stripe's delivery log for HTTP 200.
Rollback: disable or delete the endpoint (no effect on LS).

## Step 3: Deploy the server

- [ ] GO (owner)

Pre-checks (read-only): the CI image for the chosen commit exists for both architectures; the diff includes new migrations (they run at startup and are not undone by a rollback; confirm they are forward-compatible with the previous binary); previous `SERVER_TAG` noted.

Action: owner's usual deploy, following `docs/runbooks/deploy-server.md`: pull `ghcr.io/voltiusapp/voltius-server:sha-<short>`, record the old `SERVER_TAG`, set the new one in `.env.prod`, then recreate with `--env-file .env.prod` and wait for health.

Verify:
- container health `healthy`; logs show no "variable is not set".
- Smoke test: log in as the LS customer, `GET /v1/billing/subscription` still returns Pro with `has_ls_subscription=true`, provider `lemonsqueezy`. Mutating routes for that user answer 409 `BILLING_MIGRATION_PENDING` (expected until step 5).
- Stripe dashboard test event delivered with 200.

Rollback: set `SERVER_TAG` back to the old tag and recreate. LS still processes until 2027-03-31 as long as step 5 has not run. Migrations stay applied.

## Step 4: Deploy admin dashboard, then web and docs

- [ ] GO (owner) 4a: admin dashboard, immediately after step 3 (same sitting)
- [ ] GO (owner) 4b: web (`feat/stripe-billing`) and docs (`docs/stripe-billing`)

Action: owner's usual deploy for each repo (merge the branch named above, then the usual publish).
Verify: 4a admin user detail page shows the billing customer id without errors. 4b web account page loads the plan, the fine print "Payments are processed by Stripe, our reseller and merchant of record." appears; docs billing pages render.
Rollback: redeploy the previous version of that repo. Rolling back only the admin dashboard while the server stays on the new version breaks user pages, so roll them back together.

## Step 5: Lemon Squeezy Migration Toolkit (point of no return)

- [ ] GO (owner) 5a: migrate customers
- [ ] GO (owner) 5b: migrate subscriptions (after 5a done and the customer notice period for that batch respected)

Action: Stripe dashboard → Lemon Squeezy Migration Toolkit app → "Migrate customers", then "Migrate subscriptions". Each batch needs a 14-day customer notice; send it before the batch (the single customer's email is step 8, but it must go out inside this notice window). Never run subscriptions before customers.

Step 5b verification (double-charge guard):
- In LS, sub 2726018 is marked migrated or cancelled with no future LS charge.
- In Stripe, exactly one subscription exists for that customer (no duplicate).

Rollback: none once subscriptions are migrated. If duplicate or still billing on LS, stop, cancel the unwanted one by hand in its dashboard (keep the Stripe sub if its renewal date is 2027-12-05), and contact support if needed. Do not proceed to step 6 until 5b is clean.

## Step 6: Database check (read-only)

- [ ] GO (owner)

Action (owner runs against the prod DB in his usual way; this is a SELECT):

```sql
SELECT count(*) FROM users
WHERE billing_provider = 'lemonsqueezy' AND billing_subscription_id IS NOT NULL;
```

Expected: 0. The webhook relink (by email, metadata-less subs) normally flips the row to `stripe` after the Toolkit creates the subscription. If not 0, list the rows, relink the leftovers by hand, and re-run. Note the 4 hand-comped business accounts must never be touched in bulk SQL.
Rollback: none needed (read-only).

## Step 7: Check the customer's Stripe subscription

- [ ] GO (owner)

Verify: the Stripe sub has the same renewal date (2027-12-05), a card attached (`default_payment_method`), and the customer sees Pro in the app (provider now `stripe`). Customer portal link opens from the app.
Rollback: if the renewal date differs or the card is missing, do not email yet; fix in Stripe (the Stripe sub's billing anchor/trial end must reproduce 2027-12-05) before telling the customer.

## Step 8: Customer email

- [ ] GO (owner)

Action: owner writes and sends a personal email: payments move to Stripe, same plan and price, same renewal date 2027-12-05, nothing to do. (If the 14-day notice of step 5 was not already sent, this is not it; send before 5.)
Verify: sent. Rollback: n/a.

## Step 9: Cleanups

- [ ] GO (owner)

- Revoke the sandbox `sk_test` key in the Stripe sandbox dashboard, then delete `~/.stripe-test` on the dev host.
- Delete the empty sandbox account `acct_1UjF7REMwguyidZI`.

Verify: the key no longer authenticates; the account is gone. Rollback: none (sandbox only).

## Step 10: Open owner checks

- [ ] GO (owner)

- First live fees: check the 1.5 % Managed Payments promo is applied; if not, contact Stripe support. (Not documented; verify on real fees.)
- Confirm the Managed Payments merchant-of-record entity name used on the privacy page, "Stripe Payments Europe, Ltd.", against Stripe's Managed Payments terms; fix the page if it differs.
- Confirm no dev or staging DB applied the old migration 077.

## Remaining items from plan 1 relevant to cutover

- Compose `:?` guards, not the binary, are the prod guard for missing Stripe variables.
- After the Toolkit run, count `lemonsqueezy` rows with a subscription id = 0 (step 6) and relink leftovers by hand.
- Live endpoint pinned to `2025-03-31.basil` (step 2).
- Deleting an account during an incomplete payment may return 502 (Stripe refuses `cancel_at_period_end` on incomplete); not reachable through Checkout, unlikely for the migrated customer.
- Unknown: how long SEPA stays `incomplete`; if days, `effective_tier` treats any linked sub as paid and must be fixed.
- No plan-change portal under MP: upgrades go through the new upgrade endpoint, otherwise cancel then re-checkout.
- Seats can be reduced below member count (pre-existing); newly created teams show `seat_plan='free'` until reconcile (pre-existing).
- Cosmetic and race items (sync_subscription last-writer-wins, admin counts include incomplete, repo-wide `cargo fmt` PR) are not cutover blockers.
