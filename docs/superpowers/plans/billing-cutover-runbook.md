# Billing cutover runbook: Lemon Squeezy to Stripe Managed Payments

Owner executes each step only after giving an explicit go. Tick "GO (owner)" before running it.
Stakes: one paying customer (Pro yearly, LS sub <LS_SUB_ID>, renews 2027-12-05) must notice nothing.

Spec numbering (spec section 6) vs this runbook: spec 1 (env) is step 2 here and spec 2 (webhook) is step 1 here, so `.env.prod` is filled once, never half-filled. Spec 3 is "3-pre" plus step 3; spec 4 is 4a/4b; 4c (customer notice) is new; spec 5/5b, 6, 7, 8, 9, 10 keep their numbers.

Facts that drive the order:

- The server renamed `ls_customer_id` to `billing_customer_id` in admin responses, so the old admin dashboard breaks on user pages: deploy server and admin dashboard back to back (steps 3 and 4a).
- Web and docs may follow the server. The app ships in its next release; old apps keep working (they read neutral routes and `has_ls_subscription`).
- LS keeps processing until 2027-03-31 as long as step 5 has not run. Step 5 is the point of no return.
- The server has no LS webhook route any more; LS events cannot touch a row.
- SELF-HOST TRAP. The server runs in self-host mode (all billing gates open) whenever `STRIPE_SECRET_KEY` is empty: the billing mutation routes (checkout, portal, seats, cancel, resume, upgrade, downgrade) check `is_self_hosted()` in the handler and answer a bare 503 with an empty body; the Stripe webhook, `/v1/billing/trial` and `/v1/promos*` sit behind the `block_when_self_hosted` layer and answer 503 `{"error":"BILLING_DISABLED","self_hosted":true}` (the plain `GET /v1/billing/subscription` sits behind auth and is not a self-host detector). The production tree `~/fourretout/voltius-server` runs its own checked-out `compose.prod.yml`; on origin/main that file passes only `LEMONSQUEEZY_*` and `LS_VARIANT_*`, not the Stripe variables. So the new binary with an old compose file has no Stripe key and goes self-hosted; the old binary with a new compose file and no `LEMONSQUEEZY_API_KEY` does the same. The compose file and `SERVER_TAG` must always move together, in both directions.
- The startup guard (`startup_misconfiguration` in `src/billing/config.rs`) refuses to start only when `LEMONSQUEEZY_API_KEY` is set AND `STRIPE_SECRET_KEY` is unset. It does not protect against the trap above inside the container; compose `:?` guards on the new file are the real protection.
- Deploy mechanics are in `docs/runbooks/deploy-server.md`. Deploy `sha-<short>`, never `latest`.

Branches: server `feat/stripe-managed-payments`, admin-dashboard `feat/stripe-billing`, web `feat/stripe-billing`, docs `docs/stripe-billing`, app `feat/stripe-billing` (next release).

Plan 2 sandbox results: the "Plan 2 results" section of `docs/superpowers/plans/billing-release-gate.md` is added by plan-2 Task 5 (sandbox validation). Read it, plus "Plan 2 spike", before step 3.

Shared check, called "NOT-SELF-HOSTED CHECK" below (run after EVERY recreate, deploy or rollback). The pass/fail test is the env test; the HTTP calls only show the server is up and the auth layer works:

```sh
curl -fsS http://127.0.0.1:14372/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:14372/v1/billing/subscription
docker exec voltius-server sh -c 'test -n "$STRIPE_SECRET_KEY" && echo set'
```

Both checks below are mandatory, because `test -n` also passes on a whitespace-only value. After the cutover deploy the `docker exec` line must print `set`, and an unauthenticated, unsigned webhook POST must answer 4xx (bad or missing signature), NOT 503:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:14372/v1/webhooks/stripe
```

A 503 on the new binary means self-hosted (no usable `STRIPE_SECRET_KEY`) OR `STRIPE_WEBHOOK_SECRET` unset (`webhooks.rs:61-63`); both are failures, roll back or fix the env. The `/health` 200 and the 401 on `/v1/billing/subscription` only mean the server is up and auth works (404 = route missing from the image, 500 = a blank secret).

After a rollback to the old binary, run the same checks with `LEMONSQUEEZY_API_KEY` in the env test and POST `/v1/webhooks/lemonsqueezy` (expect 4xx, not 503), PLUS an authenticated request that touches the database: the admin dashboard home loads, or `GET /v1/billing/subscription` with a real session returns 200. A 401 or health 200 alone proves nothing after a rollback (see step 3 rollback).

Also check the product lists are non-empty without printing them:

```sh
docker exec voltius-server sh -c 'for v in BILLING_PRODUCT_PRO BILLING_PRODUCT_TEAMS BILLING_PRODUCT_BUSINESS; do eval "test -n \"\$$v\"" && echo "$v set" || echo "$v EMPTY"; done'
```

## Step 0: Exit risk accepted [DONE]

- [x] GO (owner): on 2026-12-06 the owner accepted the Managed Payments lock-in. Stripe support's assistant, citing the docs: no automatic conversion of MP subscriptions to plain Billing (the customer reconfirms the payment method in the portal); Link-saved credentials are excluded from PAN exports. Exit path if ever needed: each subscriber reconfirms their card, renewal date kept. Not blocking.

## Step 1: Live webhook endpoint (spec step 2)

- [ ] GO (owner)

Action: Stripe dashboard (live mode) → Developers → Webhooks → Add endpoint.
- URL: `https://api.voltius.app/v1/webhooks/stripe`
- API version: pin to `2025-03-31.basil` (the sandbox CLI forwarded `2026-11-18.endive`; the live endpoint must be pinned, the server re-fetches with basil)
- Events (exactly nine): `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `charge.refunded`, `charge.dispute.closed`, `subscription_schedule.released`, `subscription_schedule.canceled`, `subscription_schedule.completed`
- Keep the signing secret aside for step 2 (do not edit `.env.prod` yet).

Verify: endpoint page shows the pinned API version and nine events. A dashboard test event after step 3 is a reachability check only (signature accepted); a non-2xx answer on a synthetic object is expected and is not a failure.
Rollback: disable or delete the endpoint (no effect on LS).

## Step 2: Prod env with LIVE ids (spec step 1)

- [ ] GO (owner)

Action: owner edits `.env.prod` himself (nobody else reads or prints it; edit in place, never rewrite the file; keep a dated copy of the old file first). Variable names only, values live in Stripe and `.env.prod`:

- `STRIPE_SECRET_KEY` (live key)
- `STRIPE_WEBHOOK_SECRET` (from step 1)
- `BILLING_PRICE_PRO_MONTHLY`, `BILLING_PRICE_PRO_YEARLY`, `BILLING_PRICE_TEAMS_MONTHLY`, `BILLING_PRICE_TEAMS_YEARLY`, `BILLING_PRICE_BUSINESS_MONTHLY`, `BILLING_PRICE_BUSINESS_YEARLY` (six live USD price ids, all `:?` guarded)
- `BILLING_PRODUCT_PRO`, `BILLING_PRODUCT_TEAMS`, `BILLING_PRODUCT_BUSINESS`: the Toolkit copied the catalog with one Stripe product per LS variant (6 products, see "Catalog facts" in `billing-release-gate.md`). Each variable lists that plan's monthly and yearly product ids, comma-separated.
- `BILLING_RETURN_URL` (default `https://app.voltius.app/account`)
- KEEP every `LEMONSQUEEZY_*` and `LS_VARIANT_*` value in `.env.prod`. The new compose file does not pass them to the container, so they have no effect on the new binary; they are kept only so the rollback (step 3) can start the old binary.
- `SERVER_TAG` is set at step 3.

Verify: owner reads each id against the live dashboard: right plan and interval, USD, live mode (not sandbox ids from `acct_1UjIWQEhMj99zb8w`); for each `BILLING_PRODUCT_*` both live product ids of the plan are listed.
Rollback: restore the dated copy of `.env.prod`.

## Step 2b: Failed payment settings

- [ ] GO (owner)

The server keeps the plan while a subscription is `past_due`, `unpaid` or `paused`. Only a subscription that ends in Stripe (`customer.subscription.deleted`) takes the plan away, so Stripe has to end it after the last retry.

Action: Stripe dashboard (live mode) → Billing → Revenue recovery → Retries → Subscription status:
- "If all retries for a payment fail": **Cancel the subscription**. With the other choices (leave past due, mark unpaid, pause), an account that stopped paying keeps its plan for good.
- "When the first payment attempt for a renewal fails": do not choose **Pause the subscription**.

Verify: reload the page and read both settings back. They apply to the whole account, so check them in live mode and not in the sandbox. If they are missing or locked for Managed Payments subscriptions, ask Stripe support what happens after the last retry before step 3.
Rollback: set the previous values again (no effect on LS).

## Step 3-pre: Build the image

- [ ] GO (owner)

Action: merge `feat/stripe-managed-payments` to `main` (owner's usual merge); wait for the CI image build to finish. Then confirm the image exists for both architectures:

```sh
docker buildx imagetools inspect ghcr.io/voltiusapp/voltius-server:sha-<short>
```

Verify: the manifest lists `linux/amd64` and `linux/arm64`.
Rollback: nothing is deployed yet; production is unchanged.

## Step 3: Deploy the server (spec step 3)

- [ ] GO (owner)

Pre-checks (read-only): `git -C <server clone> diff --stat <deployed-git-sha>..<new-git-sha>` (git shas, not image tags). Migration 077 renames `ls_*` columns to `billing_*`: it is NOT forward-compatible with the old binary. Once it has run, the old binary (origin/main) fails every authenticated request (`src/routes/auth.rs:201`, `src/entitlement.rs:34` query `ls_subscription_id`) even though `db.rs` sets `set_ignore_missing(true)` so it starts and `/health` returns 200. Record the current `SERVER_TAG` and the deployed commit of the deployment tree (`git -C ~/fourretout/voltius-server rev-parse HEAD`). Take a DB dump right before the deploy with the owner's usual DB backup (no command is documented in the repo; do not improvise a container name) and keep it as the rollback reference.

**Do not use `scripts/rolling-deploy.sh` for this release**, neither to deploy nor to roll back, although `deploy-server.md` recommends it. If the new version fails its checks, the script puts only the old image back. That image then runs on the renamed schema, where every authenticated request fails, and with the new compose file, which does not pass `LEMONSQUEEZY_API_KEY`, so it goes self-hosted.

Action (by hand: steps 3 to 5 under "Deploy" in `docs/runbooks/deploy-server.md`, with two extra steps before them; set `SHA` as in its step 1 first):
1. Stop `server-b` if it exists. It runs the old binary, which stops working as soon as `server` has applied 077:

   ```sh
   docker ps -a --filter name=voltius-server-b --format '{{.Names}} {{.Status}}'
   docker stop voltius-server-b && docker rm voltius-server-b   # only if the line above printed it
   ```

   Leave it off until the checks under Verify pass and you have ruled out a rollback.
2. Bring the deployment tree's tracked files to the commit you are deploying (owner's usual git pull of main in `~/fourretout/voltius-server`), so `compose.prod.yml` is the new one. Confirm the Stripe variables resolve, printing names only:

   ```sh
   cd ~/fourretout/voltius-server
   docker compose -p voltius -f compose.prod.yml --env-file .env.prod config | grep -oE '^ +(STRIPE_[A-Z_]+|BILLING_[A-Z_]+):' | sort -u
   ```

   Expect `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, the six `BILLING_PRICE_*`, the three `BILLING_PRODUCT_*`, `BILLING_RETURN_URL`. Never print values; if compose errors with a `:?` message, "Step 2: Prod env with LIVE ids" is incomplete. If you stop here without deploying, put the old `compose.prod.yml` back first (rollback, item 3). Otherwise the next `up -d server` starts the old image self-hosted.
3. Pull, set `SERVER_TAG=sha-<short>` in `.env.prod`, recreate `server` with `--env-file .env.prod`, wait for health.

Verify:
- NOT-SELF-HOSTED CHECK (shared check above): the `docker exec` env test prints `set`, the unsigned Stripe webhook POST answers 4xx not 503, health 200, unauthenticated billing 401, `BILLING_PRODUCT_*` all set.
- `docker inspect voltius-server --format '{{.Image}}'` matches the manifest digest.
- Migrations 077, 078 and 085 are applied. The query in `deploy-server.md` lists only the two newest migrations, so ask for these three by number:

  ```sh
  docker exec voltius-db psql -U voltius -d voltius -t \
    -c "SELECT version, description, success FROM _sqlx_migrations WHERE version IN (77, 78, 85) ORDER BY version;"
  ```

  Expect three rows, all with `t`. After a rollback, expect none.
- Read-only look at the customer: admin dashboard user page, or `SELECT subscription_tier, billing_provider, subscription_renews_at FROM users WHERE email = '<customer email>'` shows pro, `lemonsqueezy`, renewal 2027-12-05.
- Stripe dashboard test event: reachability only.
- Re-pack the secrets bundle (`bootstrap-host.md`, "The secrets bundle") once the checks pass: it carries `.env.prod`, and `ansible/migrate.yml` refuses a host whose bundle disagrees with the running image.

Rollback gate: from step 3 on, live checkout can create Stripe subscriptions, so "before step 5" is not enough. Roll back only if BOTH hold: `SELECT count(*) FROM users WHERE billing_provider='stripe'` = 0, AND the live Stripe dashboard → Subscriptions shows zero (this catches a checkout whose webhook has not landed yet). The down migration cannot keep `billing_provider='stripe'` rows (`DROP COLUMN billing_provider` loses them). If either is non-zero, the owner decides case by case (for example refund and cancel in Stripe first); never roll back blindly. A rollback means the schema, `compose.prod.yml` and `SERVER_TAG` together, by hand. With only one or two of them back, users are locked out or the server goes self-hosted. If you started `voltius-server-b` again, stop it along with `voltius-server` in step 1. In order:
1. Stop the new server container.
2. Revert 085, then 078, then 077 (their down sections are commented out in `migrations/085_billing_checkout_session.sql`, `migrations/078_billing_scheduled_change.sql` and `migrations/077_billing_provider_neutral.sql`; run exactly this, paused to past_due is not reverted; the columns of 078 (scheduled downgrade, billing interval) and 085 (open checkout) are unknown to the old binary):
   ```sql
   BEGIN;
   ALTER TABLE users DROP COLUMN billing_checkout_session_id;
   DELETE FROM _sqlx_migrations WHERE version = 85;
   ALTER TABLE users DROP COLUMN billing_interval;
   ALTER TABLE users DROP COLUMN billing_scheduled_at;
   ALTER TABLE users DROP COLUMN billing_scheduled_seats;
   ALTER TABLE users DROP COLUMN billing_scheduled_tier;
   DELETE FROM _sqlx_migrations WHERE version = 78;
   UPDATE users SET billing_subscription_status = 'on_trial' WHERE billing_subscription_status = 'trialing';
   ALTER TABLE users DROP COLUMN billing_provider;
   ALTER TABLE users RENAME COLUMN billing_price_id TO ls_variant_id;
   ALTER TABLE users RENAME COLUMN billing_subscription_status TO ls_subscription_status;
   ALTER TABLE users RENAME COLUMN billing_subscription_id TO ls_subscription_id;
   ALTER TABLE users RENAME COLUMN billing_customer_id TO ls_customer_id;
   DELETE FROM _sqlx_migrations WHERE version = 77;
   COMMIT;
   ```
   Any later migration shipped in the same release must be reverted the same way; the pre-deploy dump is the reference. If in doubt, restore the dump instead.
3. Put `compose.prod.yml` back to the deployed commit you recorded in the pre-checks (not just one commit back, which may still be the Stripe version) AND set `SERVER_TAG` back to the old tag, both before you recreate:

   ```sh
   cd ~/fourretout/voltius-server
   git checkout <recorded-sha> -- compose.prod.yml
   grep ^SERVER_TAG .env.prod   # must show the old tag
   docker compose -p voltius --env-file .env.prod -f compose.prod.yml up -d server
   ```

   The kept `LEMONSQUEEZY_*` values are what let the old binary start in billing mode.
4. NOT-SELF-HOSTED CHECK in its post-rollback form (including the authenticated request); re-pack the secrets bundle.
LS still processes until 2027-03-31 as long as step 5 has not run. Note: the "Rollback" section of `docs/runbooks/deploy-server.md` (run `rolling-deploy.sh` with the previous tag, leave the schema alone) does not hold for this release.

## Step 4: Other deploys

- [ ] GO (owner) 4a: admin dashboard, immediately after step 3 (same sitting)
- [ ] PRE-CHECK (must pass before 4b GO): confirm the merchant-of-record entity named on the privacy page ("Stripe Payments Europe, Ltd.") against Stripe's Managed Payments terms; fix the page if it differs.
- [ ] GO (owner) 4b: web (`feat/stripe-billing`) and docs (`docs/stripe-billing`)
- [ ] GO (owner) 4c: send the 14-day customer notice; record the date sent: ____ (earliest step 5b date = this date + 14 days: ____). The owner's personal email (previously step 8) can serve as this notice so the customer receives one message: it says payments move to Stripe, same plan and price, same renewal date 2027-12-05, nothing to do. Send it only after 4a and 4b are live.

Action: owner's usual deploy for each repo.
Verify: 4a admin user detail page shows the billing customer id without errors. 4b web account page loads the plan and the fine print "Payments are processed by Stripe, our reseller and merchant of record."; docs billing pages render.
Rollback: redeploy the previous version of that repo. Roll back server and admin dashboard together.

## Step 5: Lemon Squeezy Migration Toolkit (point of no return)

- [ ] GO (owner) 5a: migrate customers
- [ ] GO (owner) 5b: migrate subscriptions. Only on or after the 4c notice date + 14 days.

Action: Stripe dashboard → Lemon Squeezy Migration Toolkit app → "Migrate customers" (5a), later "Migrate subscriptions" (5b). Never run subscriptions before customers.

Before 5b: in the Toolkit preview/settings check that the billing anchor for sub <LS_SUB_ID> is 2027-12-05 and that nothing will be charged now. If either is wrong, stop.

5b verification (double-charge guard):
- In LS, sub <LS_SUB_ID> is marked migrated or cancelled with no future LS charge. If the Toolkit does not cancel the LS sub itself, cancelling it by hand in LS may send LS's own cancellation email to the customer: the owner decides whether to accept that.
- In Stripe, exactly one subscription exists for that customer; it has no paid invoice (nothing charged at migration) and its next invoice date is 2027-12-05.

Rollback: none once subscriptions are migrated. If two Stripe subscriptions exist, first run the step 6 SELECT form `SELECT billing_subscription_id FROM users WHERE email = '<customer email>'` and cancel only the OTHER one in Stripe. Cancelling the stored one fires `customer.subscription.deleted` and drops the customer to free. A cancel is not a refund; refund separately if a charge happened. If LS still bills, cancel it by hand (see the email caveat). Do not go to step 6 until 5b is clean.

## Step 6: Database check (read-only)

- [ ] GO (owner)

Action (owner runs it in his usual way against the prod DB):

```sql
SELECT count(*) FROM users
WHERE billing_provider = 'lemonsqueezy' AND billing_subscription_id IS NOT NULL;
```

Expected 0 (the webhook relinks by email and flips the row to `stripe`). If not 0, list the rows, relink leftovers by hand, re-run. Never touch the 4 hand-comped business accounts in bulk SQL.
Rollback: none (read-only).

## Step 7: Check the customer's Stripe subscription

- [ ] GO (owner)

Verify: the Stripe sub has renewal date 2027-12-05 and a card attached (`default_payment_method`); read-only `SELECT subscription_tier, billing_provider, subscription_renews_at FROM users WHERE email = '<customer email>'` (or the admin dashboard user page) shows pro, `stripe`, 2027-12-05.
Rollback: if the date or card is wrong, fix it in Stripe before anything else; the customer already got the notice, so the owner may add a short follow-up.

## Step 8: Customer follow-up email (optional)

- [ ] GO (owner)

If the 4c email already served as the notice, send nothing more unless step 7 turned up something to explain. Same renewal date 2027-12-05, no action needed.

## Step 9: Cleanups

- [ ] GO (owner)

- Revoke the sandbox `sk_test` key in the Stripe sandbox dashboard, then delete `~/.stripe-test` on the dev host.
- Delete the empty sandbox account `acct_1UjF7REMwguyidZI`.

Verify: the key no longer authenticates; the account is gone. Rollback: none (sandbox only).

## Step 10: Open owner checks

- [ ] GO (owner)

- First live fees: check the 1.5 % Managed Payments promo is applied (undocumented); if not, contact Stripe support.
- Confirm no dev or staging DB applied the old migration 077, nor a pre-`billing_interval` version of migration 078 (078 was edited on the branch); reset or recreate any such DB before running this branch. Prod never ran either. This is a pre-deploy concern: check it before step 3.
- Watch a customer cancelling via the Managed Payments portal while a downgrade schedule is active: check the schedule is released or cancelled consistently and the webhook cleared `billing_scheduled_*` in the DB; if not, fix by hand in Stripe.
- Watch the first real scheduled downgrade (the sandbox cannot simulate the renewal). Before its `effective_at` (admin user page "Scheduled", or `billing_scheduled_at`): the Stripe subscription has a schedule with two phases, phase 0 the current price and quantity ending at the period end, phase 1 the lower price, `iterations` 1, both `proration_behavior` none, `end_behavior` release. After the renewal: the renewal invoice amount equals the lower price (times the scheduled seats, plus tax) with no proration line and no credit; the `customer.subscription.updated` webhook moved `subscription_tier` to the scheduled tier and cleared `billing_scheduled_*`; the payment method carried over (invoice paid); a Pro target's team members lost access as for any tier drop. If the invoice or tier is wrong, fix the subscription in Stripe by hand before the customer notices, and stop offering self-serve downgrades until understood.
- Done on 2026-12-30, directly against the Stripe sandbox: add seats with a card that is declined, then pay the hosted invoice. The quantity goes up only after the payment, and Stripe sends `customer.subscription.updated`, which the server relies on, together with `customer.subscription.pending_update_applied`.

- Watch the first renewal whose payment fails for good: after the last retry Stripe cancels the subscription, the `customer.subscription.deleted` webhook arrives and the user is on `free`. If the subscription stays `past_due` or `unpaid` instead, step 2b is not set as described.

## Remaining items from plan 1 relevant to cutover

- Compose `:?` guards on the new file, not the binary, are the prod guard for missing Stripe variables (see the self-host trap).
- After the Toolkit run, count `lemonsqueezy` rows with a subscription id = 0 (step 6) and relink leftovers by hand.
- Live endpoint pinned to `2025-03-31.basil` (step 1).
- Deleting an account during an incomplete or pending payment answers 409 `PAYMENT_PENDING` (account deletion guard).
- Unknown: how long SEPA stays `incomplete`; if days, `effective_tier` treats any linked sub as paid and must be fixed.
- No plan-change portal under MP: upgrades use the new upgrade endpoint; downgrades are scheduled at renewal by `POST /v1/billing/downgrade` (subscription schedule; never `/cancel` a schedule, it cancels the subscription).
- Seat decrease below the member count is refused with 422 `SEATS_BELOW_MEMBERS` (body carries `used`); new teams still show `seat_plan='free'` until reconcile (pre-existing).
- Cosmetic and race items (admin counts include incomplete, repo-wide `cargo fmt` PR) are not cutover blockers.
