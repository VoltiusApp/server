# Billing release gate — Stripe Managed Payments (Task 10)

Run on 2026-12-06 against the Stripe sandbox `acct_1UjIWQEhMj99zb8w`. That sandbox was created by the Lemon Squeezy Migration Hub, so its products and prices are copies of the LS catalog.

Branch at `db402af`. The server ran from `target/debug` on port 18099, against a throwaway database `voltius_t10` in `stripe-mig-testpg`. `stripe listen` (CLI 1.56.0) forwarded the six handled events to `/v1/webhooks/stripe`. Card payments were made by the owner on the hosted test Checkout.

Ruling: the native binary was used instead of the plan's compose stack, so no Docker image is built on the shared production host. Cost if wrong: none for the results, because it is the same binary and the same env vars.

Scripts are in `scripts/billing-test/`:
- `run.sh` starts and stops the stack;
- `seed.sql` creates the synthetic users;
- `tok.py` mints test tokens;
- `api.sh` calls the API as a test user.

## Catalog facts (sandbox copy of LS)

- There is one Stripe product per LS variant, so 6 products. `BILLING_PRODUCT_*` must therefore list both products of a plan, comma-separated.
- Prices are in USD, `per_unit`, with tax code `txcd_10103000` (SaaS).
- The live catalog was copied the same way by the toolkit. Live price and product IDs must be read from the live account before cutover.

## Results

| Step | Scenario | Result |
|---|---|---|
| 1 | Server starts in billing mode with a `sk_test` key | PASS |
| 1 | `LEMONSQUEEZY_API_KEY` set but no `STRIPE_SECRET_KEY` | PASS: refuses to start, exit 1 |
| 2 | Synthetic LS customer, `GET /v1/billing/subscription` | PASS: pro, `has_ls_subscription=true`, provider `lemonsqueezy` |
| 2 | LS customer: portal, cancel, resume, seats, account deletion | PASS: 409 `BILLING_MIGRATION_PENDING` |
| 2 | LS customer: checkout | PASS: 409 `ALREADY_SUBSCRIBED` |
| 3 | Checkouts: Teams with 3 seats, Business yearly with 5 seats, Pro monthly | PASS: MP Checkout ("sold via Link"), webhooks 200, rows set to `stripe` with the right tier, seats and price |
| 3 | Teams checkout with 2 seats | PASS: 422 |
| 3 | +2 seats, `invoice_immediately=true` | PASS: quantity 5 in Stripe and DB, `subscription_update` invoice paid at once |
| 3 | +1 seat deferred, then −1 seat | PASS: 6, then 5, in Stripe and DB |
| 3 | Set 2 seats | PASS: 422 |
| 3 | Pro owner changes seats | PASS: 402 |
| 3 | Business team full (5/5) and a join request is approved | PASS: 402, request stays `pending` with reason `seat_limit` |
| 3 | +1 seat, then approve again | PASS: admitted; `used_seats=6`, `effective_seats=6` |
| 3 | Teams trial with `seat_count=25` | PASS: `effective_seats=10` |
| 4 | Cancel | PASS: `cancelled=true`, tier kept, `ends_at` = period end |
| 4 | Resume | PASS: active, `renews_at` restored |
| 4 | Portal | PASS: URL returned; shows the subscription, the card and cancellation |
| 4 | Plan switch through the portal | NOT OFFERED by MP portal; checkout from a Pro sub → 409 `ALREADY_SUBSCRIBED` (as planned) |
| 4 | Partial refund | PASS: access kept, logged |
| 4 | Full refund | PASS: Stripe sub canceled, user free, churn `refunded` |
| 4 | Dispute (card 0259), closed as lost | PASS: user free, sub unlinked, churn `dispute_lost` |
| 5 | Relink: metadata-less sub for `first-customer@example.invalid`, unknown price on a Pro product | PASS: relinked by email, provider `stripe`, still pro, same renewal date; portal works afterwards |
| — | Account deletion, Stripe user without a team | PASS: `cancel_at_period_end=true`, then the account is deleted |
| — | Account deletion, owner of a team with members | 409 `OWNS_TEAM_WITH_MEMBERS` (existing rule) |

## Parked questions, answered

- **Webhook payload version.** The CLI forwards events in the account's default version (`2026-11-18.endive`). Every subscription and payment lookup re-fetches through the API with `2025-03-31.basil`, and the event fields we read directly are stable. The live endpoint should still be pinned to `2025-03-31.basil`.
- **`billing_reason`.** It was present on every invoice: `subscription_create` and `subscription_update`.
- **`invoice_payments` lookup.** The refund and dispute revocation resolved the subscription correctly.
- **Incomplete or SEPA subscriptions.** The MP Checkout offered only card and Cash App Pay to a FR test customer, and Checkout creates the subscription only after payment. A long `incomplete` state (SEPA) was not observed. The "deletion during pending payment" case is not reachable through Checkout.

## Open items for the owner

1. **No plan change path.** A Pro → Teams/Business upgrade requires cancel, wait, then a new checkout, because the MP portal offers no plan switch. Option: a server-side upgrade endpoint that updates the subscription item price.
2. **Seats can be reduced below the number of members** (6 members, 5 paid seats). Existing members keep access. This predates the migration: the LS code had the same gap.
3. **Newly created teams show `seat_plan='free'`** until the next reconcile. `granular_locked` is correct. This predates the migration.

## Plan 2 spike

Run 2026-12-06 with `scripts/billing-test/upgrade-spike.sh` against sandbox Pro monthly sub `sub_1UjdaAEhMj99zb8wh8w7tCJ2` (item `si_Vl9txFlBfXMQLA`, price `price_1UjSr5EhMj99zb8wp0j4y2FT`), target Teams monthly `price_1UjSr6EhMj99zb8w4ophOHqy` x3. API version `2025-03-31.basil`. Raw JSON: `/tmp/spike-*.json`.

| Fact | Result | Evidence / JSON paths |
|---|---|---|
| (a) `POST /v1/invoices/create_preview` with `subscription_details[items][0][id|price|quantity]` + `customer` + `subscription` | PASS | HTTP 200, `status: "draft"`, no error |
| (b) `POST /v1/subscriptions/{id}` swap `items[0][id]`, `items[0][price]`, `items[0][quantity]` | PASS | `items.data[0].price.id` = Teams, `quantity` 3, `status: "active"`; invoice `latest_invoice` created and `paid` (5395) immediately; swap back to Pro x1 with `proration_behavior=none` also accepted |
| (c) `proration_date` | PASS | accepted on preview (`subscription_details[proration_date]`) and on the update (`proration_date`); `proration_behavior=always_invoice` accepted on both |
| (d) `payment_behavior=pending_if_incomplete` | PASS (accepted, success path); `error_if_incomplete` also accepted | no error, `pending_update: null`, `status: "active"` on a good card. Decline behaviour not observed, see (g) |
| (e) preview shape | PASS | `amount_due` (5395), `subtotal` (4496, excl. tax), `total` (5395), `total_taxes[].amount` (899) with `tax_behavior: "exclusive"`; `tax` is null (basil uses `total_taxes`). Lines at `lines.data[]`: each has `amount` and `parent.type = "subscription_item_details"`, `parent.subscription_item_details.proration = true` (also `.proration_details.credited_items` on the credit line, `.subscription_item`, `.invoice_item`); there is no top-level `line.proration` (null). Credit line -899 ("Temps non utilise sur Pro"), debit line 5395 ("Temps restant sur 3 x Teams"); descriptions are localized (French) |
| (f) where the card lives | `sub.default_payment_method` | sub = `pm_1Ujda7...`; `customer.invoice_settings.default_payment_method` = null. Updating `default_payment_method` on the sub is REFUSED under MP: "default_payment_method cannot be updated for Subscriptions created by Checkout Sessions with Managed Payments enabled." |
| (g) decline / 3DS with `pending_if_incomplete` | PASS (see Fact g below) |
| (h) currency | PASS | all 6 sandbox subs (2 canceled) are `usd`: `currency` and `items.data[].price.currency`; customer currency `usd` |

State left: sub_1UjdaA... is Pro monthly x1, active, default pm `pm_1Ujda7...`. Two extra paid proration invoices exist on its customer.

### Plan 2 spike: additional paths and fact (g)

`upgrade-spike.sh` is destructive in the sandbox (it swaps a real sandbox sub Pro -> Teams x3 and back, creating paid proration invoices); it refuses keys not starting with `sk_test_`.

Paths for Task 3 (from the same calls):
- Billing interval: `items.data[0].price.recurring.interval` ("month"); `interval_count` alongside.
- Next renewal: `items.data[0].current_period_end` (unix, basil). Top-level `current_period_end` is absent (null).
- Card display: GET sub with `expand[]=default_payment_method`, then `default_payment_method.card.brand` / `.card.last4` (e.g. visa / 0341).
- Credit rule: credit = -(sum of `lines.data[].amount` where `parent.subscription_item_details.proration == true` and `amount < 0`); in the spike -899. Line amounts are tax-exclusive: each line carries its own `taxes[]` (credit line tax -180, debit line +1079), and `total_taxes[].amount` (899) is the NET tax across both lines. `subtotal` (4496) = 5395 - 899; `total` (5395) = subtotal + net tax; `amount_due` = total (no starting balance).
  Note the debit line amount (5395) equals the pre-tax charge, the line description is localized.

Fact (g), decline card 4000000000000341 as `sub.default_payment_method` (visa 0341), swap Pro -> Teams monthly x3, `payment_behavior=pending_if_incomplete`, `proration_behavior=always_invoice`, `expand[]=latest_invoice`:
- HTTP 200, no error.
- `pending_update` IS set (`pending_update.subscription_items[0].price.id` = Teams, `.quantity` = 3, `pending_update.expires_at` = 1796643071, about 23 h).
- `status` = "active"; `items.data[0].price.id` is still the OLD Pro price, quantity 1 (swap not applied).
- `latest_invoice.status` = "open", `amount_due` 5391, `hosted_invoice_url` present (https://invoice.stripe.com/i/...), usable as the pay-now link.
- Subsequent GET: same, `status` active, `pending_update` still set, old item, `latest_invoice` = in_1UjeayEhMj99zb8whOToFqQO.
- Conclusion: with a failing card Stripe does not 402; the call returns 200 with `pending_update` and an open invoice. Task 3 detects decline via `pending_update != null` / `latest_invoice.status == "open"` and returns `PAYMENT_REQUIRED` with `hosted_invoice_url`. Note `amount_due` (5391) differed slightly from the preview (5395).

State left: sub_1UjdaAEhMj99zb8wh8w7tCJ2 is Pro x1 active, default pm = decline card (visa 0341), with an open pending_update and an open unpaid invoice in_1UjeayEhMj99zb8whOToFqQO (expires ~23 h). Nothing to swap back.
