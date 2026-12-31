//! Stripe-backed admin billing metrics, cached in-process so the admin overview never blocks on
//! Stripe; peers copy the newest cache (`peers::Peers::sync_billing`).

use super::{stripe, stripe_secret_key};
use chrono::{DateTime, Datelike, Duration, Months, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

pub const REFRESH_EVERY: StdDuration = StdDuration::from_secs(300);
pub const SYNC_EVERY: StdDuration = StdDuration::from_secs(30);
const SUBSCRIPTION_PAGE_CAP: usize = 200;
const INVOICE_PAGE_CAP: usize = 20;

#[derive(Clone, Default)]
pub struct BillingCache {
    inner: Arc<RwLock<BillingSummaryResponse>>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct BillingMetrics {
    pub mrr_cents: i64,
    pub mrr_monthly_cents: i64,
    pub mrr_annual_cents: i64,
    pub paying_count: i64,
    pub on_trial_count: i64,
    pub past_due_count: i64,
    pub cancelled_active_count: i64,
    pub revenue_this_month_cents: i64,
    pub refunds_30d_cents: i64,
    pub failed_payments_30d: i64,
    pub recent_orders: Vec<BillingRecentOrder>,
    pub currency: String,
    #[serde(default)]
    pub balance_this_month: Option<BalanceBreakdown>,
}

/// Stripe balance movements in the settlement currency, payouts excluded.
/// `net = collected - tax - fees - refunds + other`.
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq)]
pub struct BalanceBreakdown {
    pub collected_cents: i64,
    pub tax_cents: i64,
    pub fees_cents: i64,
    pub refunds_cents: i64,
    pub other_cents: i64,
    pub net_cents: i64,
    pub currency: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct BillingRecentOrder {
    pub id: String,
    pub email: Option<String>,
    pub status: String,
    pub total_cents: i64,
    pub currency: String,
    pub created_at: DateTime<Utc>,
    pub refunded: bool,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct BillingSummaryResponse {
    pub metrics: Option<BillingMetrics>,
    pub refreshed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub attempted_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub refreshing: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize, Default, Debug, PartialEq)]
pub struct BillingFreshness {
    pub refreshed_at: Option<DateTime<Utc>>,
    pub attempted_at: Option<DateTime<Utc>>,
}

impl BillingFreshness {
    pub fn newer_than(&self, other: &BillingFreshness) -> bool {
        self.refreshed_at > other.refreshed_at || self.attempted_at > other.attempted_at
    }

    pub fn latest(self, other: BillingFreshness) -> BillingFreshness {
        BillingFreshness {
            refreshed_at: self.refreshed_at.max(other.refreshed_at),
            attempted_at: self.attempted_at.max(other.attempted_at),
        }
    }

    pub fn refresh_due(&self, now: DateTime<Utc>) -> bool {
        self.attempted_at.is_none_or(|at| now - at >= Duration::from_std(REFRESH_EVERY).expect("in range"))
    }
}

impl BillingSummaryResponse {
    pub fn freshness(&self) -> BillingFreshness {
        BillingFreshness { refreshed_at: self.refreshed_at, attempted_at: self.attempted_at }
    }

    /// Data from the newest successful refresh, error from the latest attempt.
    fn absorb(&mut self, other: BillingSummaryResponse) {
        if other.refreshed_at > self.refreshed_at {
            self.metrics = other.metrics;
            self.refreshed_at = other.refreshed_at;
        }
        if other.attempted_at > self.attempted_at {
            self.attempted_at = other.attempted_at;
            self.last_error = other.last_error;
        }
    }
}

impl BillingCache {
    pub async fn summary(&self) -> BillingSummaryResponse {
        self.inner.read().await.clone()
    }

    pub async fn freshness(&self) -> BillingFreshness {
        self.inner.read().await.freshness()
    }

    pub async fn adopt(&self, newer: BillingSummaryResponse) {
        self.inner.write().await.absorb(newer);
    }

    /// Takes the metrics plus the non-fatal failures, or why there are none.
    async fn finish(&self, outcome: Result<(BillingMetrics, Vec<String>), String>) -> Result<(), String> {
        let now = Utc::now();
        let mut w = self.inner.write().await;
        w.refreshing = false;
        w.attempted_at = Some(now);
        match outcome {
            Ok((m, partial)) => {
                info!(mrr = m.mrr_cents, paying = m.paying_count, "billing metrics refreshed");
                let partial = (!partial.is_empty()).then(|| partial.join("; "));
                if let Some(e) = &partial {
                    warn!(error = %e, "billing metrics partially refreshed");
                }
                w.metrics = Some(m);
                w.refreshed_at = Some(now);
                w.last_error = partial;
                Ok(())
            }
            Err(e) => {
                w.last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    pub async fn refresh(&self, pool: &PgPool) -> Result<(), String> {
        {
            let mut w = self.inner.write().await;
            if w.refreshing {
                return Ok(());
            }
            w.refreshing = true;
        }

        if stripe_secret_key().is_none() {
            return self.finish(Err("STRIPE_SECRET_KEY not set".to_string())).await;
        }

        let result = match compute_stripe_metrics().await {
            Ok((mut m, mut partial)) => {
                match app_trial_count(pool).await {
                    Ok(n) => m.on_trial_count = n,
                    Err(e) => partial.push(e),
                }
                if let Err(e) = count_ls_subscribers(pool, &mut m).await {
                    partial.push(e);
                }
                Ok((m, partial))
            }
            Err(e) => {
                error!(error = %e, "billing metrics refresh failed");
                Err(e)
            }
        };
        self.finish(result).await
    }
}

async fn app_trial_count(pool: &PgPool) -> Result<i64, String> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM users
         WHERE deleted_at IS NULL AND trial_ends_at IS NOT NULL AND trial_ends_at > now()",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("trial count: {e}"))
}

#[derive(sqlx::FromRow)]
struct LsSubscriber {
    billing_price_id: Option<String>,
    seats: i32,
    status: String,
    subscription_renews_at: Option<DateTime<Utc>>,
}

/// Subscribers Stripe doesn't bill yet, priced from the Stripe price that replaces their variant.
async fn count_ls_subscribers(pool: &PgPool, m: &mut BillingMetrics) -> Result<(), String> {
    let rows: Vec<LsSubscriber> = sqlx::query_as(
        "SELECT billing_price_id, COALESCE(seat_count, 1) AS seats,
                billing_subscription_status AS status, subscription_renews_at
         FROM users
         WHERE deleted_at IS NULL AND billing_provider = 'lemonsqueezy'
           AND billing_subscription_id IS NOT NULL
           AND billing_subscription_status IN ('active', 'cancelled', 'past_due')
           AND subscription_tier <> 'free'",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("Lemon Squeezy subscribers: {e}"))?;
    if rows.is_empty() {
        return Ok(());
    }
    let prices = stripe::list_all("/v1/prices", &[], INVOICE_PAGE_CAP).await.map_err(ctx("prices"))?;
    match add_ls_subscribers(m, &rows, &prices, start_of_current_month()) {
        0 => Ok(()),
        n => Err(format!("{n} Lemon Squeezy subscriber(s) without a matching price")),
    }
}

/// Returns how many subscribers could not be priced.
fn add_ls_subscribers(
    m: &mut BillingMetrics,
    rows: &[LsSubscriber],
    prices: &[Value],
    month_start: DateTime<Utc>,
) -> usize {
    let mut unpriced = 0;
    for row in rows {
        let price = row.billing_price_id.as_deref().and_then(|variant| {
            prices.iter().find(|p| p["metadata"]["ls_variant_id"].as_str() == Some(variant))
        });
        let Some(price) = price else {
            unpriced += 1;
            continue;
        };
        let currency = price["currency"].as_str().unwrap_or("").to_uppercase();
        let nothing_counted =
            m.paying_count + m.past_due_count + m.revenue_this_month_cents == 0 && m.recent_orders.is_empty();
        if nothing_counted {
            m.currency = currency;
        } else if m.currency != currency {
            unpriced += 1;
            continue;
        }

        let item = serde_json::json!({"price": price, "quantity": row.seats});
        let (monthly, yearly) = item_monthly_cents(&item);
        if yearly {
            m.mrr_annual_cents += monthly;
        } else {
            m.mrr_monthly_cents += monthly;
        }
        m.mrr_cents += monthly;
        match row.status.as_str() {
            "past_due" => m.past_due_count += 1,
            "cancelled" => {
                m.paying_count += 1;
                m.cancelled_active_count += 1;
            }
            _ => m.paying_count += 1,
        }

        let count = price["recurring"]["interval_count"].as_u64().unwrap_or(1) as u32;
        let months = Months::new(if yearly { 12 * count } else { count });
        let paid_at = row.subscription_renews_at.and_then(|at| at.checked_sub_months(months));
        if row.status == "active" && paid_at.is_some_and(|at| at >= month_start) {
            m.revenue_this_month_cents += price["unit_amount"].as_i64().unwrap_or(0) * i64::from(row.seats);
        }
    }
    unpriced
}

fn ctx(what: &'static str) -> impl Fn(stripe::StripeError) -> String {
    move |e| format!("Stripe {what}: {e:?}")
}

fn item_monthly_cents(item: &Value) -> (i64, bool) {
    let price = &item["price"];
    let unit = price["unit_amount"].as_i64().unwrap_or_else(|| {
        price["unit_amount_decimal"]
            .as_str()
            .and_then(|s| s.parse::<f64>().ok())
            .map_or(0, |d| d.round() as i64)
    });
    let total = unit * item["quantity"].as_i64().unwrap_or(1);
    let count = price["recurring"]["interval_count"]
        .as_i64()
        .unwrap_or(1)
        .max(1);
    match price["recurring"]["interval"].as_str().unwrap_or("month") {
        "year" => (total / (12 * count), true),
        "week" => ((total * 52) / (12 * count), false),
        "day" => ((total * 365) / (12 * count), false),
        _ => (total / count, false),
    }
}

fn start_of_current_month() -> DateTime<Utc> {
    let now = Utc::now();
    Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now)
}

/// Plus the currencies left out: amounts in different currencies can't be summed.
fn balance_breakdown(txns: &[Value]) -> (BalanceBreakdown, Vec<String>) {
    let mut b = BalanceBreakdown::default();
    let mut skipped = Vec::new();
    for t in txns {
        let category = t["reporting_category"].as_str().unwrap_or("");
        if matches!(
            category,
            "payout" | "payout_reversal" | "topup" | "topup_reversal" | "transfer" | "transfer_reversal"
        ) {
            continue;
        }
        let currency = t["currency"].as_str().unwrap_or("").to_uppercase();
        if b.currency.is_empty() {
            b.currency = currency;
        } else if b.currency != currency {
            if !skipped.contains(&currency) {
                skipped.push(currency);
            }
            continue;
        }
        let amount = t["amount"].as_i64().unwrap_or(0);
        match category {
            "charge" => b.collected_cents += amount,
            "refund" | "refund_failure" | "partial_capture_reversal" | "dispute" | "dispute_reversal" => {
                b.refunds_cents -= amount
            }
            "fee" => b.fees_cents -= amount,
            "tax" => b.tax_cents -= amount,
            _ => b.other_cents += amount,
        }
        let fee = t["fee"].as_i64().unwrap_or(0);
        let withheld: i64 = t["fee_details"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["type"].as_str().is_some_and(|k| k.starts_with("withheld_tax")))
            .filter_map(|f| f["amount"].as_i64())
            .sum();
        b.tax_cents += withheld;
        b.fees_cents += fee - withheld;
        b.net_cents += amount - fee;
    }
    (b, skipped)
}

/// Metrics plus the non-fatal failures (sections left empty).
pub(crate) async fn compute_stripe_metrics() -> Result<(BillingMetrics, Vec<String>), String> {
    let mut partial = Vec::new();
    let month_start = start_of_current_month().timestamp().to_string();
    let cutoff_30d = (Utc::now() - Duration::days(30)).timestamp().to_string();

    let subs = stripe::list_all(
        "/v1/subscriptions",
        &[("status", "all".into())],
        SUBSCRIPTION_PAGE_CAP,
    )
    .await
    .map_err(ctx("subscriptions"))?;

    let (mut mrr_monthly_cents, mut mrr_annual_cents) = (0i64, 0i64);
    let (mut paying_count, mut past_due_count, mut cancelled_active_count) = (0i64, 0i64, 0i64);
    for sub in &subs {
        match sub["status"].as_str().unwrap_or("") {
            "active" | "trialing" => {
                paying_count += 1;
                if sub["cancel_at_period_end"].as_bool().unwrap_or(false) {
                    cancelled_active_count += 1;
                }
            }
            "past_due" => past_due_count += 1,
            _ => continue,
        }
        for item in sub["items"]["data"].as_array().into_iter().flatten() {
            match item_monthly_cents(item) {
                (c, true) => mrr_annual_cents += c,
                (c, false) => mrr_monthly_cents += c,
            }
        }
    }

    let paid = stripe::list_all(
        "/v1/invoices",
        &[("status", "paid".into()), ("created[gte]", month_start.clone())],
        INVOICE_PAGE_CAP,
    )
    .await
    .map_err(ctx("paid invoices"))?;
    let revenue_this_month_cents = paid.iter().filter_map(|i| i["amount_paid"].as_i64()).sum();

    let refunds = stripe::list_all(
        "/v1/refunds",
        &[("created[gte]", cutoff_30d.clone())],
        INVOICE_PAGE_CAP,
    )
    .await
    .map_err(ctx("refunds"))?;
    let refunds: Vec<&Value> = refunds
        .iter()
        .filter(|r| matches!(r["status"].as_str(), Some("succeeded" | "pending")))
        .collect();
    let refunds_30d_cents = refunds.iter().filter_map(|r| r["amount"].as_i64()).sum();
    let refunded_payments: HashSet<&str> = refunds
        .iter()
        .flat_map(|r| [r["charge"].as_str(), r["payment_intent"].as_str()])
        .flatten()
        .collect();

    let open = stripe::list_all(
        "/v1/invoices",
        &[("status", "open".into()), ("created[gte]", cutoff_30d)],
        INVOICE_PAGE_CAP,
    )
    .await
    .map_err(ctx("open invoices"))?;
    let failed_payments_30d = open
        .iter()
        .filter(|i| i["status"] == "open" && i["attempt_count"].as_i64().unwrap_or(0) > 0)
        .count() as i64;

    let recent = stripe::list_page(
        "/v1/invoices",
        &[
            ("status", "paid".into()),
            ("limit", "10".into()),
            ("expand[]", "data.payments".into()),
        ],
    )
    .await
    .map_err(ctx("recent invoices"))
    .unwrap_or_else(|e| {
        partial.push(e);
        Value::Null
    });
    let recent = recent["data"].as_array().cloned().unwrap_or_default();
    let recent_orders = recent
        .iter()
        .take(10)
        .map(|inv| {
            let amount_paid = inv["amount_paid"].as_i64().unwrap_or(0);
            let refunded = amount_paid > 0
                && inv["payments"]["data"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|p| {
                        [
                            p["payment"]["charge"].as_str(),
                            p["payment"]["payment_intent"].as_str(),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|id| refunded_payments.contains(id))
                    });
            BillingRecentOrder {
                id: inv["id"].as_str().unwrap_or("").to_string(),
                email: inv["customer_email"].as_str().map(str::to_string),
                status: inv["status"].as_str().unwrap_or("").to_string(),
                total_cents: inv["total"].as_i64().unwrap_or(0),
                currency: inv["currency"].as_str().unwrap_or("eur").to_uppercase(),
                created_at: inv["created"]
                    .as_i64()
                    .and_then(|t| DateTime::from_timestamp(t, 0))
                    .unwrap_or_else(Utc::now),
                refunded,
            }
        })
        .collect();

    let balance_this_month = match stripe::list_all(
        "/v1/balance_transactions",
        &[("created[gte]", month_start)],
        INVOICE_PAGE_CAP,
    )
    .await
    .map_err(ctx("balance transactions"))
    {
        Ok(txns) => {
            let (b, skipped) = balance_breakdown(&txns);
            if !skipped.is_empty() {
                partial.push(format!("net revenue leaves out {}", skipped.join(", ")));
            }
            Some(b)
        }
        Err(e) => {
            partial.push(e);
            None
        }
    };

    let currency = subs
        .iter()
        .chain(&paid)
        .chain(&recent)
        .find_map(|v| v["currency"].as_str())
        .unwrap_or("eur")
        .to_uppercase();

    let metrics = BillingMetrics {
        mrr_cents: mrr_monthly_cents + mrr_annual_cents,
        mrr_monthly_cents,
        mrr_annual_cents,
        paying_count,
        on_trial_count: 0,
        past_due_count,
        cancelled_active_count,
        revenue_this_month_cents,
        refunds_30d_cents,
        failed_payments_30d,
        recent_orders,
        currency,
        balance_this_month,
    };
    Ok((metrics, partial))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::stripe::tests::mock_routes;
    use crate::test_support::{env_lock, EnvLockGuard};

    fn sub(id: &str, status: &str, cancel: bool, items: &[(i64, &str, i64)]) -> Value {
        let items: Vec<Value> = items
            .iter()
            .map(|(amount, interval, qty)| {
                serde_json::json!({"quantity": qty,
                    "price": {"unit_amount": amount, "recurring": {"interval": interval, "interval_count": 1}}})
            })
            .collect();
        serde_json::json!({"id": id, "status": status, "currency": "eur",
            "cancel_at_period_end": cancel, "items": {"data": items}})
    }

    fn list(data: Vec<Value>) -> String {
        serde_json::json!({"object": "list", "has_more": false, "data": data}).to_string()
    }

    fn txn(category: &str, amount: i64, fees: &[(&str, i64)]) -> Value {
        let fee: i64 = fees.iter().map(|(_, a)| a).sum();
        let details: Vec<Value> =
            fees.iter().map(|(t, a)| serde_json::json!({"type": t, "amount": a})).collect();
        serde_json::json!({"id": "txn", "reporting_category": category, "currency": "eur",
            "amount": amount, "fee": fee, "net": amount - fee, "fee_details": details})
    }

    fn ls_row(variant: &str, seats: i32, status: &str, renews_at: Option<DateTime<Utc>>) -> LsSubscriber {
        LsSubscriber {
            billing_price_id: Some(variant.into()),
            seats,
            status: status.into(),
            subscription_renews_at: renews_at,
        }
    }

    fn ls_price(variant: &str, amount: i64, interval: &str) -> Value {
        serde_json::json!({"unit_amount": amount, "currency": "usd",
            "recurring": {"interval": interval, "interval_count": 1},
            "metadata": {"ls_variant_id": variant}})
    }

    #[test]
    fn ls_subscribers_count_until_stripe_bills_them() {
        let day = |y, mo, d| Utc.with_ymd_and_hms(y, mo, d, 12, 0, 0).single();
        let december = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let prices = [ls_price("1", 8400, "year"), ls_price("2", 1800, "month")];
        let rows = [
            ls_row("1", 1, "active", day(2027, 12, 5)),
            ls_row("2", 3, "active", day(2026, 12, 20)),
            ls_row("2", 1, "cancelled", None),
            ls_row("404", 1, "active", day(2027, 1, 5)),
        ];
        let mut m = BillingMetrics { currency: "EUR".into(), ..Default::default() };

        assert_eq!(add_ls_subscribers(&mut m, &rows, &prices, december), 1);
        assert_eq!(m.mrr_annual_cents, 700);
        assert_eq!(m.mrr_monthly_cents, 5400 + 1800);
        assert_eq!(m.mrr_cents, 700 + 5400 + 1800);
        assert_eq!((m.paying_count, m.cancelled_active_count), (3, 1));
        assert_eq!(m.revenue_this_month_cents, 8400);
        assert_eq!(m.currency, "USD");

        let january = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let mut m = BillingMetrics::default();
        add_ls_subscribers(&mut m, &rows[..1], &prices, january);
        assert_eq!((m.mrr_cents, m.revenue_this_month_cents), (700, 0));
    }

    #[test]
    fn ls_subscribers_are_not_added_to_another_currency() {
        let mut m = BillingMetrics { currency: "EUR".into(), paying_count: 1, mrr_cents: 900, ..Default::default() };
        let rows = [ls_row("1", 1, "active", None)];
        assert_eq!(add_ls_subscribers(&mut m, &rows, &[ls_price("1", 8400, "year")], Utc::now()), 1);
        assert_eq!((m.mrr_cents, m.paying_count), (900, 1));
    }

    #[tokio::test]
    async fn ls_subscribers_are_read_from_the_database() {
        let _g = EnvLockGuard(env_lock());
        let Some(pool) = crate::test_support::test_pool().await else { return };
        let user = crate::test_support::seed_user(&pool).await;
        let variant = user.to_string();
        sqlx::query(
            "UPDATE users SET billing_provider = 'lemonsqueezy', billing_subscription_id = $2,
                billing_subscription_status = 'active', subscription_tier = 'pro', billing_price_id = $2,
                seat_count = 1, subscription_renews_at = now() + interval '1 year'
             WHERE id = $1",
        )
        .bind(user)
        .bind(&variant)
        .execute(&pool)
        .await
        .unwrap();
        let (base, _) =
            mock_routes(vec![("/v1/prices".into(), list(vec![ls_price(&variant, 8400, "year")]))]).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        std::env::set_var("STRIPE_SECRET_KEY", "sk_test_x");
        let mut m = BillingMetrics::default();
        // Rows left by other tests have no matching price, so only the amounts are checked.
        let _ = count_ls_subscribers(&pool, &mut m).await;
        std::env::remove_var("STRIPE_API_BASE");
        std::env::remove_var("STRIPE_SECRET_KEY");
        sqlx::query("DELETE FROM users WHERE id = $1").bind(user).execute(&pool).await.unwrap();
        assert_eq!((m.mrr_cents, m.paying_count), (700, 1));
    }

    #[test]
    fn balance_breakdown_separates_tax_fees_and_refunds() {
        let mut dollars = txn("charge", 700, &[]);
        dollars["currency"] = "usd".into();
        let (b, skipped) = balance_breakdown(&[
            txn("charge", 9514, &[("stripe_fee", 325), ("withheld_tax", 1586), ("stripe_fee", 190)]),
            txn("refund", -997, &[("withheld_tax_refund", -166)]),
            txn("dispute", -997, &[("stripe_fee", 2000)]),
            txn("fee", -209, &[]),
            txn("other_adjustment", 50, &[]),
            txn("payout", -5000, &[]),
            dollars,
        ]);
        assert_eq!(
            b,
            BalanceBreakdown {
                collected_cents: 9514,
                tax_cents: 1586 - 166,
                fees_cents: 325 + 190 + 2000 + 209,
                refunds_cents: 997 + 997,
                other_cents: 50,
                net_cents: 7413 - 831 - 2997 - 209 + 50,
                currency: "EUR".into(),
            }
        );
        assert_eq!(
            b.net_cents,
            b.collected_cents - b.tax_cents - b.fees_cents - b.refunds_cents + b.other_cents
        );
        assert_eq!(skipped, ["USD"]);
    }

    #[tokio::test]
    async fn metrics_mrr_normalises_yearly_and_quantity() {
        let _g = EnvLockGuard(env_lock());
        let subs = list(vec![
            sub("sub_t", "active", false, &[(1000, "month", 3)]),
            sub("sub_p", "trialing", true, &[(8400, "year", 1)]),
            sub("sub_d", "past_due", false, &[(500, "month", 1)]),
            sub("sub_c", "canceled", false, &[(9999, "month", 1)]),
        ]);
        let invoices = list(vec![serde_json::json!({
            "id": "in_1", "status": "paid", "amount_paid": 3000, "total": 3000,
            "currency": "eur", "customer_email": "a@b.c", "created": 1_800_000_000,
            "payments": {"data": [{"payment": {"type": "payment_intent", "payment_intent": "pi_1"}}]}
        })]);
        let refunds = list(vec![serde_json::json!({
            "id": "re_1", "amount": 1200, "status": "succeeded", "payment_intent": "pi_1"
        })]);
        let (base, cap) = mock_routes(vec![
            ("/v1/subscriptions".into(), subs),
            ("/v1/invoices".into(), invoices),
            ("/v1/refunds".into(), refunds),
            ("/v1/balance_transactions".into(), list(vec![txn("charge", 3000, &[("stripe_fee", 100), ("withheld_tax", 500)])])),
        ])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        std::env::set_var("STRIPE_SECRET_KEY", "sk_test_x");
        let m = compute_stripe_metrics().await;
        std::env::remove_var("STRIPE_API_BASE");
        std::env::remove_var("STRIPE_SECRET_KEY");
        let (m, partial) = m.unwrap();
        assert!(partial.is_empty(), "{partial:?}");

        assert_eq!(m.mrr_cents, 3000 + 700 + 500);
        assert_eq!(m.mrr_monthly_cents, 3500);
        assert_eq!(m.mrr_annual_cents, 700);
        assert_eq!(m.paying_count, 2);
        assert_eq!(m.past_due_count, 1);
        assert_eq!(m.cancelled_active_count, 1);
        assert_eq!(m.on_trial_count, 0);
        assert_eq!(m.currency, "EUR");
        assert_eq!(m.revenue_this_month_cents, 3000);
        assert_eq!(m.refunds_30d_cents, 1200);
        assert_eq!(m.balance_this_month.as_ref().map(|b| b.net_cents), Some(2400));
        assert_eq!(m.recent_orders.len(), 1);
        let o = &m.recent_orders[0];
        assert_eq!(o.id, "in_1");
        assert_eq!(o.email.as_deref(), Some("a@b.c"));
        assert_eq!(o.total_cents, 3000);
        assert!(o.refunded);

        let c = cap.lock().unwrap();
        let reqs: Vec<&str> = c.iter().map(|r| r.0.as_str()).collect();
        assert!(reqs.iter().any(|r| r.starts_with("GET /v1/subscriptions?")
            && r.contains("status=all")
            && r.contains("limit=100")));
        assert!(reqs.iter().any(|r| r.contains("/v1/invoices?")
            && r.contains("status=paid")
            && r.contains("created%5Bgte%5D=")));
        assert!(reqs
            .iter()
            .any(|r| r.contains("/v1/invoices?") && r.contains("status=open")));
        assert!(reqs
            .iter()
            .any(|r| r.starts_with("GET /v1/refunds?") && r.contains("created%5Bgte%5D=")));
    }

    #[tokio::test]
    async fn failed_payments_count_open_invoices_with_attempts() {
        let _g = EnvLockGuard(env_lock());
        let invoices = list(vec![
            serde_json::json!({"id": "in_a", "status": "open", "attempt_count": 2, "amount_paid": 0, "created": 1}),
            serde_json::json!({"id": "in_b", "status": "open", "attempt_count": 0, "amount_paid": 0, "created": 1}),
        ]);
        let (base, _) = mock_routes(vec![
            ("/v1/subscriptions".into(), list(vec![])),
            ("/v1/invoices".into(), invoices),
            ("/v1/refunds".into(), list(vec![])),
            ("/v1/balance_transactions".into(), list(vec![])),
        ])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        std::env::set_var("STRIPE_SECRET_KEY", "sk_test_x");
        let m = compute_stripe_metrics().await;
        std::env::remove_var("STRIPE_API_BASE");
        std::env::remove_var("STRIPE_SECRET_KEY");
        let (m, partial) = m.unwrap();
        assert!(partial.is_empty(), "{partial:?}");
        assert_eq!(m.failed_payments_30d, 1);
        assert_eq!(m.currency, "EUR");
    }

    #[tokio::test]
    async fn partial_failures_keep_the_other_metrics() {
        let _g = EnvLockGuard(env_lock());
        let subs = list(vec![sub("sub_t", "active", false, &[(1000, "month", 3)])]);
        let (base, _) = crate::billing::stripe::tests::mock_routes_with_status(vec![
            (
                "/v1/invoices?status=paid&limit=10&".into(),
                400,
                r#"{"error":{"message":"bad expand"}}"#.into(),
            ),
            ("/v1/subscriptions".into(), 200, subs),
            ("/v1/invoices".into(), 200, list(vec![])),
            ("/v1/refunds".into(), 200, list(vec![])),
            ("/v1/balance_transactions".into(), 400, r#"{"error":{"message":"nope"}}"#.into()),
        ])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        std::env::set_var("STRIPE_SECRET_KEY", "sk_test_x");
        let cache = BillingCache::default();
        let _ = cache.refresh(&crate::test_support::dead_pool().await).await;
        std::env::remove_var("STRIPE_API_BASE");
        std::env::remove_var("STRIPE_SECRET_KEY");

        let s = cache.summary().await;
        let m = s.metrics.expect("metrics kept");
        assert_eq!(m.mrr_cents, 3000);
        assert_eq!(m.paying_count, 1);
        assert!(m.recent_orders.is_empty());
        assert_eq!(m.on_trial_count, 0);
        assert!(s.refreshed_at.is_some());
        let err = s.last_error.expect("partial failure reported");
        assert!(err.contains("recent invoices"), "{err}");
        assert!(err.contains("balance transactions"), "{err}");
        assert!(m.balance_this_month.is_none());
        assert!(err.contains("trial count"), "{err}");
    }

    #[tokio::test]
    async fn missing_key_reports_error_without_metrics() {
        let _g = EnvLockGuard(env_lock());
        std::env::remove_var("STRIPE_SECRET_KEY");
        let pool = PgPool::connect_lazy("postgres://unused@127.0.0.1:1/x").unwrap();
        let cache = BillingCache::default();
        assert!(cache.refresh(&pool).await.is_err());
        let s = cache.summary().await;
        assert!(s.metrics.is_none());
        assert_eq!(s.last_error.as_deref(), Some("STRIPE_SECRET_KEY not set"));
        assert!(!s.refreshing);
    }

    fn keys(v: &Value) -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    }

    #[test]
    fn summary_payload_keeps_ls_field_names() {
        let s = BillingSummaryResponse {
            metrics: Some(BillingMetrics {
                mrr_cents: 1,
                mrr_monthly_cents: 1,
                mrr_annual_cents: 0,
                paying_count: 1,
                on_trial_count: 0,
                past_due_count: 0,
                cancelled_active_count: 0,
                revenue_this_month_cents: 0,
                refunds_30d_cents: 0,
                failed_payments_30d: 0,
                recent_orders: vec![BillingRecentOrder {
                    id: "in_1".into(),
                    email: None,
                    status: "paid".into(),
                    total_cents: 1,
                    currency: "eur".into(),
                    created_at: Utc::now(),
                    refunded: false,
                }],
                currency: "EUR".into(),
                balance_this_month: Some(BalanceBreakdown::default()),
            }),
            refreshed_at: None,
            attempted_at: None,
            last_error: None,
            refreshing: false,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(
            keys(&v),
            ["attempted_at", "last_error", "metrics", "refreshed_at", "refreshing"]
        );
        assert_eq!(
            keys(&v["metrics"]),
            [
                "balance_this_month",
                "cancelled_active_count",
                "currency",
                "failed_payments_30d",
                "mrr_annual_cents",
                "mrr_cents",
                "mrr_monthly_cents",
                "on_trial_count",
                "past_due_count",
                "paying_count",
                "recent_orders",
                "refunds_30d_cents",
                "revenue_this_month_cents",
            ]
        );
        assert_eq!(
            keys(&v["metrics"]["recent_orders"][0]),
            [
                "created_at",
                "currency",
                "email",
                "id",
                "refunded",
                "status",
                "total_cents"
            ]
        );
    }

    fn at(minutes_ago: i64) -> Option<DateTime<Utc>> {
        Some(Utc::now() - Duration::minutes(minutes_ago))
    }

    #[test]
    fn absorbing_keeps_the_newest_data_and_the_latest_attempts_error() {
        let ok = BillingSummaryResponse {
            metrics: Some(BillingMetrics { mrr_cents: 500, ..Default::default() }),
            refreshed_at: at(3),
            attempted_at: at(3),
            ..Default::default()
        };
        let failed = BillingSummaryResponse {
            attempted_at: at(1),
            last_error: Some("Stripe down".into()),
            ..Default::default()
        };
        let mut merged = BillingSummaryResponse {
            metrics: Some(BillingMetrics { mrr_cents: 100, ..Default::default() }),
            refreshed_at: at(9),
            attempted_at: at(9),
            ..Default::default()
        };

        merged.absorb(failed.clone());
        merged.absorb(ok.clone());
        assert_eq!(merged.metrics.as_ref().map(|m| m.mrr_cents), Some(500));
        assert_eq!(merged.refreshed_at, ok.refreshed_at);
        assert_eq!(merged.last_error.as_deref(), Some("Stripe down"));
        assert_eq!(merged.freshness(), ok.freshness().latest(failed.freshness()));
        assert!(failed.freshness().newer_than(&ok.freshness()));
        assert!(!ok.freshness().newer_than(&merged.freshness()));
    }

    #[test]
    fn a_refresh_is_due_five_minutes_after_the_latest_attempt() {
        let now = Utc::now();
        assert!(BillingFreshness::default().refresh_due(now));
        assert!(!BillingFreshness { refreshed_at: None, attempted_at: at(4) }.refresh_due(now));
        assert!(BillingFreshness { refreshed_at: at(6), attempted_at: at(6) }.refresh_due(now));
    }
}
