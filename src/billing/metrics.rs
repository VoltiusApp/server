//! Stripe-backed admin billing metrics, cached in-process and refreshed every
//! 5 minutes so the admin overview never blocks on Stripe.

use super::{stripe, stripe_secret_key};
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

const SUBSCRIPTION_PAGE_CAP: usize = 200;
const INVOICE_PAGE_CAP: usize = 20;

#[derive(Clone, Default)]
pub struct BillingCache {
    inner: Arc<RwLock<BillingCacheInner>>,
}

#[derive(Default)]
struct BillingCacheInner {
    metrics: Option<BillingMetrics>,
    refreshed_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    refreshing: bool,
}

#[derive(Clone, Serialize, Debug)]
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
}

#[derive(Clone, Serialize, Debug)]
pub struct BillingRecentOrder {
    pub id: String,
    pub email: Option<String>,
    pub status: String,
    pub total_cents: i64,
    pub currency: String,
    pub created_at: DateTime<Utc>,
    pub refunded: bool,
}

#[derive(Serialize)]
pub struct BillingSummaryResponse {
    pub metrics: Option<BillingMetrics>,
    pub refreshed_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub refreshing: bool,
}

impl BillingCache {
    pub async fn summary(&self) -> BillingSummaryResponse {
        let r = self.inner.read().await;
        BillingSummaryResponse {
            metrics: r.metrics.clone(),
            refreshed_at: r.refreshed_at,
            last_error: r.last_error.clone(),
            refreshing: r.refreshing,
        }
    }

    pub async fn refresh(&self, pool: &PgPool) -> Result<(), String> {
        {
            let mut w = self.inner.write().await;
            if w.refreshing {
                return Ok(());
            }
            if stripe_secret_key().is_none() {
                let msg = "STRIPE_SECRET_KEY not set".to_string();
                w.last_error = Some(msg.clone());
                return Err(msg);
            }
            w.refreshing = true;
        }

        let result = match compute_stripe_metrics().await {
            Ok((mut m, mut partial)) => {
                match app_trial_count(pool).await {
                    Ok(n) => m.on_trial_count = n,
                    Err(e) => partial.push(e),
                }
                Ok((m, partial))
            }
            Err(e) => Err(e),
        };

        let mut w = self.inner.write().await;
        w.refreshing = false;
        match result {
            Ok((m, partial)) => {
                info!(
                    mrr = m.mrr_cents,
                    paying = m.paying_count,
                    "billing metrics refreshed"
                );
                let partial = (!partial.is_empty()).then(|| partial.join("; "));
                if let Some(e) = &partial {
                    warn!(error = %e, "billing metrics partially refreshed");
                }
                w.metrics = Some(m);
                w.refreshed_at = Some(Utc::now());
                w.last_error = partial;
                Ok(())
            }
            Err(e) => {
                error!(error = %e, "billing metrics refresh failed");
                w.last_error = Some(e.clone());
                Err(e)
            }
        }
    }
}

pub fn spawn_refresher(cache: BillingCache, pool: PgPool) {
    tokio::spawn(async move {
        loop {
            let _ = cache.refresh(&pool).await;
            tokio::time::sleep(StdDuration::from_secs(300)).await;
        }
    });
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
        &[("status", "paid".into()), ("created[gte]", month_start)],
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
            }),
            refreshed_at: None,
            last_error: None,
            refreshing: false,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(
            keys(&v),
            ["last_error", "metrics", "refreshed_at", "refreshing"]
        );
        assert_eq!(
            keys(&v["metrics"]),
            [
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
}
