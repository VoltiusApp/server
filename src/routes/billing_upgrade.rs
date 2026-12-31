use axum::{extract::State, http::StatusCode, response::Response, Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::billing::{
    persist_for_user, price_id_for,
    stripe::{self, StripeError, UpgradeParams},
    LinkMode, PersistOutcome, Plan, SubscriptionState,
};
use crate::routes::billing::{
    fetch_billing_row, get_subscription, migration_pending_response, status_response,
    SubscriptionInfoResponse, MIN_SEATS, PER_SEAT_PLANS,
};
use crate::routes::teams::owner_seats_used;
use crate::routes::{coded_error, coded_error_with};
use crate::self_host;

const PREVIEW_VALIDITY_SECS: i64 = 600;
const MAX_SEATS: u32 = 1000;

#[derive(Deserialize)]
pub struct UpgradeRequest {
    pub plan: String,
    pub seats: Option<u32>,
    pub proration_date: Option<i64>,
}

#[derive(Serialize)]
pub struct CardInfo {
    pub brand: String,
    pub last4: String,
}

#[derive(Serialize)]
pub struct PreviewLine {
    pub description: String,
    pub amount: i64,
}

#[derive(Serialize)]
pub struct UpgradePreviewResponse {
    pub currency: String,
    pub amount_due: i64,
    pub subtotal: i64,
    pub tax: i64,
    pub credit: i64,
    pub lines: Vec<PreviewLine>,
    pub next_renewal_at: i64,
    pub next_renewal_amount: i64,
    pub interval: String,
    pub card: Option<CardInfo>,
    pub proration_date: i64,
}

struct Resolved {
    sub: Value,
    sub_id: String,
    item_id: String,
    price_id: String,
    price: Value,
    quantity: u32,
    from_tier: String,
    plan: Plan,
}

impl Resolved {
    fn params(&self, proration_date: i64) -> UpgradeParams<'_> {
        UpgradeParams {
            sub_id: &self.sub_id,
            item_id: &self.item_id,
            price_id: &self.price_id,
            quantity: self.quantity,
            proration_date,
        }
    }

    fn item(&self) -> &Value {
        &self.sub["items"]["data"][0]
    }
}

pub(crate) fn plan_rank(tier: &str) -> u8 {
    match tier {
        "pro" => 1,
        "teams" => 2,
        "business" => 3,
        _ => 0,
    }
}

pub(crate) fn stripe_error(e: StripeError) -> Response {
    status_response(e.into())
}

pub(crate) fn bad_gateway(what: &str) -> Response {
    error!(field = what, "Stripe billing response missing a field");
    status_response(StatusCode::BAD_GATEWAY)
}

fn invoice_url(sub: &Value) -> Value {
    sub["latest_invoice"]["hosted_invoice_url"]
        .as_str()
        .map_or_else(|| json!({}), |url| json!({ "invoice_url": url }))
}

/// 402 with the invoice to pay when Stripe holds the change back until it is paid.
#[allow(clippy::result_large_err)]
pub(crate) fn require_applied(updated: &Value) -> Result<(), Response> {
    if updated["pending_update"].is_null() {
        return Ok(());
    }
    Err(coded_error_with(
        StatusCode::PAYMENT_REQUIRED,
        "PAYMENT_REQUIRED",
        invoice_url(updated),
    ))
}

pub(crate) fn plan_managed() -> Response {
    coded_error(StatusCode::CONFLICT, "PLAN_MANAGED")
}

fn payment_pending(sub: &Value) -> Response {
    coded_error_with(StatusCode::CONFLICT, "PAYMENT_PENDING", invoice_url(sub))
}

fn no_subscription() -> Response {
    coded_error(StatusCode::NOT_FOUND, "NO_SUBSCRIPTION")
}

pub(crate) fn downgrade_scheduled() -> Response {
    coded_error(StatusCode::CONFLICT, "DOWNGRADE_SCHEDULED")
}

#[allow(clippy::result_large_err)]
pub(crate) fn check_seats(seats: u32, used: i64) -> Result<(), Response> {
    if !(MIN_SEATS..=MAX_SEATS).contains(&seats) {
        return Err(status_response(StatusCode::UNPROCESSABLE_ENTITY));
    }
    if i64::from(seats) < used {
        return Err(coded_error_with(
            StatusCode::UNPROCESSABLE_ENTITY,
            "SEATS_BELOW_MEMBERS",
            json!({ "used": used }),
        ));
    }
    Ok(())
}

/// The stored side of a plan change, checked before any Stripe call except a pending payment's invoice.
pub(crate) struct Eligible {
    pub(crate) sub_id: String,
    pub(crate) from_tier: String,
    pub(crate) scheduled: bool,
}

#[allow(clippy::result_large_err)]
pub(crate) async fn eligible(pool: &PgPool, user_id: Uuid) -> Result<Eligible, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let row = fetch_billing_row(pool, user_id)
        .await
        .map_err(status_response)?;
    if row.is_lemonsqueezy() {
        return Err(migration_pending_response());
    }
    let (from_tier, admin_override): (String, bool) =
        sqlx::query_as("SELECT subscription_tier, admin_override FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                error!(error = %e, user_id = %user_id, "Failed to fetch tier for a plan change");
                status_response(StatusCode::INTERNAL_SERVER_ERROR)
            })?;
    if admin_override {
        return Err(plan_managed());
    }
    let Some(sub_id) = row
        .subscription_id
        .filter(|_| row.provider.as_deref() == Some("stripe"))
    else {
        return Err(no_subscription());
    };
    match row.status.as_deref() {
        Some("active") => {}
        Some("incomplete" | "past_due" | "unpaid") => {
            return Err(match stripe::get_subscription_with_invoice(&sub_id).await {
                Ok(sub) => payment_pending(&sub),
                Err(e) => {
                    warn!(error = ?e, subscription_id = %sub_id, "Invoice URL unavailable for a pending payment");
                    coded_error(StatusCode::CONFLICT, "PAYMENT_PENDING")
                }
            });
        }
        Some("cancelled") => return Err(coded_error(StatusCode::CONFLICT, "RESUME_FIRST")),
        _ => return Err(no_subscription()),
    }
    Ok(Eligible {
        sub_id,
        from_tier,
        scheduled: row.scheduled,
    })
}

/// Refuses a trial, where Stripe charges nothing yet, and a subscription with an open payment.
#[allow(clippy::result_large_err)]
pub(crate) fn require_active(sub: &Value) -> Result<(), Response> {
    match sub["status"].as_str() {
        Some("active") => Ok(()),
        Some("trialing") => Err(coded_error(StatusCode::CONFLICT, "TRIAL_ACTIVE")),
        Some("incomplete" | "past_due" | "unpaid") => Err(payment_pending(sub)),
        _ => Err(no_subscription()),
    }
}

#[allow(clippy::result_large_err)]
pub(crate) async fn active_subscription(sub_id: &str) -> Result<Value, Response> {
    let sub = stripe::get_subscription_with_invoice(sub_id)
        .await
        .map_err(stripe_error)?;
    if !sub["pending_update"].is_null() {
        return Err(payment_pending(&sub));
    }
    require_active(&sub)?;
    if sub["cancel_at_period_end"].as_bool() == Some(true) {
        return Err(coded_error(StatusCode::CONFLICT, "RESUME_FIRST"));
    }
    Ok(sub)
}

/// `items.data[0].id` and whether it bills yearly.
#[allow(clippy::result_large_err)]
pub(crate) fn item_interval(sub: &Value) -> Result<(String, bool), Response> {
    let item = &sub["items"]["data"][0];
    let item_id = item["id"]
        .as_str()
        .ok_or_else(|| bad_gateway("items.data[0].id"))?
        .to_string();
    let yearly = match item["price"]["recurring"]["interval"].as_str() {
        Some("year") => true,
        Some("month") => false,
        _ => return Err(bad_gateway("items.data[0].price.recurring.interval")),
    };
    Ok((item_id, yearly))
}

/// The configured price of `plan` for the interval, in the subscription's currency.
#[allow(clippy::result_large_err)]
pub(crate) async fn target_price(
    plan: Plan,
    yearly: bool,
    sub: &Value,
) -> Result<(String, Value), Response> {
    let price_id = price_id_for(plan, yearly)
        .ok_or_else(|| status_response(StatusCode::SERVICE_UNAVAILABLE))?;
    let price = stripe::get_price(&price_id).await.map_err(stripe_error)?;
    let currency = price["currency"].as_str();
    if currency.is_none() || currency != sub["currency"].as_str() {
        return Err(coded_error(StatusCode::CONFLICT, "UNSUPPORTED_CURRENCY"));
    }
    Ok((price_id, price))
}

#[allow(clippy::result_large_err)]
async fn resolve(
    pool: &PgPool,
    user_id: Uuid,
    body: &UpgradeRequest,
) -> Result<Resolved, Response> {
    let Eligible {
        sub_id,
        from_tier,
        scheduled,
    } = eligible(pool, user_id).await?;
    if scheduled {
        return Err(downgrade_scheduled());
    }

    let plan = Plan::parse(&body.plan).ok_or_else(|| status_response(StatusCode::BAD_REQUEST))?;
    if !plan.per_seat() || plan_rank(plan.as_tier()) <= plan_rank(&from_tier) {
        return Err(coded_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "NOT_AN_UPGRADE",
        ));
    }
    let used = owner_seats_used(pool, user_id)
        .await
        .map_err(status_response)?;
    if let Some(seats) = body.seats {
        check_seats(seats, used)?;
    }

    let sub = active_subscription(&sub_id).await?;
    let (item_id, yearly) = item_interval(&sub)?;
    let item = &sub["items"]["data"][0];
    let quantity = match body.seats {
        Some(seats) => seats,
        None => {
            let current = item["quantity"]
                .as_u64()
                .and_then(|q| u32::try_from(q).ok())
                .filter(|_| PER_SEAT_PLANS.contains(&from_tier.as_str()));
            let seats = current.unwrap_or(MIN_SEATS);
            check_seats(seats, used)?;
            seats
        }
    };

    let (price_id, price) = target_price(plan, yearly, &sub).await?;

    Ok(Resolved {
        sub,
        sub_id,
        item_id,
        price_id,
        price,
        quantity,
        from_tier,
        plan,
    })
}

fn tax_of(invoice: &Value) -> i64 {
    invoice["total_taxes"].as_array().map_or(0, |taxes| {
        taxes.iter().filter_map(|t| t["amount"].as_i64()).sum()
    })
}

fn credit_of(lines: &[Value]) -> i64 {
    lines
        .iter()
        .filter(|l| l["parent"]["subscription_item_details"]["proration"].as_bool() == Some(true))
        .filter_map(|l| l["amount"].as_i64())
        .filter(|a| *a < 0)
        .sum::<i64>()
        .abs()
}

#[allow(clippy::result_large_err)]
pub async fn preview_upgrade(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Json(body): Json<UpgradeRequest>,
) -> Result<Json<UpgradePreviewResponse>, Response> {
    let r = resolve(&pool, auth.0, &body).await?;
    let proration_date = Utc::now().timestamp();
    let invoice = stripe::preview_upgrade(&r.params(proration_date))
        .await
        .map_err(stripe_error)?;
    let card = stripe::card_on_file(&r.sub).await.map_err(stripe_error)?;

    let lines = invoice["lines"]["data"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let unit_amount = r.price["unit_amount"]
        .as_i64()
        .ok_or_else(|| bad_gateway("price.unit_amount"))?;
    let item = r.item();
    Ok(Json(UpgradePreviewResponse {
        currency: invoice["currency"]
            .as_str()
            .ok_or_else(|| bad_gateway("currency"))?
            .to_string(),
        amount_due: invoice["amount_due"]
            .as_i64()
            .ok_or_else(|| bad_gateway("amount_due"))?,
        subtotal: invoice["subtotal"]
            .as_i64()
            .ok_or_else(|| bad_gateway("subtotal"))?,
        tax: tax_of(&invoice),
        credit: credit_of(lines),
        lines: lines
            .iter()
            .map(|l| PreviewLine {
                description: l["description"].as_str().unwrap_or_default().to_string(),
                amount: l["amount"].as_i64().unwrap_or_default(),
            })
            .collect(),
        next_renewal_at: item["current_period_end"]
            .as_i64()
            .ok_or_else(|| bad_gateway("items.data[0].current_period_end"))?,
        next_renewal_amount: unit_amount * i64::from(r.quantity),
        interval: item["price"]["recurring"]["interval"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        card: card.map(|c| CardInfo {
            brand: c.brand,
            last4: c.last4,
        }),
        proration_date,
    }))
}

#[allow(clippy::result_large_err)]
pub async fn apply_upgrade(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Json(body): Json<UpgradeRequest>,
) -> Result<Json<SubscriptionInfoResponse>, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let proration_date = body
        .proration_date
        .ok_or_else(|| status_response(StatusCode::BAD_REQUEST))?;
    let now = Utc::now().timestamp();
    if proration_date > now || now - proration_date > PREVIEW_VALIDITY_SECS {
        return Err(coded_error(StatusCode::CONFLICT, "PREVIEW_EXPIRED"));
    }
    let r = resolve(&pool, auth.0, &body).await?;
    if let Some(schedule) = stripe::schedule_id(&r.sub) {
        stripe::release_schedule(schedule)
            .await
            .map_err(stripe_error)?;
        warn!(user_id = %auth.0, subscription_id = %r.sub_id, schedule_id = schedule, "Schedule unknown to the database released before an upgrade");
    }
    let updated = stripe::apply_upgrade(&r.params(proration_date))
        .await
        .map_err(stripe_error)?;
    if let Err(refused) = require_applied(&updated) {
        warn!(user_id = %auth.0, subscription_id = %r.sub_id, "Upgrade payment not completed: tier unchanged");
        return Err(refused);
    }
    let state = stripe::parse_subscription(&updated).ok_or_else(|| bad_gateway("subscription"))?;
    match record_upgrade(&pool, auth.0, &r, &state, proration_date).await {
        Ok(true) => {}
        Ok(false) => {
            error!(user_id = %auth.0, subscription_id = %r.sub_id, "Upgrade paid in Stripe but not applied (not current or admin_override): check by hand");
            return Err(status_response(StatusCode::INTERNAL_SERVER_ERROR));
        }
        Err(e) => {
            error!(error = %e, user_id = %auth.0, subscription_id = %r.sub_id, "Upgrade paid in Stripe but not stored: the webhook will converge");
            return Err(status_response(StatusCode::INTERNAL_SERVER_ERROR));
        }
    }
    get_subscription(State(pool), Extension(auth))
        .await
        .map_err(status_response)
}

/// `Ok(false)` when the row was not updated: Stripe charged, nothing stored.
async fn record_upgrade(
    pool: &PgPool,
    user_id: Uuid,
    r: &Resolved,
    state: &SubscriptionState,
    proration_date: i64,
) -> sqlx::Result<bool> {
    let seats = i32::try_from(r.quantity).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    let mut tx = pool.begin().await?;
    let PersistOutcome::Updated(uid) =
        persist_for_user(&mut *tx, user_id, state, LinkMode::CurrentOnly).await?
    else {
        return Ok(false);
    };
    sqlx::query("UPDATE users SET seat_count = $1 WHERE id = $2 AND admin_override = FALSE")
        .bind(seats)
        .bind(uid)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO admin_audit_log (admin_email, target_id, action, detail)
         VALUES ('system', $1, 'billing_upgraded', $2)",
    )
    .bind(uid)
    .bind(json!({
        "provider": "stripe",
        "subscription_id": r.sub_id,
        "from_tier": r.from_tier,
        "to_tier": r.plan.as_tier(),
        "price_id": r.price_id,
        "seats": r.quantity,
        "proration_date": proration_date,
    }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    info!(user_id = %uid, subscription_id = %r.sub_id, to_tier = r.plan.as_tier(), "Subscription upgraded");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::stripe::tests::{
        form, has, mock_routes, mock_routes_with_status, Captured,
    };
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_team, seed_user, BillingMode};
    use axum::body::to_bytes;

    const VARS: [(&str, &str); 6] = [
        ("BILLING_PRICE_TEAMS_MONTHLY", "price_tm"),
        ("BILLING_PRICE_BUSINESS_MONTHLY", "price_bm"),
        ("BILLING_PRICE_TEAMS_YEARLY", "price_ty"),
        ("BILLING_PRODUCT_PRO", "prod_pro"),
        ("BILLING_PRODUCT_TEAMS", "prod_teams"),
        ("BILLING_PRODUCT_BUSINESS", "prod_business"),
    ];

    struct Env(#[allow(dead_code)] BillingMode);

    impl Drop for Env {
        fn drop(&mut self) {
            for (k, _) in VARS {
                std::env::remove_var(k);
            }
            std::env::remove_var("STRIPE_API_BASE");
        }
    }

    fn env(base: &str) -> Env {
        let billing = BillingMode::hosted();
        for (k, v) in VARS {
            std::env::set_var(k, v);
        }
        std::env::set_var("STRIPE_API_BASE", base);
        Env(billing)
    }

    fn sub(status: &str, interval: &str, price: &str, product: &str, quantity: u32) -> Value {
        json!({"id": "sub_1", "customer": "cus_1", "status": status, "currency": "usd",
            "cancel_at_period_end": false, "cancel_at": null, "ended_at": null,
            "default_payment_method": "pm_1", "pending_update": null,
            "latest_invoice": {"id": "in_1", "status": "paid", "hosted_invoice_url": "https://inv"},
            "items": {"data": [{"id": "si_1", "quantity": quantity, "current_period_end": 1_828_483_200,
                "price": {"id": price, "product": product, "currency": "usd",
                    "recurring": {"interval": interval}}}]}})
    }

    fn pro_monthly() -> Value {
        sub("active", "month", "price_pm", "prod_pro", 1)
    }

    fn with_pending_update(mut v: Value) -> Value {
        v["pending_update"] = json!({"expires_at": 1_796_643_071,
            "subscription_items": [{"price": {"id": "price_tm"}, "quantity": 3}]});
        v["latest_invoice"] =
            json!({"id": "in_2", "status": "open", "hosted_invoice_url": "https://inv-open"});
        v
    }

    const PRICE: &str = r#"{"id":"price_x","currency":"usd","unit_amount":18000}"#;
    const PM: &str = r#"{"id":"pm_1","card":{"brand":"visa","last4":"4242"}}"#;

    fn preview_invoice() -> String {
        let line = |description: &str, amount: i64| {
            json!({"description": description, "amount": amount,
                "parent": {"type": "subscription_item_details",
                    "subscription_item_details": {"proration": true}}})
        };
        json!({"object": "invoice", "currency": "usd", "amount_due": 41827,
            "subtotal": 34856, "total": 41827, "tax": null,
            "total_taxes": [{"amount": 6971, "tax_behavior": "exclusive"}],
            "lines": {"data": [line("Temps non utilisé sur Pro", -6421),
                line("Temps restant sur 3 × Teams", 41277)]}})
        .to_string()
    }

    async fn stripe_mock(current: Value, updated: Option<Value>) -> (String, Captured) {
        let updated = updated.unwrap_or_else(|| current.clone());
        mock_routes(vec![
            (
                "/v1/subscriptions/sub_1?expand%5B%5D=latest_invoice".into(),
                current.to_string(),
            ),
            ("/v1/subscriptions/sub_1".into(), updated.to_string()),
            ("/v1/prices/price_tm".into(), PRICE.into()),
            ("/v1/prices/price_bm".into(), PRICE.into()),
            ("/v1/prices/price_ty".into(), PRICE.into()),
            ("/v1/invoices/create_preview".into(), preview_invoice()),
            ("/v1/payment_methods/pm_1".into(), PM.into()),
        ])
        .await
    }

    async fn user_with(pool: &PgPool, provider: &str, status: &str, tier: &str) -> Uuid {
        let user = seed_user(pool).await;
        sqlx::query(
            "UPDATE users SET billing_provider = $2, billing_subscription_id = 'sub_1',
                billing_customer_id = 'cus_1', billing_subscription_status = $3,
                subscription_tier = $4 WHERE id = $1",
        )
        .bind(user)
        .bind(provider)
        .bind(status)
        .bind(tier)
        .execute(pool)
        .await
        .unwrap();
        user
    }

    fn body(plan: &str, seats: Option<u32>, proration_date: Option<i64>) -> Json<UpgradeRequest> {
        Json(UpgradeRequest {
            plan: plan.to_string(),
            seats,
            proration_date,
        })
    }

    #[allow(clippy::result_large_err)]
    async fn preview(
        pool: &PgPool,
        user: Uuid,
        plan: &str,
        seats: Option<u32>,
    ) -> Result<Json<UpgradePreviewResponse>, Response> {
        preview_upgrade(
            State(pool.clone()),
            Extension(AuthUser(user)),
            body(plan, seats, None),
        )
        .await
    }

    #[allow(clippy::result_large_err)]
    async fn apply(
        pool: &PgPool,
        user: Uuid,
        plan: &str,
        seats: Option<u32>,
        proration_date: Option<i64>,
    ) -> Result<Json<SubscriptionInfoResponse>, Response> {
        apply_upgrade(
            State(pool.clone()),
            Extension(AuthUser(user)),
            body(plan, seats, proration_date),
        )
        .await
    }

    async fn parts(res: Response) -> (StatusCode, Value) {
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn requests(cap: &Captured) -> Vec<String> {
        cap.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }

    fn sent_form(cap: &Captured, request: &str) -> Vec<(String, String)> {
        let c = cap.lock().unwrap();
        let hit = c.iter().find(|r| r.0 == request).expect(request);
        form(&hit.2)
    }

    async fn tier_and_seats(pool: &PgPool, user: Uuid) -> (String, Option<i32>) {
        sqlx::query_as("SELECT subscription_tier, seat_count FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    #[tokio::test]
    async fn preview_ls_row_is_migration_pending() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "lemonsqueezy", "active", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "BILLING_MIGRATION_PENDING"}));
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_without_subscription_is_404() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let none = seed_user(&pool).await;
        let expired = user_with(&pool, "stripe", "expired", "pro").await;
        for user in [none, expired] {
            let (status, json) = parts(
                preview(&pool, user, "teams", Some(3))
                    .await
                    .err()
                    .expect("refused"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(json, json!({"error": "NO_SUBSCRIPTION"}));
        }
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_incomplete_returns_invoice_url() {
        let pool = test_pool_or_skip!();
        let (base, cap) =
            stripe_mock(sub("incomplete", "month", "price_pm", "prod_pro", 1), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "incomplete", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            json,
            json!({"error": "PAYMENT_PENDING", "invoice_url": "https://inv"})
        );
        assert_eq!(
            requests(&cap),
            ["GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice"]
        );
    }

    #[tokio::test]
    async fn preview_with_pending_update_is_payment_pending() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(with_pending_update(pro_monthly()), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            json,
            json!({"error": "PAYMENT_PENDING", "invoice_url": "https://inv-open"})
        );
        assert!(!requests(&cap).iter().any(|r| r.contains("create_preview")));
    }

    #[tokio::test]
    async fn preview_cancelled_is_resume_first() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "cancelled", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "RESUME_FIRST"}));
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_same_or_lower_plan_is_not_an_upgrade() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "teams").await;
        for plan in ["teams", "pro"] {
            let (status, json) = parts(
                preview(&pool, user, plan, Some(3))
                    .await
                    .err()
                    .expect("refused"),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{plan}");
            assert_eq!(json, json!({"error": "NOT_AN_UPGRADE"}), "{plan}");
        }
        let res = preview(&pool, user, "enterprise", Some(3)).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_REQUEST
        );
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_admin_override_is_plan_managed() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        sqlx::query("UPDATE users SET admin_override = TRUE WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "PLAN_MANAGED"}));
        let (status, json) = parts(
            apply(&pool, user, "teams", Some(3), Some(now()))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "PLAN_MANAGED"}));
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn upgrade_while_downgrade_scheduled_is_409() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "teams").await;
        sqlx::query(
            "UPDATE users SET billing_scheduled_tier = 'pro',
                billing_scheduled_at = to_timestamp(1828483200) WHERE id = $1",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        let (status, json) = parts(
            preview(&pool, user, "business", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "DOWNGRADE_SCHEDULED"}));
        let (status, json) = parts(
            apply(&pool, user, "business", Some(3), Some(now()))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "DOWNGRADE_SCHEDULED"}));
        assert!(requests(&cap).is_empty());
    }

    async fn scheduled_in_stripe_only() -> (String, Captured) {
        let mut current = pro_monthly();
        current["schedule"] = json!("sub_sched_x");
        let updated = sub("active", "month", "price_tm", "prod_teams", 3);
        mock_routes(vec![
            (
                "/v1/subscriptions/sub_1?expand%5B%5D=latest_invoice".into(),
                current.to_string(),
            ),
            ("/v1/subscriptions/sub_1".into(), updated.to_string()),
            (
                "/v1/subscription_schedules/sub_sched_x/release".into(),
                r#"{"id":"sub_sched_x","status":"released"}"#.into(),
            ),
            ("/v1/prices/price_tm".into(), PRICE.into()),
            ("/v1/invoices/create_preview".into(), preview_invoice()),
            ("/v1/payment_methods/pm_1".into(), PM.into()),
        ])
        .await
    }

    #[tokio::test]
    async fn apply_releases_a_schedule_only_stripe_knows_first() {
        let pool = test_pool_or_skip!();
        let (base, cap) = scheduled_in_stripe_only().await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;

        let p = preview(&pool, user, "teams", Some(3))
            .await
            .expect("preview")
            .0;
        assert!(!requests(&cap).iter().any(|r| r.ends_with("/release")));

        let info = apply(&pool, user, "teams", Some(3), Some(p.proration_date))
            .await
            .expect("upgraded")
            .0;
        assert_eq!(info.tier, "teams");
        let reqs = requests(&cap);
        let release = reqs
            .iter()
            .position(|r| r == "POST /v1/subscription_schedules/sub_sched_x/release")
            .expect("released");
        let update = reqs
            .iter()
            .position(|r| r == "POST /v1/subscriptions/sub_1")
            .expect("updated");
        assert!(release < update);
    }

    #[tokio::test]
    async fn preview_incomplete_with_stripe_down_is_payment_pending_without_url() {
        let pool = test_pool_or_skip!();
        let (base, cap) = mock_routes_with_status(vec![(
            "/v1/subscriptions/sub_1".into(),
            500,
            r#"{"error":{}}"#.into(),
        )])
        .await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "past_due", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "PAYMENT_PENDING"}));
        assert_eq!(requests(&cap).len(), 1);
    }

    #[tokio::test]
    async fn preview_seats_over_cap_is_422() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let res = preview(&pool, user, "teams", Some(1001)).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(requests(&cap).is_empty());

        let (base, cap) =
            stripe_mock(sub("active", "month", "price_tm", "prod_teams", 1001), None).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let teams = user_with(&pool, "stripe", "active", "teams").await;
        let res = preview(&pool, teams, "business", None).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(!requests(&cap).iter().any(|r| r.contains("create_preview")));
    }

    #[tokio::test]
    async fn apply_not_stored_is_500() {
        let pool = test_pool_or_skip!();
        let mut other = sub("active", "month", "price_tm", "prod_teams", 3);
        other["id"] = json!("sub_other");
        let (base, _cap) = stripe_mock(pro_monthly(), Some(other)).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let res = apply(&pool, user, "teams", Some(3), Some(now())).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(tier_and_seats(&pool, user).await, ("pro".into(), None));
    }

    #[tokio::test]
    async fn preview_teams_two_seats_is_422() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(2))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json, Value::Null);
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_seats_below_members_is_422_with_used() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let team = seed_team(&pool, user).await;
        for _ in 0..5 {
            let member = seed_user(&pool).await;
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team)
                .bind(member)
                .execute(&pool)
                .await
                .unwrap();
        }
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(4))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json, json!({"error": "SEATS_BELOW_MEMBERS", "used": 5}));
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn preview_trialing_is_trial_active() {
        let pool = test_pool_or_skip!();
        let (base, cap) =
            stripe_mock(sub("trialing", "month", "price_pm", "prod_pro", 1), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "TRIAL_ACTIVE"}));
        assert!(!requests(&cap).iter().any(|r| r.contains("create_preview")));
    }

    #[tokio::test]
    async fn preview_currency_mismatch_is_409() {
        let pool = test_pool_or_skip!();
        let mut eur = pro_monthly();
        eur["currency"] = json!("eur");
        let (base, cap) = stripe_mock(eur, None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let (status, json) = parts(
            preview(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "UNSUPPORTED_CURRENCY"}));
        assert!(!requests(&cap).iter().any(|r| r.contains("create_preview")));
    }

    #[tokio::test]
    async fn preview_pro_yearly_to_teams_uses_yearly_price_and_maps_amounts() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("active", "year", "price_py", "prod_pro", 1), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let before = now();
        let p = preview(&pool, user, "teams", Some(3))
            .await
            .expect("preview")
            .0;
        assert!(p.proration_date >= before && p.proration_date <= now());
        let f = sent_form(&cap, "POST /v1/invoices/create_preview");
        let pd = p.proration_date.to_string();
        for (k, v) in [
            ("subscription", "sub_1"),
            ("subscription_details[items][0][id]", "si_1"),
            ("subscription_details[items][0][price]", "price_ty"),
            ("subscription_details[items][0][quantity]", "3"),
            ("subscription_details[proration_date]", pd.as_str()),
            ("subscription_details[proration_behavior]", "always_invoice"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v}");
        }
        assert_eq!(p.currency, "usd");
        assert_eq!(p.amount_due, 41827);
        assert_eq!(p.subtotal, 34856);
        assert_eq!(p.tax, 6971);
        assert_eq!(p.credit, 6421);
        assert_eq!(p.interval, "year");
        assert_eq!(p.next_renewal_at, 1_828_483_200);
        assert_eq!(p.next_renewal_amount, 54000);
        let card = p.card.expect("card");
        assert_eq!((card.brand.as_str(), card.last4.as_str()), ("visa", "4242"));
        assert_eq!(p.lines.len(), 2);
        assert_eq!(p.lines[1].amount, 41277);
        assert!(!requests(&cap)
            .iter()
            .any(|r| r == "POST /v1/subscriptions/sub_1"));
    }

    #[tokio::test]
    async fn apply_rejects_stale_proration_date() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(pro_monthly(), None).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        for pd in [now() - 601, now() + 60] {
            let (status, json) = parts(
                apply(&pool, user, "teams", Some(3), Some(pd))
                    .await
                    .err()
                    .expect("refused"),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(json, json!({"error": "PREVIEW_EXPIRED"}));
        }
        let missing = apply(&pool, user, "teams", Some(3), None).await;
        assert_eq!(
            missing.err().expect("refused").status(),
            StatusCode::BAD_REQUEST
        );
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn apply_success_persists_tier_and_seats() {
        let pool = test_pool_or_skip!();
        let updated = sub("active", "month", "price_tm", "prod_teams", 3);
        let (base, cap) = stripe_mock(pro_monthly(), Some(updated)).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let pd = now() - 30;
        let info = apply(&pool, user, "teams", Some(3), Some(pd))
            .await
            .expect("upgraded")
            .0;
        assert_eq!(info.tier, "teams");
        assert_eq!(info.seats, Some(3));
        assert_eq!(tier_and_seats(&pool, user).await, ("teams".into(), Some(3)));
        let f = sent_form(&cap, "POST /v1/subscriptions/sub_1");
        let pd = pd.to_string();
        for (k, v) in [
            ("items[0][id]", "si_1"),
            ("items[0][price]", "price_tm"),
            ("items[0][quantity]", "3"),
            ("proration_date", pd.as_str()),
            ("payment_behavior", "pending_if_incomplete"),
            ("proration_behavior", "always_invoice"),
        ] {
            assert!(has(&f, k, v), "missing {k}={v}");
        }
        let detail: Value = sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'billing_upgraded'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(detail["from_tier"], "pro");
        assert_eq!(detail["to_tier"], "teams");
        assert_eq!(detail["seats"], 3);
    }

    #[tokio::test]
    async fn upgrade_pending_update_keeps_tier() {
        let pool = test_pool_or_skip!();
        let updated = with_pending_update(pro_monthly());
        let (base, _cap) = stripe_mock(pro_monthly(), Some(updated)).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let (status, json) = parts(
            apply(&pool, user, "teams", Some(3), Some(now()))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            json,
            json!({"error": "PAYMENT_REQUIRED", "invoice_url": "https://inv-open"})
        );
        assert_eq!(tier_and_seats(&pool, user).await, ("pro".into(), None));
        let audits: i64 =
            sqlx::query_scalar("SELECT count(*) FROM admin_audit_log WHERE target_id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audits, 0);
    }

    #[tokio::test]
    async fn upgrade_migrated_sub_uses_configured_price() {
        let pool = test_pool_or_skip!();
        let current = sub("active", "month", "price_ls_copy", "prod_pro", 1);
        let updated = sub("active", "month", "price_tm", "prod_teams", 3);
        let (base, cap) = stripe_mock(current, Some(updated)).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "pro").await;
        let info = apply(&pool, user, "teams", Some(3), Some(now()))
            .await
            .expect("upgraded")
            .0;
        assert_eq!(info.tier, "teams");
        let f = sent_form(&cap, "POST /v1/subscriptions/sub_1");
        assert!(has(&f, "items[0][price]", "price_tm"));
    }

    #[tokio::test]
    async fn teams_to_business_defaults_to_current_quantity() {
        let pool = test_pool_or_skip!();
        let current = sub("active", "month", "price_tm", "prod_teams", 7);
        let updated = sub("active", "month", "price_bm", "prod_business", 7);
        let (base, cap) = stripe_mock(current, Some(updated)).await;
        let _env = env(&base);
        let user = user_with(&pool, "stripe", "active", "teams").await;
        let info = apply(&pool, user, "business", None, Some(now()))
            .await
            .expect("upgraded")
            .0;
        assert_eq!(info.tier, "business");
        let f = sent_form(&cap, "POST /v1/subscriptions/sub_1");
        assert!(has(&f, "items[0][price]", "price_bm"));
        assert!(has(&f, "items[0][quantity]", "7"));
        assert_eq!(
            tier_and_seats(&pool, user).await,
            ("business".into(), Some(7))
        );
    }
}
