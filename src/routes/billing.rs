use crate::settings::{self, Setting};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::billing::{
    end_subscription, lock_subscription, persist_for_user, price_id_for,
    stripe::{self, CheckoutParams, StripeError},
    LinkMode, Plan,
};
use crate::routes::billing_upgrade::{
    bad_gateway, check_seats, plan_managed, require_active, require_applied,
};
use crate::routes::{coded_error, email_not_verified_response};
use crate::self_host;

#[derive(Serialize)]
pub struct SubscriptionInfoResponse {
    pub tier: String,
    pub status: Option<String>,
    pub cancelled: bool,
    pub renews_at: Option<i64>,
    pub ends_at: Option<i64>,
    /// Seats purchased. What the buy-seats UI prices; NOT what invites enforce.
    /// `None` on a team tier means no seat count is set, so seats are unlimited.
    pub seats: Option<i32>,
    /// The cap invites actually enforce (`teams::owner_seat_cap`): an active
    /// trial clamps it to 10 however many seats were purchased, and a scheduled
    /// downgrade to fewer seats lowers it right away. `None` means uncapped, so
    /// a client pre-check must not block. Kept alongside raw `seats` so the UI
    /// can explain the gap.
    pub effective_seats: Option<i64>,
    pub used_seats: Option<i64>,
    pub trial_ends_at: Option<i64>,
    /// Legacy name kept for installed app versions; same meaning as `has_paid_subscription`.
    pub has_ls_subscription: bool,
    pub has_paid_subscription: bool,
    pub billing_provider: Option<String>,
    pub scheduled_change: Option<ScheduledChange>,
    /// `month` or `year` of the paid subscription, when known.
    pub interval: Option<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct ScheduledChange {
    pub plan: String,
    pub seats: Option<i32>,
    pub effective_at: i64,
}

#[derive(Serialize)]
pub struct PortalResponse {
    pub portal_url: String,
}

#[derive(Deserialize)]
pub struct UpdateSeatsRequest {
    pub seats: u32,
    /// Only matters for a decrease: added seats are always invoiced and paid first.
    #[serde(default)]
    pub invoice_immediately: Option<bool>,
}

#[derive(Deserialize)]
pub struct CheckoutRequest {
    pub plan: String, // "pro" | "teams" | "business"
    pub seats: Option<u32>,
    pub interval: Option<String>, // "monthly" | "yearly", defaults to "monthly"
    // The portal sends `billing_period: "annual"`; only `interval` was ever read,
    // so every annual checkout silently resolved the monthly price.
    #[serde(default)]
    pub billing_period: Option<String>,
}

impl CheckoutRequest {
    fn wants_yearly(&self) -> bool {
        let raw = self
            .interval
            .as_deref()
            .or(self.billing_period.as_deref())
            .unwrap_or("monthly");
        matches!(raw, "yearly" | "annual" | "annually" | "year")
    }
}

/// Plans billed per seat, and the seat floor they share.
pub(crate) const PER_SEAT_PLANS: [&str; 2] = ["teams", "business"];
pub(crate) const MIN_SEATS: u32 = 3;
const DEFAULT_RETURN_URL: &str = "https://app.voltius.app/account";
const LIVE_STATUSES: [&str; 6] = [
    "active",
    "trialing",
    "past_due",
    "unpaid",
    "incomplete",
    "cancelled",
];

#[derive(Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
}

pub(crate) fn status_response(status: StatusCode) -> Response {
    status.into_response()
}

pub(crate) fn migration_pending_response() -> Response {
    coded_error(StatusCode::CONFLICT, "BILLING_MIGRATION_PENDING")
}

fn return_url() -> String {
    settings::get(Setting::BillingReturnUrl)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_RETURN_URL.to_string())
}

pub(crate) struct BillingRow {
    pub(crate) provider: Option<String>,
    customer_id: Option<String>,
    pub(crate) subscription_id: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) scheduled: bool,
    admin_override: bool,
}

impl BillingRow {
    pub(crate) fn is_lemonsqueezy(&self) -> bool {
        self.provider.as_deref() == Some("lemonsqueezy")
    }

    fn has_live_subscription(&self) -> bool {
        self.subscription_id.is_some()
            && self
                .status
                .as_deref()
                .is_some_and(|s| LIVE_STATUSES.contains(&s))
    }
}

pub(crate) async fn fetch_billing_row(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<BillingRow, StatusCode> {
    let row = sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            bool,
            bool,
        ),
    >(
        "SELECT billing_provider, billing_customer_id, billing_subscription_id,
                billing_subscription_status, billing_scheduled_tier IS NOT NULL,
                admin_override
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %user_id, "Failed to fetch billing row");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(BillingRow {
        provider: row.0,
        customer_id: row.1,
        subscription_id: row.2,
        status: row.3,
        scheduled: row.4,
        admin_override: row.5,
    })
}

/// The caller's Stripe subscription id, read from the database only. Rows still
/// on the legacy provider answer `BILLING_MIGRATION_PENDING` before any Stripe call.
#[allow(clippy::result_large_err)]
async fn stripe_subscription_id(pool: &PgPool, user_id: Uuid) -> Result<String, Response> {
    let row = fetch_billing_row(pool, user_id)
        .await
        .map_err(status_response)?;
    if row.is_lemonsqueezy() {
        return Err(migration_pending_response());
    }
    row.subscription_id
        .ok_or_else(|| status_response(StatusCode::NOT_FOUND))
}

/// Releases the subscription's schedule, if any: a cancel must not leave a plan change behind.
async fn release_attached_schedule(subscription_id: &str) -> Result<(), StatusCode> {
    let sub = stripe::get_subscription(subscription_id)
        .await
        .map_err(StatusCode::from)?;
    if let Some(schedule) = stripe::schedule_id(&sub) {
        stripe::release_schedule(schedule)
            .await
            .map_err(StatusCode::from)?;
        info!(
            subscription_id,
            schedule_id = schedule,
            "Scheduled plan change released before cancelling"
        );
    }
    Ok(())
}

pub(crate) async fn clear_scheduled_change<'e>(
    exec: impl sqlx::PgExecutor<'e>,
    user_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE users SET billing_scheduled_tier = NULL, billing_scheduled_seats = NULL,
            billing_scheduled_at = NULL WHERE id = $1",
    )
    .bind(user_id)
    .execute(exec)
    .await
    .map(|_| ())
}

/// Stop a subscription from renewing: it runs to the end of the paid period.
/// Account deletion calls this so a deleted account is never billed again.
pub(crate) async fn stop_renewal(subscription_id: &str) -> Result<(), StatusCode> {
    release_attached_schedule(subscription_id).await?;
    stripe::set_cancel_at_period_end(subscription_id, true)
        .await
        .map(|_| ())
        .map_err(StatusCode::from)
}

async fn set_renewal(
    pool: &PgPool,
    user_id: Uuid,
    subscription_id: &str,
    cancel: bool,
) -> Result<(), StatusCode> {
    if cancel {
        release_attached_schedule(subscription_id).await?;
    }
    let body = stripe::set_cancel_at_period_end(subscription_id, cancel)
        .await
        .map_err(StatusCode::from)?;
    let state = stripe::parse_subscription(&body).ok_or_else(|| {
        error!(subscription_id, "Stripe response missing subscription data");
        StatusCode::BAD_GATEWAY
    })?;
    persist_for_user(pool, user_id, &state, LinkMode::CurrentOnly)
        .await
        .map_err(|e| {
            error!(error = %e, user_id = %user_id, "Failed to persist subscription state");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if cancel {
        clear_scheduled_change(pool, user_id).await.map_err(|e| {
            error!(error = %e, user_id = %user_id, "Failed to clear the scheduled plan change");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }
    Ok(())
}

async fn require_per_seat_plan(pool: &PgPool, user_id: Uuid) -> Result<(), StatusCode> {
    let tier = crate::entitlement::effective_tier_for_user(pool, user_id).await;
    if PER_SEAT_PLANS.contains(&tier.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::PAYMENT_REQUIRED)
    }
}

enum Pending {
    PayInvoice(String),
    Live,
    Expired,
}

/// A live row normally blocks checkout. A Stripe first payment still pending sends
/// the user to its hosted invoice instead; the subscription is never cancelled
/// (a SEPA debit may be in flight), and when unsure the answer stays `Live`.
#[allow(clippy::result_large_err)]
async fn pending_first_payment(
    pool: &PgPool,
    user_id: Uuid,
    row: &BillingRow,
) -> Result<Pending, Response> {
    let (Some("stripe"), Some("incomplete"), Some(sub_id)) = (
        row.provider.as_deref(),
        row.status.as_deref(),
        row.subscription_id.as_deref(),
    ) else {
        return Ok(Pending::Live);
    };
    let db_err = |e: sqlx::Error| {
        error!(error = %e, user_id = %user_id, "Failed to re-sync pending subscription");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let mut lock = lock_subscription(pool, sub_id).await.map_err(db_err)?;
    let v = stripe::get_subscription_with_invoice(sub_id)
        .await
        .map_err(|e| status_response(e.into()))?;
    if v["status"].as_str() == Some("incomplete") {
        return Ok(v["latest_invoice"]["hosted_invoice_url"]
            .as_str()
            .map_or(Pending::Live, |u| Pending::PayInvoice(u.to_string())));
    }
    let state = stripe::parse_subscription(&v).ok_or_else(|| {
        error!(
            subscription_id = sub_id,
            "Stripe response missing subscription data"
        );
        status_response(StatusCode::BAD_GATEWAY)
    })?;
    if state.status == "expired" {
        end_subscription(lock.conn(), sub_id, "subscription_expired")
            .await
            .map_err(db_err)?;
        lock.commit().await.map_err(db_err)?;
        let row = fetch_billing_row(pool, user_id)
            .await
            .map_err(status_response)?;
        return Ok(if row.has_live_subscription() {
            Pending::Live
        } else {
            Pending::Expired
        });
    }
    persist_for_user(lock.conn(), user_id, &state, LinkMode::CurrentOnly)
        .await
        .map_err(db_err)?;
    lock.commit().await.map_err(db_err)?;
    Ok(Pending::Live)
}

/// Closes the checkout the user opened before, so only one can be paid. A paid one
/// whose webhook has not arrived yet refuses the new checkout.
#[allow(clippy::result_large_err)]
async fn close_previous_checkout(session_id: &str) -> Result<(), Response> {
    let failed = |e: StripeError| status_response(e.into());
    match stripe::expire_checkout_session(session_id).await {
        Ok(()) | Err(StripeError::Http(404)) => return Ok(()),
        Err(StripeError::Http(400)) => {}
        Err(e) => return Err(failed(e)),
    }
    let session = stripe::get_checkout_session(session_id)
        .await
        .map_err(failed)?;
    if session["status"].as_str() == Some("expired") {
        return Ok(());
    }
    if let Some(sub) = session["subscription"].as_str() {
        let sub = stripe::get_subscription(sub).await.map_err(failed)?;
        if stripe::parse_subscription(&sub).is_some_and(|s| s.status == "expired") {
            return Ok(());
        }
    }
    Err(coded_error(StatusCode::CONFLICT, "ALREADY_SUBSCRIBED"))
}

/// Stores the user's open checkout session and returns the one it replaces.
async fn replace_checkout_session(
    pool: &PgPool,
    user_id: Uuid,
    session_id: &str,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "WITH old AS (
            SELECT id, billing_checkout_session_id FROM users WHERE id = $1 FOR UPDATE
         )
         UPDATE users u SET billing_checkout_session_id = $2
           FROM old WHERE u.id = old.id
         RETURNING old.billing_checkout_session_id",
    )
    .bind(user_id)
    .bind(session_id)
    .fetch_one(pool)
    .await
}

// `Response` in the Err slot is the point: these handlers answer with a typed
// JSON error body, not a bare status. Boxing it, as the lint suggests, would
// cost the `IntoResponse` impl axum requires of a handler's error type.
#[allow(clippy::result_large_err)]
pub async fn create_checkout(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    Json(body): Json<CheckoutRequest>,
) -> Result<Json<CheckoutResponse>, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let (email, email_verified, admin_override) = fetch_checkout_user(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if !email_verified {
        return Err(email_not_verified_response());
    }
    if admin_override {
        return Err(coded_error(StatusCode::CONFLICT, "PLAN_MANAGED"));
    }
    let row = fetch_billing_row(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if row.has_live_subscription() {
        match pending_first_payment(&pool, auth.0, &row).await? {
            Pending::PayInvoice(checkout_url) => {
                return Ok(Json(CheckoutResponse { checkout_url }))
            }
            Pending::Live => return Err(coded_error(StatusCode::CONFLICT, "ALREADY_SUBSCRIBED")),
            Pending::Expired => {}
        }
    }

    let plan = Plan::parse(&body.plan).ok_or_else(|| status_response(StatusCode::BAD_REQUEST))?;

    // Per-seat plans bill on quantity and share a 3-seat floor, so Business can
    // never undercut Teams. Pro is single-seat.
    let quantity = if plan.per_seat() {
        let s = body.seats.unwrap_or(MIN_SEATS);
        if s < MIN_SEATS {
            return Err(status_response(StatusCode::UNPROCESSABLE_ENTITY));
        }
        s
    } else {
        1
    };

    let price_id = price_id_for(plan, body.wants_yearly())
        .ok_or_else(|| status_response(StatusCode::SERVICE_UNAVAILABLE))?;
    let url = return_url();
    let customer_id = row
        .customer_id
        .as_deref()
        .filter(|_| row.provider.as_deref() == Some("stripe"));

    let db_err = |e: sqlx::Error| {
        error!(error = %e, user_id = %auth.0, "Failed to record the checkout session");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let previous: Option<String> =
        sqlx::query_scalar("SELECT billing_checkout_session_id FROM users WHERE id = $1")
            .bind(auth.0)
            .fetch_one(&pool)
            .await
            .map_err(db_err)?;
    if let Some(previous) = &previous {
        close_previous_checkout(previous).await?;
    }

    let session = stripe::create_checkout_session(CheckoutParams {
        price_id: &price_id,
        quantity,
        user_id: auth.0,
        email: &email,
        customer_id,
        success_url: &url,
        cancel_url: &url,
    })
    .await
    .map_err(|e| status_response(e.into()))?;
    let replaced = replace_checkout_session(&pool, auth.0, &session.id)
        .await
        .map_err(db_err)?;
    // A checkout started at the same time stored its session in between: only ours stays open.
    if let Some(other) = replaced.filter(|r| previous.as_ref() != Some(r)) {
        if let Err(refused) = close_previous_checkout(&other).await {
            if let Err(e) = stripe::expire_checkout_session(&session.id).await {
                warn!(error = ?e, user_id = %auth.0, "Refused checkout session was not expired");
            }
            return Err(refused);
        }
    }

    Ok(Json(CheckoutResponse {
        checkout_url: session.url,
    }))
}

#[allow(clippy::result_large_err)]
pub async fn get_portal(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<PortalResponse>, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let row = fetch_billing_row(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if row.is_lemonsqueezy() {
        return Err(migration_pending_response());
    }
    let customer_id = row
        .customer_id
        .filter(|_| row.provider.as_deref() == Some("stripe"))
        .ok_or_else(|| status_response(StatusCode::NOT_FOUND))?;
    let portal_url = stripe::create_portal_session(&customer_id, &return_url())
        .await
        .map_err(|e| status_response(e.into()))?;
    Ok(Json(PortalResponse { portal_url }))
}

#[allow(clippy::result_large_err)]
pub async fn update_seats(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    Json(body): Json<UpdateSeatsRequest>,
) -> Result<StatusCode, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let row = fetch_billing_row(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if row.is_lemonsqueezy() {
        return Err(migration_pending_response());
    }
    if row.admin_override {
        return Err(plan_managed());
    }
    if row.scheduled {
        return Err(coded_error(StatusCode::CONFLICT, "DOWNGRADE_SCHEDULED"));
    }
    let used = crate::routes::teams::owner_seats_used(&pool, auth.0)
        .await
        .map_err(status_response)?;
    check_seats(body.seats, used)?;

    require_per_seat_plan(&pool, auth.0)
        .await
        .map_err(status_response)?;
    let subscription_id = row
        .subscription_id
        .ok_or_else(|| status_response(StatusCode::NOT_FOUND))?;

    let db_err = |e: sqlx::Error| {
        error!(error = %e, user_id = %auth.0, "Failed to change seats");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    };
    // Until the seats are stored, so that two changes can't both start from the same quantity.
    let mut lock = lock_subscription(&pool, &subscription_id)
        .await
        .map_err(db_err)?;
    let sub = stripe::get_subscription_with_invoice(&subscription_id)
        .await
        .map_err(|e| status_response(e.into()))?;
    // Stripe's own quantity: `users.seat_count` can lag behind it until the webhook lands.
    let current = sub["items"]["data"][0]["quantity"]
        .as_u64()
        .ok_or_else(|| bad_gateway("items.data[0].quantity"))?;
    let adding = u64::from(body.seats) > current;
    if adding {
        require_active(&sub)?;
    }

    // Added seats are paid first, whatever the caller asked for.
    let invoice_now = adding || body.invoice_immediately == Some(true);
    let updated = stripe::update_quantity(&subscription_id, &sub, body.seats, invoice_now)
        .await
        .map_err(|e| status_response(e.into()))?;

    if let Err(refused) = require_applied(&updated) {
        warn!(user_id = %auth.0, subscription_id = %subscription_id, "Seat payment not completed: seats unchanged");
        return Err(refused);
    }

    // Optimistically update seat_count so the subsequent add_member call doesn't
    // race the Stripe webhook, which updates it asynchronously.
    sqlx::query("UPDATE users SET seat_count = $1 WHERE id = $2 AND admin_override = FALSE")
        .bind(body.seats as i32)
        .bind(auth.0)
        .execute(lock.conn())
        .await
        .map_err(db_err)?;
    lock.commit().await.map_err(db_err)?;

    Ok(StatusCode::NO_CONTENT)
}

#[allow(clippy::result_large_err)]
pub async fn cancel_subscription(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, Response> {
    change_renewal(pool, auth, true).await
}

#[allow(clippy::result_large_err)]
pub async fn resume_subscription(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, Response> {
    change_renewal(pool, auth, false).await
}

#[allow(clippy::result_large_err)]
async fn change_renewal(
    pool: PgPool,
    auth: AuthUser,
    cancel: bool,
) -> Result<Json<SubscriptionInfoResponse>, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let subscription_id = stripe_subscription_id(&pool, auth.0).await?;
    set_renewal(&pool, auth.0, &subscription_id, cancel)
        .await
        .map_err(status_response)?;
    get_subscription(State(pool), axum::Extension(auth))
        .await
        .map_err(status_response)
}

pub async fn get_subscription(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, StatusCode> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<i32>,
            Option<String>,
            Option<String>,
            bool,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<String>,
            Option<String>,
            Option<i32>,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<String>,
        ),
    >(
        "SELECT subscription_tier, trial_ends_at, seat_count, billing_subscription_id,
                billing_subscription_status, subscription_cancelled, subscription_renews_at,
                subscription_ends_at, billing_provider, billing_scheduled_tier,
                billing_scheduled_seats, billing_scheduled_at, billing_interval
         FROM users WHERE id = $1",
    )
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to fetch subscription info");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let paid = row.3.is_some() && row.4.as_deref() != Some("incomplete");
    let tier = &row.0;
    let is_team_tier = tier == "teams" || tier == "business";
    // Both numbers come from the helpers the invite path enforces with, so the
    // client pre-check and the server rejection agree.
    let used_seats = if is_team_tier {
        Some(crate::routes::teams::owner_seats_used(&pool, auth.0).await?)
    } else {
        None
    };
    let effective_seats = if is_team_tier {
        crate::routes::teams::owner_seat_cap(&pool, auth.0).await?
    } else {
        None
    };

    Ok(Json(SubscriptionInfoResponse {
        tier: row.0,
        status: row.4,
        cancelled: row.5,
        renews_at: row.6.map(|t| t.timestamp()),
        ends_at: row.7.map(|t| t.timestamp()),
        seats: row.2,
        effective_seats,
        used_seats,
        trial_ends_at: row.1.map(|t| t.timestamp()),
        has_ls_subscription: paid,
        has_paid_subscription: paid,
        billing_provider: row.8,
        scheduled_change: match (row.9, row.11) {
            (Some(plan), Some(at)) => Some(ScheduledChange {
                plan,
                seats: row.10,
                effective_at: at.timestamp(),
            }),
            _ => None,
        },
        interval: row.12,
    }))
}

async fn fetch_checkout_user(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<(String, bool, bool), StatusCode> {
    sqlx::query_as("SELECT email, email_verified, admin_override FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(|e| {
            error!(error = %e, user_id = %user_id, "Failed to fetch user for checkout");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, Extension};

    use super::*;
    use crate::billing::stripe::tests::{
        form, has, mock, mock_routes, mock_routes_with_status, Captured,
    };
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_user, BillingMode};

    fn req(plan: &str, interval: Option<&str>, billing_period: Option<&str>) -> CheckoutRequest {
        CheckoutRequest {
            plan: plan.to_string(),
            seats: None,
            interval: interval.map(ToOwned::to_owned),
            billing_period: billing_period.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn interval_yearly_selects_the_yearly_price() {
        assert!(req("teams", Some("yearly"), None).wants_yearly());
    }

    #[test]
    fn portals_billing_period_annual_is_honoured() {
        // The portal sends billing_period: "annual"; before this it was dropped
        // and every annual checkout resolved the monthly price.
        assert!(req("teams", None, Some("annual")).wants_yearly());
    }

    #[test]
    fn monthly_and_absent_both_mean_monthly() {
        assert!(!req("teams", None, Some("monthly")).wants_yearly());
        assert!(!req("teams", Some("monthly"), None).wants_yearly());
        assert!(!req("teams", None, None).wants_yearly());
    }

    #[test]
    fn explicit_interval_wins_over_billing_period() {
        assert!(req("pro", Some("yearly"), Some("monthly")).wants_yearly());
    }

    #[test]
    fn every_per_seat_plan_shares_the_three_seat_floor() {
        // Business must never undercut Teams: both floor at 3 seats, so the
        // cheapest Business plan is always dearer than the cheapest Teams plan.
        assert_eq!(MIN_SEATS, 3);
        assert!(PER_SEAT_PLANS.contains(&"teams"));
        assert!(PER_SEAT_PLANS.contains(&"business"));
        assert!(!PER_SEAT_PLANS.contains(&"pro"));
    }

    #[tokio::test]
    async fn email_not_verified_checkout_response_is_forbidden_json() {
        let response = email_not_verified_response().into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!({ "error": "EMAIL_NOT_VERIFIED" }));
    }

    #[test]
    fn subscription_info_response_serializes_lifecycle_fields() {
        let response = SubscriptionInfoResponse {
            tier: "teams".to_string(),
            status: Some("active".to_string()),
            cancelled: false,
            renews_at: Some(1_780_272_000),
            ends_at: None,
            seats: Some(25),
            effective_seats: Some(10),
            used_seats: Some(2),
            trial_ends_at: Some(1_777_680_000),
            has_ls_subscription: true,
            has_paid_subscription: true,
            billing_provider: Some("stripe".to_string()),
            scheduled_change: None,
            interval: Some("year".to_string()),
        };

        let serialized = serde_json::to_value(response).expect("response serializes");

        assert_eq!(serialized["tier"], "teams");
        assert_eq!(serialized["status"], "active");
        assert_eq!(serialized["cancelled"], false);
        assert_eq!(serialized["renews_at"], 1_780_272_000);
        assert_eq!(serialized["ends_at"], serde_json::Value::Null);
        assert_eq!(serialized["seats"], 25);
        assert_eq!(serialized["effective_seats"], 10);
        assert_eq!(serialized["used_seats"], 2);
        assert_eq!(serialized["trial_ends_at"], 1_777_680_000);
        assert_eq!(serialized["has_ls_subscription"], true);
        assert_eq!(serialized["has_paid_subscription"], true);
        assert_eq!(serialized["billing_provider"], "stripe");
    }

    const SUB_JSON: &str = r#"{"id":"sub_1","customer":"cus_1","status":"active",
        "cancel_at_period_end":CANCEL,"cancel_at":null,
        "items":{"data":[{"id":"si_1","quantity":5,"current_period_end":1800000000,
        "price":{"id":"price_x","product":"prod_x"}}]}}"#;

    fn sub_json(cancel: bool) -> &'static str {
        Box::leak(
            SUB_JSON
                .replace("CANCEL", &cancel.to_string())
                .into_boxed_str(),
        )
    }

    async fn error_parts(res: Response) -> (StatusCode, serde_json::Value) {
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn verified_user(pool: &PgPool) -> Uuid {
        let user = seed_user(pool).await;
        sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
        user
    }

    async fn set_billing(pool: &PgPool, user: Uuid, provider: &str, status: &str, tier: &str) {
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
    }

    fn checkout_body(plan: &str, seats: Option<u32>) -> Json<CheckoutRequest> {
        Json(CheckoutRequest {
            plan: plan.to_string(),
            seats,
            interval: None,
            billing_period: None,
        })
    }

    fn set_prices() {
        std::env::set_var("BILLING_PRICE_PRO_MONTHLY", "price_pm");
        std::env::set_var("BILLING_PRICE_TEAMS_MONTHLY", "price_tm");
    }

    fn clear_env() {
        std::env::remove_var("BILLING_PRICE_PRO_MONTHLY");
        std::env::remove_var("BILLING_PRICE_TEAMS_MONTHLY");
        std::env::remove_var("STRIPE_API_BASE");
    }

    async fn team_of_five(pool: &PgPool) -> Uuid {
        let user = verified_user(pool).await;
        set_billing(pool, user, "stripe", "active", "teams").await;
        let team = crate::test_support::seed_team(pool, user).await;
        for _ in 0..5 {
            let member = seed_user(pool).await;
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team)
                .bind(member)
                .execute(pool)
                .await
                .unwrap();
        }
        user
    }

    #[allow(clippy::result_large_err)]
    async fn set_seats(
        pool: &PgPool,
        user: Uuid,
        seats: u32,
        invoice_immediately: Option<bool>,
    ) -> Result<StatusCode, Response> {
        let res = update_seats(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Json(UpdateSeatsRequest {
                seats,
                invoice_immediately,
            }),
        )
        .await;
        clear_env();
        res
    }

    #[tokio::test]
    async fn seats_equal_to_members_is_allowed() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(
            200,
            r#"{"id":"sub_1","items":{"data":[{"id":"si_1","quantity":7}]}}"#,
        )
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = team_of_five(&pool).await;

        let res = set_seats(&pool, user, 5, None).await;

        assert_eq!(res.ok(), Some(StatusCode::NO_CONTENT));
        assert!(!cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn seats_below_members_is_refused_before_stripe() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(
            200,
            r#"{"id":"sub_1","items":{"data":[{"id":"si_1","quantity":7}]}}"#,
        )
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = team_of_five(&pool).await;

        let res = set_seats(&pool, user, 4, None).await;

        let (status, json) = error_parts(res.expect_err("refused")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json,
            serde_json::json!({"error": "SEATS_BELOW_MEMBERS", "used": 5})
        );
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn checkout_refuses_when_live_subscription_exists() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, r#"{"url":"u"}"#).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "pro").await;

        let res = create_checkout(
            State(pool),
            Extension(AuthUser(user)),
            checkout_body("pro", None),
        )
        .await;
        clear_env();

        let (status, json) = error_parts(res.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({ "error": "ALREADY_SUBSCRIBED" }));
        assert!(cap.lock().unwrap().is_empty());
    }

    fn stripe_sub(status: &str, invoice: serde_json::Value) -> String {
        serde_json::json!({"id": "sub_1", "customer": "cus_1", "status": status,
            "cancel_at_period_end": false, "cancel_at": null, "ended_at": null,
            "latest_invoice": invoice,
            "items": {"data": [{"id": "si_1", "quantity": 1, "current_period_end": 1_800_000_000,
                "price": {"id": "price_pm", "product": "prod_x"}}]}})
        .to_string()
    }

    type CheckoutResult = Result<Json<CheckoutResponse>, Response>;

    /// Checkout for a user whose stored first payment is pending.
    async fn pending_checkout(pool: &PgPool, base: &str) -> (Uuid, CheckoutResult) {
        std::env::set_var("STRIPE_API_BASE", base);
        set_prices();
        let user = verified_user(pool).await;
        set_billing(pool, user, "stripe", "incomplete", "free").await;
        let res = create_checkout(
            State(pool.clone()),
            Extension(AuthUser(user)),
            checkout_body("pro", None),
        )
        .await;
        clear_env();
        (user, res)
    }

    async fn pending_mock(sub_reply: String) -> (String, Captured) {
        mock_routes(vec![
            ("/v1/subscriptions/sub_1".into(), sub_reply),
            (
                "/v1/checkout/sessions".into(),
                r#"{"id":"cs_new","url":"https://checkout.stripe.com/c/new"}"#.into(),
            ),
        ])
        .await
    }

    fn requests(cap: &Captured) -> Vec<String> {
        cap.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }

    #[tokio::test]
    async fn checkout_with_pending_payment_returns_the_invoice_url() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let invoice = serde_json::json!({"id": "in_1", "hosted_invoice_url": "https://invoice.stripe.com/i/1"});
        let (base, cap) = pending_mock(stripe_sub("incomplete", invoice)).await;
        let (_, res) = pending_checkout(&pool, &base).await;
        assert_eq!(
            res.expect("200").0.checkout_url,
            "https://invoice.stripe.com/i/1"
        );
        assert_eq!(
            requests(&cap),
            ["GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice"]
        );
    }

    #[tokio::test]
    async fn checkout_with_pending_payment_now_active_is_409_and_resynced() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = pending_mock(stripe_sub("active", serde_json::json!("in_1"))).await;
        let (user, res) = pending_checkout(&pool, &base).await;
        let (status, json) = error_parts(res.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({ "error": "ALREADY_SUBSCRIBED" }));
        assert!(!requests(&cap)
            .iter()
            .any(|r| r.contains("/v1/checkout/sessions")));
        let stored: (Option<String>, String) = sqlx::query_as(
            "SELECT billing_subscription_status, subscription_tier FROM users WHERE id = $1",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, (Some("active".into()), "pro".into()));
    }

    #[tokio::test]
    async fn checkout_with_expired_pending_payment_starts_a_new_checkout() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) =
            pending_mock(stripe_sub("incomplete_expired", serde_json::Value::Null)).await;
        let (user, res) = pending_checkout(&pool, &base).await;
        assert_eq!(
            res.expect("new checkout").0.checkout_url,
            "https://checkout.stripe.com/c/new"
        );
        assert!(requests(&cap).contains(&"POST /v1/checkout/sessions".to_string()));
        let row: (Option<String>, String) = sqlx::query_as(
            "SELECT billing_subscription_id, subscription_tier FROM users WHERE id = $1",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (None, "free".into()));
    }

    #[tokio::test]
    async fn checkout_with_pending_payment_and_stripe_down_is_502() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (_, res) = pending_checkout(&pool, "http://127.0.0.1:1").await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[tokio::test]
    async fn checkout_with_pending_lemonsqueezy_row_stays_409() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, r#"{"url":"u"}"#).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "lemonsqueezy", "incomplete", "free").await;
        let res = create_checkout(
            State(pool),
            Extension(AuthUser(user)),
            checkout_body("pro", None),
        )
        .await;
        clear_env();
        assert_eq!(res.err().expect("refused").status(), StatusCode::CONFLICT);
        assert!(cap.lock().unwrap().is_empty());
    }

    const PREVIOUS: &str = "/v1/checkout/sessions/cs_old";

    /// Checkout for a user who already opened `cs_old`; Stripe answers `routes` about it.
    async fn second_checkout(
        pool: &PgPool,
        mut routes: Vec<(String, u16, String)>,
    ) -> (Uuid, CheckoutResult, Vec<String>) {
        routes.push((
            "/v1/checkout/sessions".into(),
            200,
            r#"{"id":"cs_new","url":"https://checkout.stripe.com/c/new"}"#.into(),
        ));
        let (base, cap) = mock_routes_with_status(routes).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(pool).await;
        sqlx::query("UPDATE users SET billing_checkout_session_id = 'cs_old' WHERE id = $1")
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
        let res = create_checkout(
            State(pool.clone()),
            Extension(AuthUser(user)),
            checkout_body("pro", None),
        )
        .await;
        clear_env();
        (user, res, requests(&cap))
    }

    /// Stripe's answers about `cs_old` once it was paid for a subscription in `status`.
    fn paid_before(status: &str) -> Vec<(String, u16, String)> {
        vec![
            (format!("{PREVIOUS}/expire"), 400, r#"{"error":{}}"#.into()),
            (
                PREVIOUS.into(),
                200,
                r#"{"id":"cs_old","status":"complete","subscription":"sub_1"}"#.into(),
            ),
            (
                "/v1/subscriptions/sub_1".into(),
                200,
                stripe_sub(status, serde_json::Value::Null),
            ),
        ]
    }

    #[tokio::test]
    async fn a_second_checkout_expires_the_first_and_is_remembered() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let routes = vec![(format!("{PREVIOUS}/expire"), 200, "{}".into())];
        let (user, res, requests) = second_checkout(&pool, routes).await;
        assert_eq!(
            res.expect("new checkout").0.checkout_url,
            "https://checkout.stripe.com/c/new"
        );
        assert_eq!(
            requests,
            [
                "POST /v1/checkout/sessions/cs_old/expire",
                "POST /v1/checkout/sessions"
            ]
        );
        let stored: Option<String> =
            sqlx::query_scalar("SELECT billing_checkout_session_id FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored.as_deref(), Some("cs_new"));
    }

    #[tokio::test]
    async fn checkout_after_a_paid_one_is_409_before_the_webhook_arrives() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (_, res, requests) = second_checkout(&pool, paid_before("active")).await;
        let (status, json) = error_parts(res.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({ "error": "ALREADY_SUBSCRIBED" }));
        assert!(!requests.contains(&"POST /v1/checkout/sessions".to_string()));
    }

    #[tokio::test]
    async fn checkout_after_an_ended_subscription_is_allowed() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (_, res, _) = second_checkout(&pool, paid_before("canceled")).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn checkout_is_refused_when_the_first_can_not_be_closed() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let routes = vec![(format!("{PREVIOUS}/expire"), 500, "{}".into())];
        let (_, res, requests) = second_checkout(&pool, routes).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(requests, ["POST /v1/checkout/sessions/cs_old/expire"]);
    }

    #[tokio::test]
    async fn two_checkouts_started_at_once_leave_only_the_stored_one_open() {
        use axum::{extract::Path, routing::post, Router};
        use std::sync::{Arc, Mutex};
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let expired: Arc<Mutex<Vec<String>>> = Arc::default();
        let created = Arc::new(tokio::sync::Barrier::new(2));
        let seen = expired.clone();
        // Both creations answer together, so neither request can see the other's session first.
        let app = Router::new()
            .route(
                "/v1/checkout/sessions",
                post(move || async move {
                    created.wait().await;
                    let id = Uuid::new_v4().simple();
                    format!(r#"{{"id":"cs_{id}","url":"https://checkout.stripe.com/c/{id}"}}"#)
                }),
            )
            .route(
                "/v1/checkout/sessions/{id}/expire",
                post(move |Path(id): Path<String>| async move {
                    seen.lock().unwrap().push(id);
                    "{}"
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        std::env::set_var(
            "STRIPE_API_BASE",
            format!("http://{}", l.local_addr().unwrap()),
        );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        set_prices();
        let user = verified_user(&pool).await;
        let checkout = || {
            create_checkout(
                State(pool.clone()),
                Extension(AuthUser(user)),
                checkout_body("pro", None),
            )
        };
        let (a, b) = tokio::join!(checkout(), checkout());
        clear_env();

        let ids: Vec<String> = [a, b]
            .into_iter()
            .map(|r| r.expect("checkout").0.checkout_url)
            .map(|url| format!("cs_{}", url.rsplit('/').next().unwrap()))
            .collect();
        let stored: String =
            sqlx::query_scalar("SELECT billing_checkout_session_id FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        let expired = expired.lock().unwrap();
        let open: Vec<&String> = ids.iter().filter(|id| !expired.contains(id)).collect();
        assert_eq!(open, [&stored]);
    }

    #[tokio::test]
    async fn checkout_on_a_managed_plan_is_refused_before_stripe() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, r#"{"id":"cs_1","url":"u"}"#).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(&pool).await;
        sqlx::query("UPDATE users SET admin_override = TRUE WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let res = create_checkout(
            State(pool),
            Extension(AuthUser(user)),
            checkout_body("pro", None),
        )
        .await;
        clear_env();
        let (status, json) = error_parts(res.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({ "error": "PLAN_MANAGED" }));
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn checkout_teams_below_three_seats_is_422() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, r#"{"url":"u"}"#).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(&pool).await;

        let res = create_checkout(
            State(pool),
            Extension(AuthUser(user)),
            checkout_body("teams", Some(2)),
        )
        .await;
        clear_env();

        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn checkout_pro_sends_quantity_one() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(
            200,
            r#"{"id":"cs_1","url":"https://checkout.stripe.com/c/1"}"#,
        )
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        set_prices();
        let user = verified_user(&pool).await;

        let res = create_checkout(
            State(pool),
            Extension(AuthUser(user)),
            checkout_body("pro", Some(9)),
        )
        .await;
        clear_env();

        let url = res.expect("checkout url").0.checkout_url;
        assert_eq!(url, "https://checkout.stripe.com/c/1");
        let c = cap.lock().unwrap();
        let f = form(&c[0].2);
        assert!(has(&f, "line_items[0][quantity]", "1"));
        assert!(has(&f, "line_items[0][price]", "price_pm"));
        assert!(has(&f, "success_url", DEFAULT_RETURN_URL));
    }

    #[tokio::test]
    async fn migration_pending_blocks_mutations() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "lemonsqueezy", "active", "teams").await;
        let auth = || Extension(AuthUser(user));

        let portal = get_portal(State(pool.clone()), auth()).await.err();
        let seats = update_seats(
            State(pool.clone()),
            auth(),
            Json(UpdateSeatsRequest {
                seats: 5,
                invoice_immediately: None,
            }),
        )
        .await
        .err();
        let cancel = cancel_subscription(State(pool.clone()), auth()).await.err();
        let resume = resume_subscription(State(pool.clone()), auth()).await.err();
        clear_env();

        for res in [portal, seats, cancel, resume] {
            let (status, json) = error_parts(res.expect("blocked")).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(
                json,
                serde_json::json!({ "error": "BILLING_MIGRATION_PENDING" })
            );
        }
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn subscription_info_reports_paid_flags() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_billing(&pool, user, "lemonsqueezy", "active", "pro").await;
        sqlx::query(
            "UPDATE users SET subscription_renews_at = to_timestamp(1800000000) WHERE id = $1",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();

        let info = get_subscription(State(pool), Extension(AuthUser(user)))
            .await
            .expect("info")
            .0;

        assert!(info.has_ls_subscription);
        assert!(info.has_paid_subscription);
        assert_eq!(info.billing_provider.as_deref(), Some("lemonsqueezy"));
        assert_eq!(info.tier, "pro");
        assert_eq!(info.renews_at, Some(1_800_000_000));
    }

    #[tokio::test]
    async fn portal_ignores_a_non_stripe_customer_id() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, r#"{"url":"u"}"#).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        sqlx::query("UPDATE users SET billing_customer_id = 'ls_cus_1' WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();

        let res = get_portal(State(pool), Extension(AuthUser(user))).await;
        clear_env();

        assert_eq!(res.err().expect("refused").status(), StatusCode::NOT_FOUND);
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn incomplete_subscription_is_not_reported_paid() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_billing(&pool, user, "stripe", "incomplete", "free").await;

        let info = get_subscription(State(pool), Extension(AuthUser(user)))
            .await
            .expect("info")
            .0;

        assert!(!info.has_ls_subscription);
        assert!(!info.has_paid_subscription);
        assert_eq!(info.status.as_deref(), Some("incomplete"));
    }

    #[tokio::test]
    async fn seats_update_persists_optimistically_and_calls_stripe() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;

        let res = set_seats(&pool, user, 7, Some(true)).await;

        assert_eq!(res.ok(), Some(StatusCode::NO_CONTENT));
        assert_eq!(seat_count(&pool, user).await, Some(7));
        let c = cap.lock().unwrap();
        assert_eq!(c[0].0, "/v1/subscriptions/sub_1");
        let f = form(&c[1].2);
        assert!(has(&f, "items[0][quantity]", "7"));
        assert!(has(&f, "proration_behavior", "always_invoice"));
    }

    async fn seat_count(pool: &PgPool, user: Uuid) -> Option<i32> {
        sqlx::query_scalar("SELECT seat_count FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn seats_with_a_declined_card_are_402_and_not_granted() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(
            200,
            r#"{"id":"sub_1","status":"active","items":{"data":[{"id":"si_1","quantity":3}]},
                "pending_update":{"expires_at":1800000000},
                "latest_invoice":{"id":"in_1","hosted_invoice_url":"https://invoice.stripe.com/i/1"}}"#,
        )
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        let before = seat_count(&pool, user).await;

        // Without the flag too: seats are never granted ahead of the payment.
        let res = set_seats(&pool, user, 7, None).await;

        let (status, json) = error_parts(res.expect_err("refused")).await;
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            json,
            serde_json::json!({"error": "PAYMENT_REQUIRED", "invoice_url": "https://invoice.stripe.com/i/1"})
        );
        assert_eq!(seat_count(&pool, user).await, before);
        let f = form(&cap.lock().unwrap()[1].2);
        assert!(has(&f, "proration_behavior", "always_invoice"));
        assert!(has(&f, "payment_behavior", "pending_if_incomplete"));
    }

    #[tokio::test]
    async fn a_seat_change_waits_for_the_one_before_it() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        let id = format!("sub_{}", Uuid::new_v4().simple());
        sqlx::query("UPDATE users SET billing_subscription_id = $2 WHERE id = $1")
            .bind(user)
            .bind(&id)
            .execute(&pool)
            .await
            .unwrap();
        let earlier = lock_subscription(&pool, &id).await.unwrap();

        let change = set_seats(&pool, user, 7, None);
        tokio::pin!(change);
        let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut change).await;
        assert!(early.is_err(), "it must wait: {early:?}");
        assert!(cap.lock().unwrap().is_empty(), "and not ask Stripe yet");

        earlier.commit().await.unwrap();
        change.await.expect("changed");
        assert_eq!(seat_count(&pool, user).await, Some(7));
    }

    #[tokio::test]
    async fn fewer_seats_are_settled_on_the_next_invoice() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;

        let res = set_seats(&pool, user, 4, None).await;

        assert_eq!(res.ok(), Some(StatusCode::NO_CONTENT));
        assert_eq!(seat_count(&pool, user).await, Some(4));
        let f = form(&cap.lock().unwrap()[1].2);
        assert!(has(&f, "proration_behavior", "create_prorations"));
        assert!(!f.iter().any(|(k, _)| k == "payment_behavior"));
    }

    #[tokio::test]
    async fn seats_are_only_added_to_an_active_subscription() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        let before = seat_count(&pool, user).await;

        for (status, code) in [
            ("trialing", "TRIAL_ACTIVE"),
            ("past_due", "PAYMENT_PENDING"),
            ("unpaid", "PAYMENT_PENDING"),
        ] {
            let sub = stripe_sub(status, serde_json::json!({"id": "in_1"}));
            let (base, cap) = mock(200, Box::leak(sub.into_boxed_str())).await;
            std::env::set_var("STRIPE_API_BASE", &base);

            let res = set_seats(&pool, user, 5, None).await;

            let (http, json) = error_parts(res.expect_err("refused")).await;
            assert_eq!(http, StatusCode::CONFLICT, "{status}");
            assert_eq!(json["error"], code, "{status}");
            assert_eq!(cap.lock().unwrap().len(), 1, "{status}: only the read");
        }
        assert_eq!(seat_count(&pool, user).await, before);

        // Giving seats back costs nothing, so an open payment doesn't block it.
        let sub = stripe_sub("past_due", serde_json::json!({"id": "in_1"}))
            .replace(r#""quantity":1"#, r#""quantity":7"#);
        let (base, _cap) = mock(200, Box::leak(sub.into_boxed_str())).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let res = set_seats(&pool, user, 5, None).await;
        assert_eq!(res.ok(), Some(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn seats_above_the_limit_or_on_a_managed_plan_are_refused_before_stripe() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;

        let res = set_seats(&pool, user, 1001, None).await;
        assert_eq!(
            res.expect_err("refused").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        sqlx::query("UPDATE users SET admin_override = TRUE WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        std::env::set_var("STRIPE_API_BASE", &base);
        let (status, json) =
            error_parts(set_seats(&pool, user, 7, None).await.expect_err("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({"error": "PLAN_MANAGED"}));
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancel_then_resume_round_trip() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "pro").await;
        let cancelled = |pool: PgPool| async move {
            sqlx::query_scalar::<_, bool>("SELECT subscription_cancelled FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap()
        };

        let (base, cap) = mock(200, sub_json(true)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let info = cancel_subscription(State(pool.clone()), Extension(AuthUser(user)))
            .await
            .expect("cancel")
            .0;
        assert!(info.cancelled);
        assert!(cancelled(pool.clone()).await);
        assert!(has(
            &form(&cap.lock().unwrap().last().unwrap().2),
            "cancel_at_period_end",
            "true"
        ));

        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let info = resume_subscription(State(pool.clone()), Extension(AuthUser(user)))
            .await
            .expect("resume")
            .0;
        clear_env();
        assert!(!info.cancelled);
        assert!(!cancelled(pool).await);
        assert!(has(
            &form(&cap.lock().unwrap()[0].2),
            "cancel_at_period_end",
            "false"
        ));
    }

    async fn schedule_teams_to_pro(pool: &PgPool, user: Uuid) {
        sqlx::query(
            "UPDATE users SET billing_scheduled_tier = 'pro', billing_scheduled_seats = NULL,
                billing_scheduled_at = to_timestamp(1800000000) WHERE id = $1",
        )
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn scheduled_tier(pool: &PgPool, user: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT billing_scheduled_tier FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn scheduled_sub_routes() -> Vec<(String, String)> {
        let mut sub: serde_json::Value = serde_json::from_str(sub_json(true)).unwrap();
        sub["schedule"] = serde_json::json!("sub_sched_1");
        vec![
            (
                "/v1/subscription_schedules/sub_sched_1/release".into(),
                r#"{"id":"sub_sched_1","status":"released"}"#.into(),
            ),
            ("/v1/subscriptions/sub_1".into(), sub.to_string()),
        ]
    }

    #[tokio::test]
    async fn seats_while_downgrade_scheduled_is_409_before_stripe() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock(200, sub_json(false)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        schedule_teams_to_pro(&pool, user).await;

        let res = set_seats(&pool, user, 7, None).await;

        let (status, json) = error_parts(res.expect_err("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, serde_json::json!({"error": "DOWNGRADE_SCHEDULED"}));
        assert!(cap.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn seats_release_a_schedule_only_stripe_knows_first() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock_routes(scheduled_sub_routes()).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;

        let res = set_seats(&pool, user, 7, None).await;

        assert_eq!(res.ok(), Some(StatusCode::NO_CONTENT));
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice",
                "POST /v1/subscription_schedules/sub_sched_1/release",
                "POST /v1/subscriptions/sub_1",
            ]
        );
        let c = cap.lock().unwrap();
        assert!(has(&form(&c[2].2), "items[0][quantity]", "7"));
    }

    #[tokio::test]
    async fn cancel_releases_the_schedule_first_and_clears_it() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let (base, cap) = mock_routes(scheduled_sub_routes()).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = verified_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        schedule_teams_to_pro(&pool, user).await;

        let info = cancel_subscription(State(pool.clone()), Extension(AuthUser(user)))
            .await
            .expect("cancel")
            .0;
        clear_env();

        assert!(info.cancelled);
        assert_eq!(info.scheduled_change, None);
        assert_eq!(scheduled_tier(&pool, user).await, None);
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1",
                "POST /v1/subscription_schedules/sub_sched_1/release",
                "POST /v1/subscriptions/sub_1",
            ]
        );
        let c = cap.lock().unwrap();
        assert!(has(&form(&c[2].2), "cancel_at_period_end", "true"));
    }

    #[tokio::test]
    async fn stop_renewal_releases_the_schedule_first() {
        let _billing = BillingMode::hosted();
        let (base, cap) = mock_routes(scheduled_sub_routes()).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let res = stop_renewal("sub_1").await;
        clear_env();
        assert_eq!(res, Ok(()));
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1",
                "POST /v1/subscription_schedules/sub_sched_1/release",
                "POST /v1/subscriptions/sub_1",
            ]
        );
    }

    #[tokio::test]
    async fn subscription_info_reports_the_scheduled_change() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_billing(&pool, user, "stripe", "active", "teams").await;
        let info = get_subscription(State(pool.clone()), Extension(AuthUser(user)))
            .await
            .expect("info")
            .0;
        assert_eq!(info.scheduled_change, None);
        assert_eq!(info.interval, None);

        schedule_teams_to_pro(&pool, user).await;
        sqlx::query("UPDATE users SET billing_interval = 'month' WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let info = get_subscription(State(pool), Extension(AuthUser(user)))
            .await
            .expect("info")
            .0;
        assert_eq!(
            info.scheduled_change,
            Some(ScheduledChange {
                plan: "pro".into(),
                seats: None,
                effective_at: 1_800_000_000,
            })
        );
        let v = serde_json::to_value(info).unwrap();
        assert_eq!(
            v["scheduled_change"],
            serde_json::json!({"plan": "pro", "seats": null, "effective_at": 1_800_000_000})
        );
        assert_eq!(v["interval"], "month");
    }
}

/// `/subscription-info` must report the cap the invite path enforces, not the
/// raw purchased seat count — a trial owner who bought 25 seats is capped at 10,
/// and a client pre-checking against 25 would send invites the server 402s.
#[cfg(test)]
mod seat_reporting_tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        seed_team, seed_user, set_user_seats, set_user_tier, set_user_trial,
    };
    use axum::Extension;

    async fn subscription_for(owner: Uuid, pool: PgPool) -> SubscriptionInfoResponse {
        get_subscription(State(pool), Extension(AuthUser(owner)))
            .await
            .expect("subscription info")
            .0
    }

    #[tokio::test]
    async fn effective_seats_clamped_to_ten_during_trial() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        set_user_seats(&pool, owner, 25).await;
        set_user_trial(&pool, owner, 7).await;

        let info = subscription_for(owner, pool.clone()).await;

        assert_eq!(info.seats, Some(25), "raw purchased seats stay on the wire");
        assert_eq!(
            info.effective_seats,
            Some(10),
            "trial clamps the enforced cap"
        );
    }

    #[tokio::test]
    async fn effective_seats_matches_purchase_after_trial_ends() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        set_user_seats(&pool, owner, 25).await;

        let info = subscription_for(owner, pool.clone()).await;

        assert_eq!(info.effective_seats, Some(25));
    }

    #[tokio::test]
    async fn used_seats_counts_every_team_the_owner_owns() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        set_user_seats(&pool, owner, 25).await;

        // One member in each of two teams the same owner owns: two seats used.
        for _ in 0..2 {
            let team = seed_team(&pool, owner).await;
            let member = seed_user(&pool).await;
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team)
                .bind(member)
                .execute(&pool)
                .await
                .expect("add member");
        }

        let info = subscription_for(owner, pool.clone()).await;

        assert_eq!(info.used_seats, Some(2));
    }

    #[tokio::test]
    async fn team_owner_without_seat_count_reports_unlimited() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;

        let info = subscription_for(owner, pool.clone()).await;

        assert_eq!(info.seats, None);
        assert_eq!(info.effective_seats, None);
        assert_eq!(info.used_seats, Some(0));
    }

    #[tokio::test]
    async fn free_tier_reports_no_seat_numbers() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 25).await;

        let info = subscription_for(owner, pool.clone()).await;

        assert_eq!(info.effective_seats, None);
        assert_eq!(info.used_seats, None);
    }

    #[tokio::test]
    async fn pro_plan_owner_cannot_change_seat_quantity() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_user_tier(&pool, user, "pro").await;
        let _billing = crate::test_support::BillingMode::hosted();

        let res = update_seats(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Json(UpdateSeatsRequest {
                seats: 5,
                invoice_immediately: Some(true),
            }),
        )
        .await;

        assert_eq!(res.unwrap_err().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn per_seat_plan_owners_pass_the_plan_check() {
        let pool = test_pool_or_skip!();
        for plan in PER_SEAT_PLANS {
            let user = seed_user(&pool).await;
            set_user_tier(&pool, user, plan).await;
            assert_eq!(require_per_seat_plan(&pool, user).await, Ok(()), "{plan}");
        }
    }
}
