use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::error;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::lemonsqueezy::{normalize_ls_status, parse_ls_datetime, tier_from_variant_id};
use crate::routes::email_not_verified_response;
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
    /// trial clamps it to 10 however many seats were purchased. `None` means
    /// uncapped, so a client pre-check must not block. Kept alongside raw
    /// `seats` so the UI can explain the gap during a trial.
    pub effective_seats: Option<i64>,
    pub used_seats: Option<i64>,
    pub trial_ends_at: Option<i64>,
    pub has_ls_subscription: bool,
}

#[derive(Serialize)]
pub struct PortalResponse {
    pub portal_url: String,
}

#[derive(Deserialize)]
pub struct UpdateSeatsRequest {
    pub seats: u32,
    #[serde(default)]
    pub invoice_immediately: Option<bool>,
}

#[derive(Deserialize)]
pub struct CheckoutRequest {
    pub plan: String, // "pro" | "teams" | "business"
    pub seats: Option<u32>,
    pub interval: Option<String>, // "monthly" | "yearly", defaults to "monthly"
    // The portal sends `billing_period: "annual"`; only `interval` was ever read,
    // so every annual checkout silently resolved the monthly variant.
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
const PER_SEAT_PLANS: [&str; 2] = ["teams", "business"];
const MIN_SEATS: u32 = 3;

/// Variant id for a plan/interval pair, or `None` when the plan is unknown or
/// its variant is unconfigured.
fn variant_id_for(plan: &str, yearly: bool) -> Option<String> {
    let key = match (plan, yearly) {
        ("pro", false) => "LS_VARIANT_PRO_MONTHLY",
        ("pro", true) => "LS_VARIANT_PRO_YEARLY",
        ("teams", false) => "LS_VARIANT_TEAMS_MONTHLY",
        ("teams", true) => "LS_VARIANT_TEAMS_YEARLY",
        ("business", false) => "LS_VARIANT_BUSINESS_MONTHLY",
        ("business", true) => "LS_VARIANT_BUSINESS_YEARLY",
        _ => return None,
    };
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

#[derive(Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
}

fn status_response(status: StatusCode) -> Response {
    status.into_response()
}

#[derive(Debug, Clone)]
struct LemonSubscriptionState {
    subscription_id: String,
    customer_id: Option<String>,
    variant_id: Option<String>,
    tier: Option<&'static str>,
    status: Option<String>,
    cancelled: bool,
    renews_at: Option<chrono::DateTime<chrono::Utc>>,
    ends_at: Option<chrono::DateTime<chrono::Utc>>,
    seat_count: Option<i32>,
}

fn parse_ls_subscription(body: &serde_json::Value) -> Option<LemonSubscriptionState> {
    let data = &body["data"];
    let attrs = &data["attributes"];
    let subscription_id = data["id"].as_str()?.to_string();
    let variant_id = attrs["variant_id"].as_i64().map(|v| v.to_string());
    let customer_id = data["relationships"]["customer"]["data"]["id"]
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| attrs["customer_id"].as_i64().map(|v| v.to_string()));
    let tier = variant_id.as_deref().and_then(tier_from_variant_id);
    let seat_count = attrs["first_subscription_item"]["quantity"]
        .as_i64()
        .and_then(|q| i32::try_from(q).ok());

    Some(LemonSubscriptionState {
        subscription_id,
        customer_id,
        variant_id,
        tier,
        status: attrs["status"].as_str().map(normalize_ls_status),
        cancelled: attrs["cancelled"].as_bool().unwrap_or(false),
        renews_at: parse_ls_datetime(attrs["renews_at"].as_str()),
        ends_at: parse_ls_datetime(attrs["ends_at"].as_str()),
        seat_count,
    })
}

fn subscription_tier_for_persistence(
    state: &LemonSubscriptionState,
) -> Result<&'static str, StatusCode> {
    state.tier.ok_or_else(|| {
        error!(
            subscription_id = %state.subscription_id,
            variant_id = ?state.variant_id,
            "LS subscription state has unknown variant tier"
        );
        StatusCode::BAD_GATEWAY
    })
}

async fn persist_subscription_state(
    pool: &PgPool,
    user_id: Uuid,
    state: &LemonSubscriptionState,
) -> Result<(), StatusCode> {
    let tier = subscription_tier_for_persistence(state)?;
    sqlx::query(
        "UPDATE users SET
            subscription_tier = $1,
            billing_customer_id = COALESCE($2, billing_customer_id),
            billing_subscription_id = $3,
            billing_subscription_status = $4,
            billing_price_id = $5,
            subscription_cancelled = $6,
            subscription_renews_at = $7,
            subscription_ends_at = $8,
            seat_count = COALESCE($9, seat_count),
            trial_used = TRUE,
            trial_ends_at = NULL
         WHERE id = $10 AND admin_override = FALSE",
    )
    .bind(tier)
    .bind(&state.customer_id)
    .bind(&state.subscription_id)
    .bind(&state.status)
    .bind(&state.variant_id)
    .bind(state.cancelled)
    .bind(state.renews_at)
    .bind(state.ends_at)
    .bind(state.seat_count)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %user_id, "Failed to persist subscription state");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(())
}

async fn mutate_ls_subscription(
    subscription_id: &str,
    method: reqwest::Method,
) -> Result<LemonSubscriptionState, StatusCode> {
    let api_key = std::env::var("LEMONSQUEEZY_API_KEY").unwrap_or_default();
    if api_key.is_empty() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    let client = reqwest::Client::new();
    let mut req = client
        .request(
            method.clone(),
            format!("https://api.lemonsqueezy.com/v1/subscriptions/{subscription_id}"),
        )
        .bearer_auth(&api_key)
        .header("Accept", "application/vnd.api+json")
        .header("Content-Type", "application/vnd.api+json");

    if method == reqwest::Method::PATCH {
        req = req.json(&serde_json::json!({
            "data": {
                "type": "subscriptions",
                "id": subscription_id,
                "attributes": { "cancelled": false }
            }
        }));
    }

    let res = req.send().await.map_err(|e| {
        error!(error = %e, "LS subscription mutation request failed");
        StatusCode::BAD_GATEWAY
    })?;

    if !res.status().is_success() {
        error!(status = %res.status(), "LS subscription mutation failed");
        return Err(StatusCode::BAD_GATEWAY);
    }

    let body: serde_json::Value = res.json().await.map_err(|e| {
        error!(error = %e, "LS subscription mutation response parse failed");
        StatusCode::BAD_GATEWAY
    })?;

    parse_ls_subscription(&body).ok_or_else(|| {
        error!("LS subscription mutation response missing subscription data");
        StatusCode::BAD_GATEWAY
    })
}

/// Stop a subscription from renewing (Lemon Squeezy "cancel": it runs to the
/// end of the paid period, then expires). Account deletion calls this so a
/// deleted account is never billed again.
pub(crate) async fn cancel_ls_subscription(subscription_id: &str) -> Result<(), StatusCode> {
    mutate_ls_subscription(subscription_id, reqwest::Method::DELETE)
        .await
        .map(|_| ())
}

async fn fetch_current_subscription_id(pool: &PgPool, user_id: Uuid) -> Result<String, StatusCode> {
    let row = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT billing_subscription_id FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %user_id, "Failed to fetch subscription id");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    row.0.ok_or(StatusCode::NOT_FOUND)
}

async fn require_per_seat_plan(pool: &PgPool, user_id: Uuid) -> Result<(), StatusCode> {
    let tier = crate::entitlement::effective_tier_for_user(pool, user_id).await;
    if PER_SEAT_PLANS.contains(&tier.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::PAYMENT_REQUIRED)
    }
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
    let (email, email_verified) = fetch_checkout_user(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if !email_verified {
        return Err(email_not_verified_response());
    }

    let store_id = std::env::var("LEMONSQUEEZY_STORE_ID").unwrap_or_default();
    let api_key = std::env::var("LEMONSQUEEZY_API_KEY").unwrap_or_default();
    let yearly = body.wants_yearly();
    if !matches!(body.plan.as_str(), "pro" | "teams" | "business") {
        return Err(status_response(StatusCode::BAD_REQUEST));
    }
    let variant_id = variant_id_for(&body.plan, yearly).unwrap_or_default();

    if store_id.is_empty() || api_key.is_empty() || variant_id.is_empty() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }

    // Per-seat plans bill on quantity and share a 3-seat floor, so Business can
    // never undercut Teams. Pro is single-seat and sends no quantity at all.
    let seats = if PER_SEAT_PLANS.contains(&body.plan.as_str()) {
        let s = body.seats.unwrap_or(MIN_SEATS);
        if s < MIN_SEATS {
            return Err(status_response(StatusCode::UNPROCESSABLE_ENTITY));
        }
        Some(s)
    } else {
        None
    };

    let test_mode = std::env::var("LS_TEST_MODE").as_deref() == Ok("true");

    let variant_id_num: u64 = variant_id.parse().map_err(|_| {
        error!("LS variant ID is not a valid number: {variant_id}");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    })?;

    let mut checkout_data = serde_json::json!({
        "email": email,
        "custom": { "user_id": auth.0 }
    });

    if let Some(s) = seats {
        checkout_data["variant_quantities"] = serde_json::json!([{
            "variant_id": variant_id_num,
            "quantity": s
        }]);
    }

    let payload = serde_json::json!({
        "data": {
            "type": "checkouts",
            "attributes": {
                "checkout_data": checkout_data,
                "test_mode": test_mode,
            },
            "relationships": {
                "store": { "data": { "type": "stores", "id": store_id } },
                "variant": { "data": { "type": "variants", "id": variant_id } }
            }
        }
    });

    let client = reqwest::Client::new();
    let ls_res = client
        .post("https://api.lemonsqueezy.com/v1/checkouts")
        .bearer_auth(&api_key)
        .header("Accept", "application/vnd.api+json")
        .header("Content-Type", "application/vnd.api+json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            error!(error = %e, "LS checkout creation request failed");
            status_response(StatusCode::BAD_GATEWAY)
        })?;

    if !ls_res.status().is_success() {
        error!(status = %ls_res.status(), "LS checkout creation failed");
        return Err(status_response(StatusCode::BAD_GATEWAY));
    }

    let ls_body: serde_json::Value = ls_res.json().await.map_err(|e| {
        error!(error = %e, "LS checkout response parse failed");
        status_response(StatusCode::BAD_GATEWAY)
    })?;

    let checkout_url = ls_body["data"]["attributes"]["url"]
        .as_str()
        .ok_or_else(|| {
            error!("LS checkout response missing url");
            status_response(StatusCode::BAD_GATEWAY)
        })?
        .to_string();

    Ok(Json(CheckoutResponse { checkout_url }))
}

pub async fn get_portal(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<PortalResponse>, StatusCode> {
    if self_host::is_self_hosted() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let subscription_id = fetch_current_subscription_id(&pool, auth.0).await?;
    let api_key = std::env::var("LEMONSQUEEZY_API_KEY").unwrap_or_default();
    if api_key.is_empty() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    let client = reqwest::Client::new();
    let ls_res = client
        .get(format!(
            "https://api.lemonsqueezy.com/v1/subscriptions/{subscription_id}"
        ))
        .bearer_auth(&api_key)
        .header("Accept", "application/vnd.api+json")
        .send()
        .await
        .map_err(|e| {
            error!(error = %e, "LS subscription fetch request failed");
            StatusCode::BAD_GATEWAY
        })?;

    if !ls_res.status().is_success() {
        error!(status = %ls_res.status(), "LS subscription fetch failed");
        return Err(StatusCode::BAD_GATEWAY);
    }

    let ls_body: serde_json::Value = ls_res.json().await.map_err(|e| {
        error!(error = %e, "LS subscription response parse failed");
        StatusCode::BAD_GATEWAY
    })?;

    let portal_url = ls_body["data"]["attributes"]["urls"]["customer_portal"]
        .as_str()
        .ok_or_else(|| {
            error!("LS subscription response missing customer_portal URL");
            StatusCode::BAD_GATEWAY
        })?
        .to_string();

    Ok(Json(PortalResponse { portal_url }))
}

pub async fn update_seats(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    Json(body): Json<UpdateSeatsRequest>,
) -> Result<StatusCode, StatusCode> {
    if self_host::is_self_hosted() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if body.seats < 3 {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }

    require_per_seat_plan(&pool, auth.0).await?;
    let subscription_id = fetch_current_subscription_id(&pool, auth.0).await?;
    let api_key = std::env::var("LEMONSQUEEZY_API_KEY").unwrap_or_default();
    if api_key.is_empty() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    let mut attributes = serde_json::json!({ "quantity": body.seats });
    if body.invoice_immediately == Some(true) {
        attributes["invoice_immediately"] = serde_json::json!(true);
    }

    let client = reqwest::Client::new();
    let res = client
        .patch(format!(
            "https://api.lemonsqueezy.com/v1/subscriptions/{subscription_id}"
        ))
        .bearer_auth(&api_key)
        .header("Accept", "application/vnd.api+json")
        .header("Content-Type", "application/vnd.api+json")
        .json(&serde_json::json!({
            "data": {
                "type": "subscriptions",
                "id": subscription_id,
                "attributes": attributes,
            }
        }))
        .send()
        .await
        .map_err(|e| {
            error!(error = %e, "LS seats update request failed");
            StatusCode::BAD_GATEWAY
        })?;

    if !res.status().is_success() {
        error!(status = %res.status(), "LS seats update failed");
        return Err(StatusCode::BAD_GATEWAY);
    }

    // Optimistically update seat_count so the subsequent add_member call doesn't
    // race the LS webhook (which updates it asynchronously).
    sqlx::query("UPDATE users SET seat_count = $1 WHERE id = $2")
        .bind(body.seats as i32)
        .bind(auth.0)
        .execute(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to optimistically update seat_count");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn cancel_subscription(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, StatusCode> {
    if self_host::is_self_hosted() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let subscription_id = fetch_current_subscription_id(&pool, auth.0).await?;
    let state = mutate_ls_subscription(&subscription_id, reqwest::Method::DELETE).await?;
    persist_subscription_state(&pool, auth.0, &state).await?;
    get_subscription(State(pool), axum::Extension(auth)).await
}

pub async fn resume_subscription(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, StatusCode> {
    if self_host::is_self_hosted() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let subscription_id = fetch_current_subscription_id(&pool, auth.0).await?;
    let state = mutate_ls_subscription(&subscription_id, reqwest::Method::PATCH).await?;
    persist_subscription_state(&pool, auth.0, &state).await?;
    get_subscription(State(pool), axum::Extension(auth)).await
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
        ),
    >(
        "SELECT subscription_tier, trial_ends_at, seat_count, billing_subscription_id,
                billing_subscription_status, subscription_cancelled, subscription_renews_at,
                subscription_ends_at
         FROM users WHERE id = $1",
    )
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to fetch subscription info");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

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
        has_ls_subscription: row.3.is_some(),
    }))
}

async fn fetch_checkout_user(pool: &PgPool, user_id: Uuid) -> Result<(String, bool), StatusCode> {
    sqlx::query_as::<_, (String, bool)>("SELECT email, email_verified FROM users WHERE id = $1")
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
    use axum::{body::to_bytes, response::IntoResponse};

    use super::*;

    /// Set the variant env vars and return the held env lock; keep the guard
    /// alive (`let _env = set_variant_env();`) so the test runs serially.
    fn req(plan: &str, interval: Option<&str>, billing_period: Option<&str>) -> CheckoutRequest {
        CheckoutRequest {
            plan: plan.to_string(),
            seats: None,
            interval: interval.map(ToOwned::to_owned),
            billing_period: billing_period.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn interval_yearly_selects_the_yearly_variant() {
        assert!(req("teams", Some("yearly"), None).wants_yearly());
    }

    #[test]
    fn portals_billing_period_annual_is_honoured() {
        // The portal sends billing_period: "annual"; before this it was dropped
        // and every annual checkout resolved the monthly variant.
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
    fn variant_lookup_covers_every_sellable_plan() {
        let _env = set_variant_env();
        assert_eq!(variant_id_for("pro", false).as_deref(), Some("101"));
        assert_eq!(variant_id_for("pro", true).as_deref(), Some("102"));
        assert_eq!(variant_id_for("teams", false).as_deref(), Some("201"));
        assert_eq!(variant_id_for("teams", true).as_deref(), Some("202"));
        assert_eq!(variant_id_for("nope", false), None);
    }

    #[test]
    fn business_resolves_both_intervals_once_configured() {
        let _env = set_variant_env();
        assert_eq!(variant_id_for("business", false), None);
        assert_eq!(variant_id_for("business", true), None);
        std::env::set_var("LS_VARIANT_BUSINESS_MONTHLY", "301");
        std::env::set_var("LS_VARIANT_BUSINESS_YEARLY", "302");
        assert_eq!(variant_id_for("business", false).as_deref(), Some("301"));
        assert_eq!(variant_id_for("business", true).as_deref(), Some("302"));
        std::env::remove_var("LS_VARIANT_BUSINESS_MONTHLY");
        std::env::remove_var("LS_VARIANT_BUSINESS_YEARLY");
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

    fn set_variant_env() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::test_support::env_lock();
        std::env::set_var("LS_VARIANT_PRO_MONTHLY", "101");
        std::env::set_var("LS_VARIANT_PRO_YEARLY", "102");
        std::env::set_var("LS_VARIANT_TEAMS_MONTHLY", "201");
        std::env::set_var("LS_VARIANT_TEAMS_YEARLY", "202");
        guard
    }

    /// Unset every `LS_VARIANT_*` var and return the held env lock, so the mapping
    /// is exercised with no variants configured. Keep the guard alive.
    fn clear_variant_env() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::test_support::env_lock();
        std::env::remove_var("LS_VARIANT_PRO_MONTHLY");
        std::env::remove_var("LS_VARIANT_PRO_YEARLY");
        std::env::remove_var("LS_VARIANT_TEAMS_MONTHLY");
        std::env::remove_var("LS_VARIANT_TEAMS_YEARLY");
        guard
    }

    #[test]
    fn tier_from_variant_id_maps_configured_pro_variants() {
        let _env = set_variant_env();
        assert_eq!(tier_from_variant_id("101"), Some("pro"));
        assert_eq!(tier_from_variant_id("102"), Some("pro"));
    }

    #[test]
    fn tier_from_variant_id_maps_configured_teams_variants() {
        let _env = set_variant_env();
        assert_eq!(tier_from_variant_id("201"), Some("teams"));
        assert_eq!(tier_from_variant_id("202"), Some("teams"));
    }

    #[test]
    fn tier_from_variant_id_rejects_unknown_variant() {
        let _env = set_variant_env();
        assert_eq!(tier_from_variant_id("999"), None);
    }

    #[test]
    fn tier_from_variant_id_returns_none_when_env_unconfigured() {
        // Fail closed: with no LS_VARIANT_* configured, no id — not even the empty
        // string that an unset var would `Some(variant_id) == None`-compare against —
        // resolves to a paid tier. Guards the gate that keeps team features locked
        // until subscriptions are wired up.
        let _env = clear_variant_env();
        assert_eq!(tier_from_variant_id("101"), None);
        assert_eq!(tier_from_variant_id("201"), None);
        assert_eq!(tier_from_variant_id(""), None);
    }

    #[test]
    fn business_tier_is_granted_only_by_its_own_configured_variant() {
        // Business became self-serve, so variant mapping may now grant it — but only
        // via LS_VARIANT_BUSINESS_*. No pro/teams/unknown variant may ever reach it,
        // which is the half of the old invariant still worth locking.
        let _env = set_variant_env();
        for id in ["101", "102", "201", "202", "999", ""] {
            assert_ne!(
                tier_from_variant_id(id),
                Some("business"),
                "variant {id} must not map to business",
            );
        }
        std::env::set_var("LS_VARIANT_BUSINESS_MONTHLY", "301");
        assert_eq!(tier_from_variant_id("301"), Some("business"));
        assert_ne!(tier_from_variant_id("999"), Some("business"));
        std::env::remove_var("LS_VARIANT_BUSINESS_MONTHLY");
    }

    #[test]
    fn tier_from_variant_id_prefers_pro_when_variant_is_both_pro_and_teams() {
        // Pro is checked before teams, so a misconfiguration mapping one id to both a
        // pro and a teams variant resolves deterministically to pro (never teams).
        let _guard = crate::test_support::env_lock();
        std::env::set_var("LS_VARIANT_PRO_MONTHLY", "777");
        std::env::set_var("LS_VARIANT_PRO_YEARLY", "888");
        std::env::set_var("LS_VARIANT_TEAMS_MONTHLY", "777");
        std::env::set_var("LS_VARIANT_TEAMS_YEARLY", "888");
        assert_eq!(tier_from_variant_id("777"), Some("pro"));
        assert_eq!(tier_from_variant_id("888"), Some("pro"));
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
    fn parse_ls_subscription_maps_on_trial_to_trialing() {
        let body = serde_json::json!({"data": {"id": "sub_1", "attributes": {"status": "on_trial"}}});
        let state = parse_ls_subscription(&body).unwrap();
        assert_eq!(state.status.as_deref(), Some("trialing"));
    }

    #[test]
    fn parse_ls_subscription_extracts_lifecycle_fields() {
        let _env = set_variant_env();
        let body = serde_json::json!({
            "data": {
                "id": "sub_123",
                "attributes": {
                    "customer_id": 55,
                    "variant_id": 101,
                    "status": "cancelled",
                    "cancelled": true,
                    "renews_at": "2026-06-01T00:00:00.000000Z",
                    "ends_at": "2026-06-01T00:00:00.000000Z",
                    "first_subscription_item": { "quantity": 1 },
                    "urls": {
                        "customer_portal": "https://example.test/billing",
                        "update_payment_method": "https://example.test/payment"
                    }
                },
                "relationships": {
                    "customer": { "data": { "id": "cus_123" } }
                }
            }
        });

        let parsed = parse_ls_subscription(&body).expect("subscription parses");
        assert_eq!(parsed.subscription_id, "sub_123");
        assert_eq!(parsed.customer_id.as_deref(), Some("cus_123"));
        assert_eq!(parsed.variant_id.as_deref(), Some("101"));
        assert_eq!(parsed.tier, Some("pro"));
        assert_eq!(parsed.status.as_deref(), Some("cancelled"));
        assert!(parsed.cancelled);
        assert_eq!(parsed.renews_at.unwrap().timestamp(), 1_780_272_000);
        assert_eq!(parsed.ends_at.unwrap().timestamp(), 1_780_272_000);
        assert_eq!(parsed.seat_count, Some(1));
    }

    #[test]
    fn persistence_rejects_subscription_state_without_known_tier() {
        let state = LemonSubscriptionState {
            subscription_id: "sub_123".to_string(),
            customer_id: None,
            variant_id: Some("999".to_string()),
            tier: None,
            status: Some("active".to_string()),
            cancelled: false,
            renews_at: None,
            ends_at: None,
            seat_count: Some(1),
        };

        assert_eq!(
            subscription_tier_for_persistence(&state),
            Err(StatusCode::BAD_GATEWAY)
        );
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
    }
}

/// `/subscription-info` must report the cap the invite path enforces, not the
/// raw purchased seat count — a trial owner who bought 25 seats is capped at 10,
/// and a client pre-checking against 25 would send invites the server 402s.
#[cfg(test)]
mod seat_reporting_tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_team, seed_user, set_user_seats, set_user_tier, set_user_trial};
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
        assert_eq!(info.effective_seats, Some(10), "trial clamps the enforced cap");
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

        assert_eq!(res, Err(StatusCode::PAYMENT_REQUIRED));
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
