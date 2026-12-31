use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::Response,
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::AdminEmail;
use crate::billing::metrics::BillingSummaryResponse;
use crate::peers::{InstanceReport, Peers};
use crate::sync_notifier::SyncNotifier;
use crate::user_purge::RELEASED_EMAIL;

// ─── Audit helper ─────────────────────────────────────────────────────────────

pub(crate) async fn write_audit(
    pool: &PgPool,
    admin_email: &str,
    target_id: Option<Uuid>,
    action: &str,
    detail: Value,
) {
    let result = sqlx::query(
        "INSERT INTO admin_audit_log (admin_email, target_id, action, detail) VALUES ($1, $2, $3, $4)",
    )
    .bind(admin_email)
    .bind(target_id)
    .bind(action)
    .bind(detail)
    .execute(pool)
    .await;

    if let Err(e) = result {
        error!(error = %e, admin_email = %admin_email, action = %action, "Failed to write audit log");
    }
}

// ─── Billing live summary ─────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct BillingSummaryQuery {
    /// If true, force a fresh fetch from Stripe before returning.
    refresh: Option<bool>,
}

pub async fn get_billing_summary(
    State(pool): State<PgPool>,
    Extension(peers): Extension<Peers>,
    Query(q): Query<BillingSummaryQuery>,
) -> Json<BillingSummaryResponse> {
    if q.refresh.unwrap_or(false) {
        let _ = peers.billing.refresh(&pool).await;
    }
    Json(peers.billing.summary().await)
}

// ─── Instances ────────────────────────────────────────────────────────────────

pub async fn list_instances(
    State(pool): State<PgPool>,
    Extension(peers): Extension<Peers>,
) -> Result<Json<Vec<InstanceReport>>, StatusCode> {
    peers.reports(&pool).await.map(Json).map_err(|e| {
        error!(error = %e, "Listing instances failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

const STRIPE_DASHBOARD_URL_SQL: &str = "CASE WHEN billing_provider = 'stripe' AND billing_customer_id IS NOT NULL \
     THEN 'https://dashboard.stripe.com/customers/' || billing_customer_id END";

// ─── Overview (home page) ─────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct TierBreakdown {
    free: i64,
    pro: i64,
    pro_trial: i64,
    teams: i64,
    teams_trial: i64,
    business: i64,
}

#[derive(Serialize)]
pub struct OverviewResponse {
    mrr_total: i64,
    mrr_by_tier: TierMrr,
    paying_subscribers: i64,
    trials_active: i64,
    trials_expiring_7d: i64,
    signups_7d: i64,
    signups_30d: i64,
    churn_7d: i64,
    churn_30d: i64,
    total_users: i64,
    deleted_pending: i64,
    total_blob_gb: f64,
    conversion_pct: f64,
    active_7d: i64,
    active_30d: i64,
    never_seen: i64,
    tier_breakdown: TierBreakdown,
    signups_series: Vec<DayBucket>,
    churn_series: Vec<DayBucket>,
    recent_signups: Vec<RecentUser>,
    recent_churn: Vec<RecentChurnRow>,
    promo_funnel: Vec<PromoFunnelRow>,
    trials_activated_30d: i64,
    trial_to_paid_30d: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct PromoFunnelRow {
    promo: String,
    source: String,
    shown: i64,
    clicked: i64,
    activated: i64,
}

#[derive(Serialize)]
pub struct TierMrr {
    pro: i64,
    teams: i64,
    business: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DayBucket {
    day: chrono::NaiveDate,
    count: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct RecentUser {
    id: Uuid,
    email: String,
    subscription_tier: String,
    created_at: DateTime<Utc>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct RecentChurnRow {
    id: Uuid,
    user_id: Uuid,
    from_tier: String,
    to_tier: String,
    reason: Option<String>,
    created_at: DateTime<Utc>,
}

// Monthly price per paying unit. teams/business are per-seat; pro is per-user.
// Only accounts with a billing subscription count as paying: card-free
// trials and hand-granted (comped) accounts add nothing to MRR.
const PRICE_PRO: i64 = 7;
const PRICE_TEAMS_PER_SEAT: i64 = 15;
const PRICE_BUSINESS_PER_SEAT: i64 = 49;

#[derive(sqlx::FromRow)]
struct BillingCounts {
    total: i64,
    free: i64,
    pro: i64,
    pro_trial: i64,
    paid_pro: i64,
    teams: i64,
    teams_trial: i64,
    paid_teams: i64,
    business: i64,
    paid_business: i64,
    trials_active: i64,
    trials_expiring_7d: i64,
    deleted_pending: i64,
    teams_seats: i64,
    business_seats: i64,
}

impl BillingCounts {
    fn mrr(&self) -> (i64, i64, i64) {
        (
            self.paid_pro * PRICE_PRO,
            self.teams_seats * PRICE_TEAMS_PER_SEAT,
            self.business_seats * PRICE_BUSINESS_PER_SEAT,
        )
    }

    fn paying(&self) -> i64 {
        self.paid_pro + self.paid_teams + self.paid_business
    }
}

async fn billing_counts(pool: &PgPool, only: Option<Vec<Uuid>>) -> Result<BillingCounts, sqlx::Error> {
    sqlx::query_as::<_, BillingCounts>(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE deleted_at IS NULL) AS total,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'free') AS free,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'pro') AS pro,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'pro' AND billing_subscription_id IS NULL AND trial_ends_at IS NOT NULL) AS pro_trial,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'pro' AND billing_subscription_id IS NOT NULL) AS paid_pro,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'teams' AND (billing_subscription_id IS NOT NULL OR trial_ends_at IS NULL)) AS teams,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'teams' AND billing_subscription_id IS NULL AND trial_ends_at IS NOT NULL) AS teams_trial,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'teams' AND billing_subscription_id IS NOT NULL) AS paid_teams,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'business' AND (billing_subscription_id IS NOT NULL OR trial_ends_at IS NULL)) AS business,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND subscription_tier = 'business' AND billing_subscription_id IS NOT NULL) AS paid_business,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND trial_ends_at IS NOT NULL AND trial_ends_at > now()) AS trials_active,
            COUNT(*) FILTER (WHERE deleted_at IS NULL AND trial_ends_at IS NOT NULL AND trial_ends_at > now() AND trial_ends_at < now() + interval '7 days') AS trials_expiring_7d,
            COUNT(*) FILTER (WHERE deleted_at IS NOT NULL) AS deleted_pending,
            COALESCE(SUM(COALESCE(seat_count, 3)) FILTER (WHERE subscription_tier = 'teams' AND deleted_at IS NULL AND billing_subscription_id IS NOT NULL), 0)::bigint AS teams_seats,
            COALESCE(SUM(COALESCE(seat_count, 3)) FILTER (WHERE subscription_tier = 'business' AND deleted_at IS NULL AND billing_subscription_id IS NOT NULL), 0)::bigint AS business_seats
        FROM users
        WHERE $1::uuid[] IS NULL OR id = ANY($1)
        "#,
    )
    .bind(only)
    .fetch_one(pool)
    .await
}

pub async fn get_overview(State(pool): State<PgPool>) -> Result<Json<OverviewResponse>, StatusCode> {
    let counts = billing_counts(&pool, None).await.map_err(|e| {
        error!(error = %e, "overview: counts failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let total_users = counts.total;
    let trials_active = counts.trials_active;
    let trials_expiring_7d = counts.trials_expiring_7d;
    let deleted_pending = counts.deleted_pending;
    let (mrr_pro, mrr_teams, mrr_business) = counts.mrr();
    let mrr_total = mrr_pro + mrr_teams + mrr_business;
    let paying_subscribers = counts.paying();

    // ── Recent windows ───────────────────────────────────────────────────────
    let (signups_7d, signups_30d): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE created_at > now() - interval '7 days'),
            COUNT(*) FILTER (WHERE created_at > now() - interval '30 days')
        FROM users
        WHERE deleted_at IS NULL
        "#,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: signups windows failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (churn_7d, churn_30d): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE created_at > now() - interval '7 days'),
            COUNT(*) FILTER (WHERE created_at > now() - interval '30 days')
        FROM churn_events
        "#,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: churn windows failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // ── Storage ──────────────────────────────────────────────────────────────
    let blob_row = sqlx::query_as::<_, (Option<f64>,)>(
        "SELECT ((SELECT COALESCE(SUM(size_bytes), 0) FROM sync_blobs)
               + (SELECT COALESCE(SUM(size_bytes), 0) FROM sync_blob_versions))::float8 / 1073741824.0",
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: blob size failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // ── Time series: signups & churn per day, last 90 days (gap-filled) ──────
    let signups_series = sqlx::query_as::<_, DayBucket>(
        r#"
        WITH days AS (
          SELECT generate_series(
            date_trunc('day', now() - interval '89 days'),
            date_trunc('day', now()),
            interval '1 day'
          )::date AS day
        )
        SELECT d.day, COALESCE(COUNT(u.id), 0)::bigint AS count
        FROM days d
        LEFT JOIN users u
          ON date_trunc('day', u.created_at)::date = d.day
          AND u.deleted_at IS NULL
        GROUP BY d.day
        ORDER BY d.day
        "#,
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: signups series failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let churn_series = sqlx::query_as::<_, DayBucket>(
        r#"
        WITH days AS (
          SELECT generate_series(
            date_trunc('day', now() - interval '89 days'),
            date_trunc('day', now()),
            interval '1 day'
          )::date AS day
        )
        SELECT d.day, COALESCE(COUNT(c.id), 0)::bigint AS count
        FROM days d
        LEFT JOIN churn_events c
          ON date_trunc('day', c.created_at)::date = d.day
        GROUP BY d.day
        ORDER BY d.day
        "#,
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: churn series failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // ── Recent lists ─────────────────────────────────────────────────────────
    let recent_signups = sqlx::query_as::<_, RecentUser>(
        "SELECT id, email, subscription_tier, created_at
         FROM users
         WHERE deleted_at IS NULL
         ORDER BY created_at DESC LIMIT 5",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: recent signups failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let recent_churn = sqlx::query_as::<_, RecentChurnRow>(
        "SELECT id, user_id, from_tier, to_tier, reason, created_at
         FROM churn_events ORDER BY created_at DESC LIMIT 5",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: recent churn failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // ── Activity (coarse, from users.last_seen_on) ───────────────────────────
    let activity = crate::last_seen::activity_counts(&pool).await.map_err(|e| {
        error!(error = %e, "overview: activity counts failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let conversion_pct = if total_users > 0 {
        (paying_subscribers as f64 / total_users as f64) * 100.0
    } else {
        0.0
    };

    // ── Promo funnel (last 30 days) ──────────────────────────────────────────
    let promo_funnel = sqlx::query_as::<_, PromoFunnelRow>(
        r#"
        SELECT promo, source,
               COUNT(*) FILTER (WHERE event = 'shown')::bigint AS shown,
               COUNT(*) FILTER (WHERE event = 'clicked')::bigint AS clicked,
               COUNT(*) FILTER (WHERE event = 'activated')::bigint AS activated
        FROM promo_events pe
        JOIN users u ON u.id = pe.user_id
        WHERE pe.created_at > now() - interval '30 days'
          AND u.admin_override = FALSE AND u.is_admin = FALSE
        GROUP BY promo, source
        ORDER BY promo, source
        "#,
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: promo funnel failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (trials_activated_30d, trial_to_paid_30d) = sqlx::query_as::<_, (i64, i64)>(
        r#"
        SELECT COUNT(DISTINCT pe.user_id),
               COUNT(DISTINCT pe.user_id) FILTER (WHERE u.billing_subscription_id IS NOT NULL)
        FROM promo_events pe
        JOIN users u ON u.id = pe.user_id
        WHERE pe.event = 'activated' AND pe.created_at > now() - interval '30 days'
          AND u.admin_override = FALSE AND u.is_admin = FALSE
        "#,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "overview: promo conversion failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(OverviewResponse {
        mrr_total,
        mrr_by_tier: TierMrr {
            pro: mrr_pro,
            teams: mrr_teams,
            business: mrr_business,
        },
        paying_subscribers,
        trials_active,
        trials_expiring_7d,
        signups_7d,
        signups_30d,
        churn_7d,
        churn_30d,
        total_users,
        deleted_pending,
        total_blob_gb: blob_row.0.unwrap_or(0.0),
        conversion_pct,
        active_7d: activity.active_7d,
        active_30d: activity.active_30d,
        never_seen: activity.never_seen,
        tier_breakdown: TierBreakdown {
            free: counts.free,
            pro: counts.pro - counts.pro_trial,
            pro_trial: counts.pro_trial,
            teams: counts.teams,
            teams_trial: counts.teams_trial,
            business: counts.business,
        },
        signups_series,
        churn_series,
        recent_signups,
        recent_churn,
        promo_funnel,
        trials_activated_30d,
        trial_to_paid_30d,
    }))
}

// ─── Users list ───────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct UsersQuery {
    page: Option<i64>,
    limit: Option<i64>,
    search: Option<String>,
    tier: Option<String>,
    banned: Option<bool>,
    /// "exclude" (default), "only", "any".
    deleted: Option<String>,
    /// Whitelisted sort column: "created_at" (default) or "last_seen_on".
    sort: Option<String>,
    /// "desc" (default) or "asc".
    dir: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct UserListRow {
    id: Uuid,
    email: String,
    handle: String,
    subscription_tier: String,
    trial_ends_at: Option<DateTime<Utc>>,
    trial_used: bool,
    is_banned: bool,
    is_admin: bool,
    created_at: DateTime<Utc>,
    billing_customer_id: Option<String>,
    total_blob_bytes: Option<i64>,
    device_count: Option<i64>,
    last_churn_at: Option<DateTime<Utc>>,
    /// Coarse liveness date; NULL means the account has not been seen since
    /// `last_seen_on` shipped, which is not the same as dormant.
    last_seen_on: Option<chrono::NaiveDate>,
    deleted_at: Option<DateTime<Utc>>,
}

pub async fn list_users(
    State(pool): State<PgPool>,
    Query(params): Query<UsersQuery>,
) -> Result<Json<Value>, StatusCode> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).min(200);
    let offset = (page - 1) * limit;

    // deleted: "exclude" (default) / "only" / "any"
    let deleted_clause = match params.deleted.as_deref() {
        Some("only") => "AND u.deleted_at IS NOT NULL",
        Some("any") => "",
        _ => "AND u.deleted_at IS NULL",
    };

    // Sort column and direction are matched against a whitelist and never
    // interpolated from user input — the query is built with format!.
    let dir = match params.dir.as_deref() {
        None | Some("desc") => "DESC",
        Some("asc") => "ASC",
        Some(other) => {
            warn!(dir = %other, "Rejected unknown sort direction");
            return Err(StatusCode::BAD_REQUEST);
        }
    };
    // Every ordering ends in u.id: LIMIT/OFFSET paging over a non-unique key can
    // repeat or skip rows between pages when values tie, and last_seen_on ties
    // constantly (one date per day, plus every never-seen account sharing NULL).
    let order_clause = match params.sort.as_deref() {
        None | Some("created_at") => format!("u.created_at {dir}, u.id"),
        // NULLS LAST in both directions: a never-seen account is unknown, not
        // the oldest or the newest, and must not head either ordering.
        Some("last_seen_on") => {
            format!("u.last_seen_on {dir} NULLS LAST, u.created_at DESC, u.id")
        }
        Some(other) => {
            warn!(sort = %other, "Rejected unknown sort column");
            return Err(StatusCode::BAD_REQUEST);
        }
    };

    // Admins paste handles both bare and as `@name`; the email pattern must keep
    // any `@` (it is part of an address), so the handle pattern is normalized
    // separately rather than sharing $1.
    let handle_search = params.search.as_deref().map(crate::handles::normalize_handle);

    // One clause, two queries: the page and its total must filter identically or
    // the footer count contradicts the rows above it.
    let where_clause = format!(
        r#"
            ($1::text IS NULL
             OR u.email ILIKE '%' || $1 || '%'
             OR u.handle ILIKE '%' || $4 || '%')
            AND ($2::text IS NULL OR u.subscription_tier = $2)
            AND ($3::boolean IS NULL OR u.is_banned = $3)
            {deleted_clause}
        "#
    );

    let list_sql = format!(
        r#"
        SELECT
            u.id,
            u.email,
            u.handle,
            u.subscription_tier,
            u.trial_ends_at,
            u.trial_used,
            u.is_banned,
            u.is_admin,
            u.created_at,
            u.billing_customer_id,
            COALESCE(sb.total_blob_bytes, 0)::bigint AS total_blob_bytes,
            COALESCE(sb.device_count, 0)::bigint AS device_count,
            ce.last_churn_at,
            u.last_seen_on,
            u.deleted_at
        FROM users u
        LEFT JOIN (
            SELECT user_id,
                   SUM(size_bytes)::bigint AS total_blob_bytes,
                   COUNT(DISTINCT device_id)::bigint AS device_count
            FROM sync_blobs
            GROUP BY user_id
        ) sb ON sb.user_id = u.id
        LEFT JOIN (
            SELECT user_id, MAX(created_at) AS last_churn_at
            FROM churn_events
            GROUP BY user_id
        ) ce ON ce.user_id = u.id
        WHERE {where_clause}
        ORDER BY {order_clause}
        LIMIT $5 OFFSET $6
        "#
    );

    let rows = sqlx::query_as::<_, UserListRow>(&list_sql)
        .bind(&params.search)
        .bind(&params.tier)
        .bind(params.banned)
        .bind(&handle_search)
        .bind(limit)
        .bind(offset)
        .fetch_all(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to list users");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let count_sql = format!("SELECT COUNT(*) FROM users u WHERE {where_clause}");

    let total_row = sqlx::query_as::<_, (i64,)>(&count_sql)
        .bind(&params.search)
        .bind(&params.tier)
        .bind(params.banned)
        .bind(&handle_search)
        .fetch_one(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to count users");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(json!({
        "users": rows,
        "total": total_row.0,
        "page": page,
        "limit": limit,
    })))
}

// ─── User detail ──────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct UserDetail {
    id: Uuid,
    email: String,
    handle: String,
    account_id: Uuid,
    subscription_tier: String,
    trial_ends_at: Option<DateTime<Utc>>,
    trial_used: bool,
    is_banned: bool,
    is_admin: bool,
    ban_reason: Option<String>,
    banned_at: Option<DateTime<Utc>>,
    admin_notes: Option<String>,
    discount_pct: Option<i16>,
    billing_customer_id: Option<String>,
    billing_subscription_id: Option<String>,
    billing_provider: Option<String>,
    stripe_dashboard_url: Option<String>,
    billing_scheduled_tier: Option<String>,
    billing_scheduled_seats: Option<i32>,
    billing_scheduled_at: Option<DateTime<Utc>>,
    admin_override: bool,
    created_at: DateTime<Utc>,
    seat_count: Option<i32>,
    /// See `UserListRow::last_seen_on`.
    last_seen_on: Option<chrono::NaiveDate>,
    deleted_at: Option<DateTime<Utc>>,
    deletion_reason: Option<String>,
    deleted_by: Option<String>,
    two_factor_enabled: bool,
    email_verified: bool,
    email_verified_at: Option<DateTime<Utc>>,
    /// Set by the Resend webhook when mail to the address bounced.
    email_undeliverable_at: Option<DateTime<Utc>>,
    pro_trial_available: bool,
    teams_trial_available: bool,
}

pub async fn get_user(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<UserDetail>, StatusCode> {
    let user = sqlx::query_as::<_, UserDetail>(&format!(
        r#"
        SELECT id, email, handle, account_id, subscription_tier, trial_ends_at, trial_used,
               is_banned, is_admin, ban_reason, banned_at, admin_notes, discount_pct,
               billing_customer_id, billing_subscription_id, admin_override, created_at, seat_count,
               billing_provider, {} AS stripe_dashboard_url,
               billing_scheduled_tier, billing_scheduled_seats, billing_scheduled_at,
               last_seen_on, deleted_at, deletion_reason, deleted_by,
               email_verified, email_verified_at, email_undeliverable_at,
               pro_trial_available, teams_trial_available,
               {} AS two_factor_enabled
        FROM users WHERE id = $1
        "#,
        STRIPE_DASHBOARD_URL_SQL,
        crate::two_factor::ENABLED_SQL
    ))
    .bind(user_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to fetch user detail");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(user))
}

// ─── User patch ───────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PatchUserRequest {
    tier: Option<String>,
    trial_ends_at: Option<DateTime<Utc>>,
    clear_trial: Option<bool>,
    trial_used: Option<bool>,
    discount_pct: Option<i16>,
    admin_notes: Option<String>,
    admin_override: Option<bool>,
    seat_count: Option<i32>,
    /// `true` clears `seat_count` (NULL = no seat cap). An explicit `seat_count` wins.
    unlimited_seats: Option<bool>,
    /// `true` marks the email verified (keeping an earlier `email_verified_at`)
    /// for accounts whose mailbox cannot receive the link, e.g. store-review demo
    /// accounts. It also clears `email_undeliverable_at`: that flag only means
    /// something for an unverified address. `false` reverts to unverified.
    email_verified: Option<bool>,
    /// Grants or revokes the one-click 14-day trial offers shown in the app.
    pro_trial_available: Option<bool>,
    teams_trial_available: Option<bool>,
    /// Marks a staff account. It grants no rights: the admin API is gated by
    /// ADMIN_SECRET alone, and access tokens always carry `is_admin: false`.
    /// The server only uses it to keep the account out of the promo funnel
    /// figures in the overview; the admin dashboard also shows it and leaves
    /// staff accounts out of bulk bans.
    is_admin: Option<bool>,
}

pub async fn patch_user(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
    Json(body): Json<PatchUserRequest>,
) -> Result<StatusCode, StatusCode> {
    let current = sqlx::query_as::<_, (String,)>(
        "SELECT subscription_tier FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to fetch user for patch");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    let old_tier = current.0;

    if let Some(ref new_tier) = body.tier {
        let tier_order = |t: &str| match t {
            "business" => 3,
            "teams" => 2,
            "pro" => 1,
            _ => 0,
        };
        if tier_order(new_tier) < tier_order(&old_tier) {
            sqlx::query(
                "INSERT INTO churn_events (user_id, from_tier, to_tier, reason) VALUES ($1, $2, $3, 'admin')",
            )
            .bind(user_id)
            .bind(&old_tier)
            .bind(new_tier)
            .execute(&pool)
            .await
            .map_err(|e| {
                error!(error = %e, "Failed to record churn event");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        }
    }

    sqlx::query(
        r#"
        UPDATE users SET
            subscription_tier = COALESCE($1, subscription_tier),
            trial_ends_at = CASE
                WHEN $2 = TRUE THEN NULL
                WHEN $3::timestamptz IS NOT NULL THEN $3
                ELSE trial_ends_at
            END,
            trial_used = COALESCE($4, trial_used),
            discount_pct = COALESCE($5, discount_pct),
            admin_notes = COALESCE($6, admin_notes),
            admin_override = COALESCE($8, admin_override),
            seat_count = CASE
                WHEN $9::int IS NOT NULL THEN $9
                WHEN $13::boolean = TRUE THEN NULL
                WHEN seat_count IS NULL AND $1 IN ('teams', 'business')
                     AND subscription_tier NOT IN ('teams', 'business') THEN 3
                ELSE seat_count
            END,
            email_verified = COALESCE($10::boolean, email_verified),
            email_verified_at = CASE
                WHEN $10::boolean = TRUE THEN COALESCE(email_verified_at, now())
                WHEN $10::boolean = FALSE THEN NULL
                ELSE email_verified_at
            END,
            email_undeliverable_at = CASE
                WHEN $10::boolean = TRUE THEN NULL
                ELSE email_undeliverable_at
            END,
            pro_trial_available = COALESCE($11::boolean, pro_trial_available),
            teams_trial_available = COALESCE($12::boolean, teams_trial_available),
            is_admin = COALESCE($14::boolean, is_admin),
            updated_at = CASE WHEN $10::boolean IS NOT NULL THEN now() ELSE updated_at END
        WHERE id = $7
        "#,
    )
    .bind(&body.tier)
    .bind(body.clear_trial.unwrap_or(false))
    .bind(body.trial_ends_at)
    .bind(body.trial_used)
    .bind(body.discount_pct)
    .bind(&body.admin_notes)
    .bind(user_id)
    .bind(body.admin_override)
    .bind(body.seat_count)
    .bind(body.email_verified)
    .bind(body.pro_trial_available)
    .bind(body.teams_trial_available)
    .bind(body.unlimited_seats)
    .bind(body.is_admin)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to patch user");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    write_audit(
        &pool,
        &admin_email,
        Some(user_id),
        "patch_user",
        json!({
            "tier": body.tier,
            "trial_ends_at": body.trial_ends_at,
            "trial_used": body.trial_used,
            "discount_pct": body.discount_pct,
            "admin_override": body.admin_override,
            "seat_count": body.seat_count,
            "unlimited_seats": body.unlimited_seats,
            "email_verified": body.email_verified,
            "pro_trial_available": body.pro_trial_available,
            "teams_trial_available": body.teams_trial_available,
            "is_admin": body.is_admin,
            "old_tier": old_tier,
        }),
    )
    .await;

    notifier.notify(user_id, "token_invalidated".to_string());
    info!(admin = %admin_email, user = %user_id, "Admin patched user");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Ban / unban ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct BanRequest {
    reason: String,
}

pub async fn ban_user(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
    Json(body): Json<BanRequest>,
) -> Result<StatusCode, StatusCode> {
    let result = sqlx::query(
        "UPDATE users SET is_banned = TRUE, ban_reason = $1, banned_at = now() WHERE id = $2",
    )
    .bind(&body.reason)
    .bind(user_id)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to ban user");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    write_audit(
        &pool,
        &admin_email,
        Some(user_id),
        "ban",
        json!({"reason": body.reason}),
    )
    .await;

    notifier.notify_sessions_reset(user_id, None);
    info!(admin = %admin_email, user = %user_id, reason = %body.reason, "User banned");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unban_user(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let result = sqlx::query(
        "UPDATE users SET is_banned = FALSE, ban_reason = NULL, banned_at = NULL WHERE id = $1",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to unban user");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    write_audit(&pool, &admin_email, Some(user_id), "unban", json!({})).await;

    notifier.notify(user_id, "token_invalidated".to_string());
    info!(admin = %admin_email, user = %user_id, "User unbanned");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Two-factor reset ─────────────────────────────────────────────────────────

/// The only way back in for someone who lost both the authenticator and the recovery codes.
pub async fn clear_two_factor(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, "Failed to clear two-factor authentication");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let mut tx = pool.begin().await.map_err(failed)?;
    let cleared = crate::two_factor::clear(&mut tx, user_id).await.map_err(failed)?;
    tx.commit().await.map_err(failed)?;

    if !cleared {
        return Err(StatusCode::NOT_FOUND);
    }

    write_audit(&pool, &admin_email, Some(user_id), "clear_two_factor", json!({})).await;

    notifier.notify(user_id, "token_invalidated".to_string());
    info!(admin = %admin_email, user = %user_id, "Two-factor authentication cleared");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Sign-in security ─────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct UserSecurity {
    /// When the authenticator app was set up; None without one.
    totp_enabled_at: Option<DateTime<Utc>>,
    /// Set only while too many wrong codes keep the account from signing in;
    /// the stored timestamp outlives the lock, so a past one reads as None.
    totp_locked_until: Option<DateTime<Utc>>,
    /// Wrong second-factor attempts of any kind (app code, recovery code,
    /// passkey) since the last success. Drops to 0 when a lock starts.
    second_factor_failed_attempts: i32,
    passkeys: Vec<crate::passkeys::PasskeyInfo>,
    recovery_codes_left: i64,
    recovery_codes_total: i64,
}

/// How a user's second factors look, without any secret: the TOTP seed, the
/// passkey credentials and the recovery code hashes are never selected.
pub async fn get_user_security(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<UserSecurity>, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, user = %user_id, "Failed to load sign-in security");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let (totp_enabled_at, totp_locked_until, second_factor_failed_attempts) =
        sqlx::query_as::<_, (Option<DateTime<Utc>>, Option<DateTime<Utc>>, i32)>(
            "SELECT totp_enabled_at,
                    CASE WHEN totp_locked_until > now() THEN totp_locked_until END,
                    totp_failed_attempts
             FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&pool)
        .await
        .map_err(failed)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let passkeys = crate::passkeys::list(&pool, user_id).await.map_err(failed)?;
    let (recovery_codes_left, recovery_codes_total) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*) FILTER (WHERE used_at IS NULL), COUNT(*) FROM user_recovery_codes WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .map_err(failed)?;
    Ok(Json(UserSecurity {
        totp_enabled_at,
        totp_locked_until,
        second_factor_failed_attempts,
        passkeys,
        recovery_codes_left,
        recovery_codes_total,
    }))
}

// ─── Email delivery ───────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct UndeliverableRow {
    id: Uuid,
    email: String,
    handle: String,
    created_at: DateTime<Utc>,
    email_undeliverable_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct UndeliverableResponse {
    /// Whether this server can send email at all (EMAIL_PROVIDER, RESEND_API_KEY or SMTP_HOST).
    delivery_configured: bool,
    /// Unverified accounts whose address bounced (set by the Resend webhook), newest bounce first.
    users: Vec<UndeliverableRow>,
    /// All such accounts; more than `users.len()` past the limit of 500.
    total: i64,
}

pub async fn list_undeliverable(
    State(pool): State<PgPool>,
) -> Result<Json<UndeliverableResponse>, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, "Failed to list undeliverable addresses");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    // verify_email does not clear the flag, so a later proof hides the row here.
    const WHERE: &str =
        "email_undeliverable_at IS NOT NULL AND email_proven_at IS NULL AND deleted_at IS NULL";
    let users = sqlx::query_as::<_, UndeliverableRow>(&format!(
        "SELECT id, email, handle, created_at, email_undeliverable_at
         FROM users WHERE {WHERE}
         ORDER BY email_undeliverable_at DESC
         LIMIT 500"
    ))
    .fetch_all(&pool)
    .await
    .map_err(failed)?;
    let total = sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM users WHERE {WHERE}"))
        .fetch_one(&pool)
        .await
        .map_err(failed)?;
    Ok(Json(UndeliverableResponse {
        delivery_configured: crate::email::delivery_configured(),
        users,
        total,
    }))
}

/// Sends a fresh verification link, as the user's own "resend" does, but
/// without its rate limit and after clearing a bounce: an admin retries a
/// delivery the user can't, e.g. after a temporary mailbox problem.
/// `{"status":"sent"}`, or `{"status":"already_verified"}` with nothing sent;
/// 409 when the server can't send email, 502 when sending failed.
pub async fn resend_verification(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, user = %user_id, "Verification resend query failed");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let mut tx = pool.begin().await.map_err(failed)?;
    let (email, proven, bounced_at) = sqlx::query_as::<_, (String, bool, Option<DateTime<Utc>>)>(
        "SELECT email, email_proven_at IS NOT NULL, email_undeliverable_at
         FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?
    .ok_or(StatusCode::NOT_FOUND)?;

    if proven {
        return Ok(Json(json!({ "status": "already_verified" })));
    }
    if !crate::email::delivery_configured() {
        return Err(StatusCode::CONFLICT);
    }

    sqlx::query("UPDATE users SET email_undeliverable_at = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    let token = crate::routes::auth::issue_verification_token(&mut tx, user_id).await?;
    tx.commit().await.map_err(failed)?;

    // Audited either way: the new token already replaced the user's older link.
    let sent = crate::email::send_verification_email(&email, &token).await;
    let outcome = if sent.is_ok() { "sent" } else { "send_failed" };
    write_audit(
        &pool,
        &admin_email,
        Some(user_id),
        "resend_verification",
        json!({ "email": email, "outcome": outcome }),
    )
    .await;
    if let Err(e) = sent {
        error!(error = %e, user = %user_id, "Admin verification resend failed");
        // Nothing reached the user, so put the bounce back. COALESCE keeps a
        // fresher one the webhook may have written since the clear.
        if let Err(e) = sqlx::query(
            "UPDATE users SET email_undeliverable_at = COALESCE(email_undeliverable_at, $2) WHERE id = $1",
        )
        .bind(user_id)
        .bind(bounced_at)
        .execute(&pool)
        .await
        {
            error!(error = %e, user = %user_id, "Failed to restore the bounce flag");
        }
        return Err(StatusCode::BAD_GATEWAY);
    }
    info!(admin = %admin_email, user = %user_id, "Verification email resent by an admin");
    Ok(Json(json!({ "status": "sent" })))
}

// ─── Login sessions ───────────────────────────────────────────────────────────

async fn user_exists(pool: &PgPool, user_id: Uuid) -> Result<bool, StatusCode> {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(|e| {
            error!(error = %e, user = %user_id, "Failed to look up user");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

/// The user's live login sessions, one per signed-in device, newest activity
/// first. `current` is always false here: the admin is not one of the sessions.
pub async fn list_user_sessions(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<crate::routes::auth::SessionList>, StatusCode> {
    if !user_exists(&pool, user_id).await? {
        return Err(StatusCode::NOT_FOUND);
    }
    let sessions = crate::login_sessions::list(&pool, user_id, None)
        .await
        .map_err(|e| {
            error!(error = %e, user = %user_id, "Failed to list login sessions");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(Json(crate::routes::auth::SessionList { sessions }))
}

/// Signs one device out, the same way the user's own "sign out" does.
pub async fn end_user_session(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path((user_id, session_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    let ended = crate::login_sessions::end(&pool, user_id, session_id)
        .await
        .map_err(|e| {
            error!(error = %e, user = %user_id, "Failed to end login session");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if !ended {
        return Err(StatusCode::NOT_FOUND);
    }
    notifier.notify_login_sessions_ended(user_id, crate::sync_notifier::EndedSessions::One(session_id));
    write_audit(&pool, &admin_email, Some(user_id), "end_session", json!({ "session_id": session_id })).await;
    info!(admin = %admin_email, user = %user_id, session = %session_id, "Login session ended");
    Ok(StatusCode::NO_CONTENT)
}

/// Signs every device out, including tokens from before login sessions existed:
/// the token version moves on, so all refresh tokens stop working.
pub async fn end_all_user_sessions(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    if !user_exists(&pool, user_id).await? {
        return Err(StatusCode::NOT_FOUND);
    }
    crate::routes::auth::reset_sessions(&pool, user_id, crate::auth::CurrentSession(None)).await?;
    notifier.notify_sessions_reset(user_id, None);
    write_audit(&pool, &admin_email, Some(user_id), "end_all_sessions", json!({})).await;
    info!(admin = %admin_email, user = %user_id, "All login sessions ended");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Handles ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SetHandleRequest {
    handle: String,
}

pub async fn set_user_handle(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
    Json(body): Json<SetHandleRequest>,
) -> Result<StatusCode, StatusCode> {
    let handle = crate::handles::validate_custom_handle(&body.handle)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;

    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to open admin handle transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let current: String = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to read user for admin handle");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::NOT_FOUND)?;
    if current == handle {
        return Ok(StatusCode::NO_CONTENT);
    }
    crate::routes::users::set_handle(&mut tx, user_id, &current, &handle).await?;
    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit admin handle");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    write_audit(&pool, &admin_email, Some(user_id), "set_handle", json!({ "old": current, "new": handle })).await;
    notifier.notify(user_id, "token_invalidated".to_string());
    info!(admin = %admin_email, user = %user_id, "Admin set handle");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DeriveHandlesRequest {
    dry_run: bool,
}

#[derive(Serialize)]
pub struct DeriveRow {
    user_id: Uuid,
    email: String,
    old: String,
    new: Option<String>,
    reason: &'static str,
}

pub(crate) async fn derive_handles_for(
    pool: &PgPool,
    admin_email: &str,
    users: Vec<(Uuid, String, String, bool)>,
    dry_run: bool,
) -> Result<Vec<DeriveRow>, StatusCode> {
    use crate::handles::{derive_handle_candidate, handle_is_free, HandleError};
    let db_err = |e: sqlx::Error| {
        error!(error = %e, "Failed while deriving handles");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let mut claimed = std::collections::HashSet::new();
    let mut rows = Vec::with_capacity(users.len());

    for (user_id, email, old, verified) in users {
        let (new, mut reason) = if !verified {
            (None, "unverified")
        } else {
            match derive_handle_candidate(&email) {
                Err(HandleError::Reserved) => (None, "reserved"),
                Err(_) => (None, "invalid"),
                Ok(c) if c == old => (Some(c), "already"),
                Ok(c) if claimed.contains(&c) || !handle_is_free(pool, &c).await.map_err(db_err)? => (Some(c), "conflict"),
                Ok(c) => (Some(c), "ok"),
            }
        };
        if reason == "ok" {
            let candidate = new.clone().unwrap_or_default();
            claimed.insert(candidate.clone());
            if !dry_run {
                let mut tx = pool.begin().await.map_err(db_err)?;
                let live: Option<String> = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1 FOR UPDATE")
                    .bind(user_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db_err)?;
                if live.as_deref() != Some(old.as_str()) {
                    reason = if live.as_deref() == Some(candidate.as_str()) { "already" } else { "conflict" };
                } else {
                    match crate::routes::users::set_handle(&mut tx, user_id, &old, &candidate).await {
                        Ok(()) => {
                            tx.commit().await.map_err(db_err)?;
                            write_audit(
                                pool,
                                admin_email,
                                Some(user_id),
                                "set_handle",
                                json!({ "old": old, "new": candidate, "via": "derive" }),
                            )
                            .await;
                        }
                        Err(StatusCode::CONFLICT) => reason = "conflict",
                        Err(status) => return Err(status),
                    }
                }
            }
        }
        rows.push(DeriveRow { user_id, email, old, new, reason });
    }
    Ok(rows)
}

pub async fn derive_handles(
    State(pool): State<PgPool>,
    Extension(features): Extension<crate::features::Features>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Json(body): Json<DeriveHandlesRequest>,
) -> Result<Json<Vec<DeriveRow>>, StatusCode> {
    if !features.handles_from_email {
        return Err(StatusCode::CONFLICT);
    }
    let users: Vec<(Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT id, email, handle, email_verified FROM users WHERE deleted_at IS NULL ORDER BY created_at, id",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list users for handle derivation");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let rows = derive_handles_for(&pool, &admin_email, users, body.dry_run).await?;
    if !body.dry_run {
        let applied = rows.iter().filter(|r| r.reason == "ok").count();
        write_audit(&pool, &admin_email, None, "derive_handles", json!({ "applied": applied })).await;
        info!(admin = %admin_email, applied, "Admin derived handles from email");
    }
    Ok(Json(rows))
}

// ─── Delete / restore ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct DeleteQuery {
    /// When true, hard-delete immediately. Otherwise mark deleted_at (soft).
    force: Option<bool>,
}

#[derive(Deserialize)]
pub struct DeleteBody {
    reason: Option<String>,
}

/// DELETE /v1/admin/users/:id        → soft delete
/// DELETE /v1/admin/users/:id?force=true → hard delete (returns 409 if FK blocks)
pub async fn delete_user(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
    Query(q): Query<DeleteQuery>,
    Json(body): Json<DeleteBody>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let force = q.force.unwrap_or(false);

    let current = sqlx::query_as::<_, (String, Option<DateTime<Utc>>)>(
        "SELECT email, deleted_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to fetch user before delete");
        (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "fetch_failed"})))
    })?
    .ok_or((StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))))?;

    if force {
        // Hard delete. Only teams.owner_id (RESTRICT) still blocks it since
        // migration 061. Surface a structured 409 with the constraint name so
        // the dashboard can explain what blocks the purge.
        if let Err(e) = crate::routes::users::retire_public_key_if_wrapper(&pool, user_id).await {
            error!(error = %e, user = %user_id, "Failed to retire public key before hard delete");
            return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "delete_failed"}))));
        }
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;

        match result {
            Ok(r) if r.rows_affected() > 0 => {
                write_audit(
                    &pool,
                    &admin_email,
                    None, // target is gone — store id in detail instead
                    "delete_user_force",
                    json!({
                        "user_id": user_id,
                        "email": current.0,
                        "reason": body.reason,
                    }),
                )
                .await;
                notifier.notify(user_id, "token_invalidated".to_string());
                info!(admin = %admin_email, user = %user_id, "User hard-deleted");
                Ok((StatusCode::NO_CONTENT, Json(json!({}))))
            }
            Ok(_) => Err((StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})))),
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23503") => {
                let constraint = db_err.constraint().unwrap_or("unknown").to_string();
                error!(constraint = %constraint, user = %user_id, "Hard delete blocked by FK");
                Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "fk_blocks_delete",
                        "constraint": constraint,
                        "message": "User cannot be hard-deleted while referenced by other rows. Soft-delete instead or remove the references first.",
                    })),
                ))
            }
            Err(e) => {
                error!(error = %e, "Hard delete failed");
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "delete_failed"})),
                ))
            }
        }
    } else {
        // Soft delete: mark deleted_at, lock the account. PII intact for restore.
        if current.1.is_some() {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({"error": "already_deleted"})),
            ));
        }

        sqlx::query(
            "UPDATE users SET deleted_at = now(), deletion_reason = $1, deleted_by = $2 WHERE id = $3",
        )
        .bind(body.reason.as_deref())
        .bind(&admin_email)
        .bind(user_id)
        .execute(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to soft-delete user");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "delete_failed"})))
        })?;

        write_audit(
            &pool,
            &admin_email,
            Some(user_id),
            "delete_user_soft",
            json!({"reason": body.reason, "email": current.0}),
        )
        .await;

        notifier.notify_sessions_reset(user_id, None);
        info!(admin = %admin_email, user = %user_id, "User soft-deleted");
        Ok((StatusCode::NO_CONTENT, Json(json!({}))))
    }
}

/// POST /v1/admin/users/:id/restore — clear deleted_at within grace period.
/// 409 once the purge released the email, since the address may belong to someone else.
pub async fn restore_user(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let result = sqlx::query(&format!(
        "UPDATE users SET deleted_at = NULL, deletion_reason = NULL, deleted_by = NULL
         WHERE id = $1 AND deleted_at IS NOT NULL AND email <> {RELEASED_EMAIL}"
    ))
    .bind(user_id)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to restore user");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if result.rows_affected() == 0 {
        let released: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND email = {RELEASED_EMAIL})"
        ))
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to check restore target");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        return Err(if released { StatusCode::CONFLICT } else { StatusCode::NOT_FOUND });
    }

    write_audit(&pool, &admin_email, Some(user_id), "restore_user", json!({})).await;
    info!(admin = %admin_email, user = %user_id, "User restored");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Extend trial ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ExtendTrialRequest {
    days: i64,
}

pub async fn extend_trial(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(user_id): Path<Uuid>,
    Json(body): Json<ExtendTrialRequest>,
) -> Result<StatusCode, StatusCode> {
    let result = sqlx::query(
        r#"
        UPDATE users SET
            trial_ends_at = GREATEST(COALESCE(trial_ends_at, now()), now()) + ($1 * interval '1 day'),
            trial_used = FALSE
        WHERE id = $2
        "#,
    )
    .bind(body.days)
    .bind(user_id)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to extend trial");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    write_audit(
        &pool,
        &admin_email,
        Some(user_id),
        "extend_trial",
        json!({"days": body.days}),
    )
    .await;

    notifier.notify(user_id, "token_invalidated".to_string());
    info!(admin = %admin_email, user = %user_id, days = body.days, "Trial extended");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Devices ──────────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct DeviceRow {
    device_id: String,
    size_bytes: i32,
    updated_at: DateTime<Utc>,
    metadata: Option<Value>,
}

pub async fn list_devices(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Vec<DeviceRow>>, StatusCode> {
    let rows = sqlx::query_as::<_, DeviceRow>(
        "SELECT device_id, size_bytes, updated_at, metadata FROM sync_blobs WHERE user_id = $1 ORDER BY updated_at DESC",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list devices");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(rows))
}

// ─── Feature flags ────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct FlagRow {
    flag: String,
    enabled: bool,
    set_by: String,
    set_at: DateTime<Utc>,
}

pub async fn list_flags(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Vec<FlagRow>>, StatusCode> {
    let rows = sqlx::query_as::<_, FlagRow>(
        "SELECT flag, enabled, set_by, set_at FROM user_feature_flags WHERE user_id = $1 ORDER BY flag",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list flags");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct SetFlagRequest {
    enabled: bool,
}

pub async fn set_flag(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Path((user_id, flag)): Path<(Uuid, String)>,
    Json(body): Json<SetFlagRequest>,
) -> Result<StatusCode, StatusCode> {
    sqlx::query(
        r#"
        INSERT INTO user_feature_flags (user_id, flag, enabled, set_by)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (user_id, flag) DO UPDATE SET enabled = $3, set_by = $4, set_at = now()
        "#,
    )
    .bind(user_id)
    .bind(&flag)
    .bind(body.enabled)
    .bind(&admin_email)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to set flag");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    write_audit(
        &pool,
        &admin_email,
        Some(user_id),
        "set_flag",
        json!({"flag": flag, "enabled": body.enabled}),
    )
    .await;

    info!(admin = %admin_email, user = %user_id, flag = %flag, enabled = body.enabled, "Feature flag set");
    Ok(StatusCode::NO_CONTENT)
}

// ─── Churn history ────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct ChurnRow {
    id: Uuid,
    user_id: Uuid,
    from_tier: String,
    to_tier: String,
    reason: Option<String>,
    created_at: DateTime<Utc>,
}

pub async fn list_user_churn(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Vec<ChurnRow>>, StatusCode> {
    let rows = sqlx::query_as::<_, ChurnRow>(
        "SELECT id, user_id, from_tier, to_tier, reason, created_at FROM churn_events WHERE user_id = $1 ORDER BY created_at DESC",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list user churn");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(rows))
}

// ─── Audit log ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AuditQuery {
    target_id: Option<Uuid>,
    limit: Option<i64>,
    /// Exact action name, e.g. `ban`.
    action: Option<String>,
    admin_email: Option<String>,
    /// Inclusive lower and exclusive upper bound on `created_at`.
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    /// Keyset cursor: the `created_at` and `id` of the last row of the previous page.
    before: Option<DateTime<Utc>>,
    before_id: Option<Uuid>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditRow {
    id: Uuid,
    admin_email: String,
    target_id: Option<Uuid>,
    action: String,
    detail: Value,
    created_at: DateTime<Utc>,
}

/// Newest first. Every filter is optional; a page continues after `before`/`before_id`.
pub async fn list_audit_log(
    State(pool): State<PgPool>,
    Query(params): Query<AuditQuery>,
) -> Result<Json<Vec<AuditRow>>, StatusCode> {
    let limit = params.limit.unwrap_or(100).clamp(1, 500);

    // `id` breaks ties between rows written in the same instant, so paging never
    // skips or repeats one. Without `before_id` the cursor is the time alone.
    let rows = sqlx::query_as::<_, AuditRow>(
        r#"
        SELECT id, admin_email, target_id, action, detail, created_at
        FROM admin_audit_log
        WHERE ($1::uuid IS NULL OR target_id = $1)
          AND ($2::text IS NULL OR action = $2)
          AND ($3::text IS NULL OR admin_email = $3)
          AND ($4::timestamptz IS NULL OR created_at >= $4)
          AND ($5::timestamptz IS NULL OR created_at < $5)
          AND ($6::timestamptz IS NULL
               OR created_at < $6
               OR ($7::uuid IS NOT NULL AND created_at = $6 AND id < $7))
        ORDER BY created_at DESC, id DESC
        LIMIT $8
        "#,
    )
    .bind(params.target_id)
    .bind(params.action.as_deref().filter(|s| !s.is_empty()))
    .bind(params.admin_email.as_deref().filter(|s| !s.is_empty()))
    .bind(params.from)
    .bind(params.to)
    .bind(params.before)
    .bind(params.before_id)
    .bind(limit)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list audit log");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(rows))
}

#[derive(Serialize)]
pub struct AuditFacets {
    actions: Vec<String>,
    admins: Vec<String>,
}

/// The values the audit log can be filtered by, for the dashboard's pickers.
pub async fn audit_log_facets(State(pool): State<PgPool>) -> Result<Json<AuditFacets>, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, "Failed to list audit log facets");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let actions = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT action FROM admin_audit_log ORDER BY action",
    )
    .fetch_all(&pool)
    .await
    .map_err(failed)?;
    let admins = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT admin_email FROM admin_audit_log ORDER BY admin_email",
    )
    .fetch_all(&pool)
    .await
    .map_err(failed)?;
    Ok(Json(AuditFacets { actions, admins }))
}

// ─── Global churn ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ChurnQuery {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

pub async fn list_churn(
    State(pool): State<PgPool>,
    Query(params): Query<ChurnQuery>,
) -> Result<Json<Vec<ChurnRow>>, StatusCode> {
    let from = params.from.unwrap_or_else(|| Utc::now() - Duration::days(30));
    let to = params.to.unwrap_or_else(Utc::now);

    let rows = sqlx::query_as::<_, ChurnRow>(
        r#"
        SELECT id, user_id, from_tier, to_tier, reason, created_at
        FROM churn_events
        WHERE created_at >= $1 AND created_at <= $2
        ORDER BY created_at DESC
        "#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list churn events");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(rows))
}

// ─── Presence (live online users) ─────────────────────────────────────────────

#[derive(Serialize)]
pub struct PresenceResponse {
    online: Vec<Uuid>,
    count: usize,
}

/// GET /v1/admin/presence — users teammates were last told are online.
pub async fn get_presence(State(pool): State<PgPool>) -> Result<Json<PresenceResponse>, StatusCode> {
    let online = crate::presence::online_users(&pool).await.map_err(|e| {
        error!(error = %e, "Failed to read presence");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let count = online.len();
    Ok(Json(PresenceResponse { online, count }))
}

// ─── CSV export ───────────────────────────────────────────────────────────────

pub async fn export_users_csv(State(pool): State<PgPool>) -> Result<Response<Body>, StatusCode> {
    type CsvRow = (
        Uuid,
        String,
        String,
        String,
        Option<DateTime<Utc>>,
        bool,
        bool,
        DateTime<Utc>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows = sqlx::query_as::<_, CsvRow>(&format!(
        r#"
        SELECT u.id, u.email, u.handle, u.subscription_tier, u.trial_ends_at, u.trial_used, u.is_banned,
               u.created_at, u.billing_customer_id, u.billing_provider, u.billing_subscription_id,
               {STRIPE_DASHBOARD_URL_SQL}
        FROM users u
        ORDER BY u.created_at DESC
        "#
    ))
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to fetch users for CSV export");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let mut csv = String::from(
        "id,email,handle,tier,trial_ends_at,trial_used,is_banned,created_at,billing_customer_id,billing_provider,billing_subscription_id,stripe_dashboard_url\n",
    );
    for row in rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{}\n",
            row.0,
            row.1,
            row.2,
            row.3,
            row.4.map(|t| t.to_rfc3339()).unwrap_or_default(),
            row.5,
            row.6,
            row.7.to_rfc3339(),
            row.8.unwrap_or_default(),
            row.9.unwrap_or_default(),
            row.10.unwrap_or_default(),
            row.11.unwrap_or_default(),
        ));
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/csv")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"users.csv\"",
        )
        .body(Body::from(csv))
        .unwrap())
}

// ─── Handler-body characterization tests ──────────────────────────────────────

#[cfg(test)]
mod admin_handler_tests {
    //! DB-backed characterization of the admin handler bodies. These handlers
    //! carry no inline authz — the admin surface is gated by the `require_admin_key`
    //! middleware (covered separately). Here we invoke each handler directly and
    //! assert (a) the DB row mutation and (b) the returned StatusCode, including
    //! not-found / conflict paths. Requires `TEST_DATABASE_URL`; otherwise skips.
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_team, seed_user, set_user_tier, set_user_trial};

    fn admin() -> Extension<AdminEmail> {
        Extension(AdminEmail("admin@test.local".to_string()))
    }

    fn notifier() -> Extension<SyncNotifier> {
        Extension(SyncNotifier::new())
    }

    async fn banned_row(pool: &PgPool, id: Uuid) -> (bool, Option<String>, Option<DateTime<Utc>>) {
        sqlx::query_as::<_, (bool, Option<String>, Option<DateTime<Utc>>)>(
            "SELECT is_banned, ban_reason, banned_at FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn tier_of(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar::<_, String>("SELECT subscription_tier FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn seats_of(pool: &PgPool, id: Uuid) -> Option<i32> {
        sqlx::query_scalar::<_, Option<i32>>("SELECT seat_count FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn trial_of(pool: &PgPool, id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT trial_ends_at FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn deleted_at_of(pool: &PgPool, id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>("SELECT deleted_at FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn user_exists(pool: &PgPool, id: Uuid) -> bool {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn churn_rows(pool: &PgPool, id: Uuid) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT from_tier, to_tier, reason FROM churn_events WHERE user_id = $1",
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    fn patch_defaults() -> PatchUserRequest {
        PatchUserRequest {
            tier: None,
            trial_ends_at: None,
            clear_trial: None,
            trial_used: None,
            discount_pct: None,
            admin_notes: None,
            admin_override: None,
            seat_count: None,
            unlimited_seats: None,
            email_verified: None,
            pro_trial_available: None,
            teams_trial_available: None,
            is_admin: None,
        }
    }

    // ── Ban / unban ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn ban_user_sets_banned_flag_reason_and_timestamp() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = ban_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(BanRequest {
                reason: "spam".to_string(),
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let (is_banned, reason, banned_at) = banned_row(&pool, user).await;
        assert!(is_banned);
        assert_eq!(reason.as_deref(), Some("spam"));
        assert!(banned_at.is_some());
    }

    fn ends_every_login_session(events: &mut tokio::sync::broadcast::Receiver<crate::sync_notifier::SyncEvent>, user: Uuid) -> bool {
        std::iter::from_fn(|| events.try_recv().ok()).any(|e| {
            matches!(e, crate::sync_notifier::SyncEvent::LoginSessionsEnded {
                user_id,
                ended: crate::sync_notifier::EndedSessions::AllBut(None),
            } if user_id == user)
        })
    }

    #[tokio::test]
    async fn banning_closes_the_users_live_connections() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();

        ban_user(State(pool.clone()), admin(), Extension(notifier), Path(user), Json(BanRequest { reason: "spam".to_string() }))
            .await
            .unwrap();

        assert!(ends_every_login_session(&mut events, user));
    }

    #[tokio::test]
    async fn soft_deleting_closes_the_users_live_connections() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();

        let _ = delete_user(
            State(pool.clone()),
            admin(),
            Extension(notifier),
            Path(user),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody { reason: None }),
        )
        .await
        .expect("soft delete ok");

        assert!(ends_every_login_session(&mut events, user));
    }

    #[tokio::test]
    async fn ban_user_not_found_for_unknown_user() {
        let pool = test_pool_or_skip!();

        let res = ban_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(Uuid::new_v4()),
            Json(BanRequest {
                reason: "spam".to_string(),
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unban_user_clears_banned_flag_reason_and_timestamp() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        ban_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(BanRequest {
                reason: "spam".to_string(),
            }),
        )
        .await
        .unwrap();

        let res = unban_user(State(pool.clone()), admin(), notifier(), Path(user)).await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let (is_banned, reason, banned_at) = banned_row(&pool, user).await;
        assert!(!is_banned);
        assert!(reason.is_none());
        assert!(banned_at.is_none());
    }

    #[tokio::test]
    async fn unban_user_not_found_for_unknown_user() {
        let pool = test_pool_or_skip!();

        let res = unban_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(Uuid::new_v4()),
        )
        .await;

        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    // ── Tier override / seat grants (patch_user) ─────────────────────────────

    #[tokio::test]
    async fn patch_user_updates_tier_and_defaults_seats_for_teams() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await; // seeds tier 'free', seat_count NULL

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                tier: Some("teams".to_string()),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(tier_of(&pool, user).await, "teams");
        // NULL seat_count with a teams/business tier defaults to 3.
        assert_eq!(seats_of(&pool, user).await, Some(3));
    }

    async fn patch_seats(pool: &PgPool, user: Uuid, req: PatchUserRequest) {
        let res = patch_user(State(pool.clone()), admin(), notifier(), Path(user), Json(req)).await;
        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
    }

    async fn set_tier_and_seats(pool: &PgPool, user: Uuid, tier: &str, seats: Option<i32>) {
        sqlx::query("UPDATE users SET subscription_tier = $1, seat_count = $2 WHERE id = $3")
            .bind(tier)
            .bind(seats)
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn patch_user_keeps_unlimited_seats_on_plain_save() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_tier_and_seats(&pool, user, "business", None).await;

        patch_seats(&pool, user, PatchUserRequest { admin_notes: Some("note".into()), ..patch_defaults() }).await;
        assert_eq!(seats_of(&pool, user).await, None);

        patch_seats(&pool, user, PatchUserRequest { tier: Some("business".into()), ..patch_defaults() }).await;
        assert_eq!(seats_of(&pool, user).await, None);

        patch_seats(&pool, user, PatchUserRequest { tier: Some("teams".into()), ..patch_defaults() }).await;
        assert_eq!(seats_of(&pool, user).await, None);
    }

    #[tokio::test]
    async fn patch_user_sets_unlimited_seats() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_tier_and_seats(&pool, user, "teams", Some(5)).await;

        patch_seats(&pool, user, PatchUserRequest { unlimited_seats: Some(true), ..patch_defaults() }).await;
        assert_eq!(seats_of(&pool, user).await, None);
        let audit: Value = sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'patch_user'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit["unlimited_seats"], json!(true));

        let fresh = seed_user(&pool).await;
        patch_seats(
            &pool,
            fresh,
            PatchUserRequest { tier: Some("business".into()), unlimited_seats: Some(true), ..patch_defaults() },
        )
        .await;
        assert_eq!(seats_of(&pool, fresh).await, None);

        patch_seats(
            &pool,
            user,
            PatchUserRequest { unlimited_seats: Some(false), seat_count: Some(8), ..patch_defaults() },
        )
        .await;
        assert_eq!(seats_of(&pool, user).await, Some(8));
    }

    #[tokio::test]
    async fn patch_user_defaults_three_seats_when_upgrading_to_teams() {
        let pool = test_pool_or_skip!();
        for from in ["free", "pro"] {
            for to in ["teams", "business"] {
                let user = seed_user(&pool).await;
                set_tier_and_seats(&pool, user, from, None).await;
                patch_seats(&pool, user, PatchUserRequest { tier: Some(to.into()), ..patch_defaults() }).await;
                assert_eq!(seats_of(&pool, user).await, Some(3), "{from} -> {to}");
            }
        }
    }

    #[tokio::test]
    async fn patch_user_sets_explicit_seat_count() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                seat_count: Some(7),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(seats_of(&pool, user).await, Some(7));
    }

    #[tokio::test]
    async fn patch_user_downgrade_records_churn_event() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_user_tier(&pool, user, "business").await;

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                tier: Some("free".to_string()),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(tier_of(&pool, user).await, "free");
        let churn = churn_rows(&pool, user).await;
        assert_eq!(churn.len(), 1);
        assert_eq!(churn[0].0, "business");
        assert_eq!(churn[0].1, "free");
        assert_eq!(churn[0].2.as_deref(), Some("admin"));
    }

    #[tokio::test]
    async fn patch_user_upgrade_records_no_churn_event() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await; // 'free'

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                tier: Some("pro".to_string()),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(tier_of(&pool, user).await, "pro");
        assert!(churn_rows(&pool, user).await.is_empty());
    }

    #[tokio::test]
    async fn patch_user_clear_trial_nulls_trial_ends_at() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        set_user_trial(&pool, user, 30).await;
        assert!(trial_of(&pool, user).await.is_some());

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                clear_trial: Some(true),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert!(trial_of(&pool, user).await.is_none());
    }

    async fn email_verification_of(
        pool: &PgPool,
        id: Uuid,
    ) -> (bool, Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        sqlx::query_as::<_, (bool, Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(
            "SELECT email_verified, email_verified_at, email_undeliverable_at FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn patch_email_verified(pool: &PgPool, id: Uuid, verified: bool) -> StatusCode {
        patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(id),
            Json(PatchUserRequest {
                email_verified: Some(verified),
                ..patch_defaults()
            }),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn patch_user_marks_email_verified_and_clears_undeliverable() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        sqlx::query("UPDATE users SET email_undeliverable_at = now() WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(patch_email_verified(&pool, user, true).await, StatusCode::NO_CONTENT);

        let (verified, verified_at, undeliverable_at) = email_verification_of(&pool, user).await;
        assert!(verified);
        assert!(verified_at.is_some());
        assert!(undeliverable_at.is_none());

        let detail = get_user(State(pool.clone()), Path(user)).await.expect("get user").0;
        let body = serde_json::to_value(&detail).expect("serialize detail");
        assert_eq!(body["email_verified"], json!(true));
        assert!(body["email_verified_at"].is_string());

        let audit: Value = sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'patch_user'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit["email_verified"], json!(true));
    }

    #[tokio::test]
    async fn patch_user_reverifying_keeps_original_verified_at() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        sqlx::query(
            "UPDATE users SET email_verified = TRUE, email_verified_at = now() - interval '1 day' WHERE id = $1",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        let (_, before, _) = email_verification_of(&pool, user).await;

        assert_eq!(patch_email_verified(&pool, user, true).await, StatusCode::NO_CONTENT);

        let (verified, after, _) = email_verification_of(&pool, user).await;
        assert!(verified);
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn patch_user_marks_email_unverified() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        assert_eq!(patch_email_verified(&pool, user, true).await, StatusCode::NO_CONTENT);

        assert_eq!(patch_email_verified(&pool, user, false).await, StatusCode::NO_CONTENT);

        let (verified, verified_at, _) = email_verification_of(&pool, user).await;
        assert!(!verified);
        assert!(verified_at.is_none());
    }

    async fn trial_offers_of(pool: &PgPool, id: Uuid) -> (bool, bool) {
        sqlx::query_as::<_, (bool, bool)>(
            "SELECT pro_trial_available, teams_trial_available FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn patch_offers(pool: &PgPool, id: Uuid, pro: Option<bool>, teams: Option<bool>) {
        let status = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(id),
            Json(PatchUserRequest {
                pro_trial_available: pro,
                teams_trial_available: teams,
                ..patch_defaults()
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn patch_user_grants_and_revokes_trial_offers() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        assert_eq!(trial_offers_of(&pool, user).await, (false, false));

        patch_offers(&pool, user, Some(true), Some(true)).await;
        assert_eq!(trial_offers_of(&pool, user).await, (true, true));

        let detail = get_user(State(pool.clone()), Path(user)).await.expect("get user").0;
        let body = serde_json::to_value(&detail).expect("serialize detail");
        assert_eq!(body["pro_trial_available"], json!(true));
        assert_eq!(body["teams_trial_available"], json!(true));

        let audit: Value = sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'patch_user'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit["pro_trial_available"], json!(true));
        assert_eq!(audit["teams_trial_available"], json!(true));

        patch_offers(&pool, user, Some(false), None).await;
        assert_eq!(trial_offers_of(&pool, user).await, (false, true));
    }

    #[tokio::test]
    async fn patch_user_without_trial_offers_leaves_them_alone() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        patch_offers(&pool, user, Some(true), Some(true)).await;

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                seat_count: Some(4),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(trial_offers_of(&pool, user).await, (true, true));
    }

    #[tokio::test]
    async fn patch_user_without_email_verified_leaves_it_alone() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        assert_eq!(patch_email_verified(&pool, user, true).await, StatusCode::NO_CONTENT);
        let before = email_verification_of(&pool, user).await;

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(PatchUserRequest {
                seat_count: Some(4),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(email_verification_of(&pool, user).await, before);
    }

    #[tokio::test]
    async fn patch_user_not_found_for_unknown_user() {
        let pool = test_pool_or_skip!();

        let res = patch_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(Uuid::new_v4()),
            Json(PatchUserRequest {
                tier: Some("pro".to_string()),
                ..patch_defaults()
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    // ── Extend trial ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn extend_trial_sets_future_trial_ends_at_and_clears_used() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = extend_trial(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Json(ExtendTrialRequest { days: 14 }),
        )
        .await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let ends = trial_of(&pool, user).await.expect("trial set");
        let delta = ends - Utc::now();
        assert!(
            delta > Duration::days(13) && delta < Duration::days(15),
            "trial should end ~14 days out, got {delta}"
        );
        let used = sqlx::query_scalar::<_, bool>("SELECT trial_used FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!used);
    }

    #[tokio::test]
    async fn extend_trial_not_found_for_unknown_user() {
        let pool = test_pool_or_skip!();

        let res = extend_trial(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(Uuid::new_v4()),
            Json(ExtendTrialRequest { days: 14 }),
        )
        .await;

        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    // ── Feature flags ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn set_flag_inserts_then_upserts() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = set_flag(
            State(pool.clone()),
            admin(),
            Path((user, "beta".to_string())),
            Json(SetFlagRequest { enabled: true }),
        )
        .await;
        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let enabled = sqlx::query_scalar::<_, bool>(
            "SELECT enabled FROM user_feature_flags WHERE user_id = $1 AND flag = 'beta'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(enabled);

        let res = set_flag(
            State(pool.clone()),
            admin(),
            Path((user, "beta".to_string())),
            Json(SetFlagRequest { enabled: false }),
        )
        .await;
        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let (enabled, count) = sqlx::query_as::<_, (bool, i64)>(
            "SELECT bool_or(enabled), COUNT(*) FROM user_feature_flags WHERE user_id = $1 AND flag = 'beta'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!enabled);
        assert_eq!(count, 1); // upsert, not a second row
    }

    // ── Delete / restore ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn delete_user_soft_marks_deleted_at() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody {
                reason: Some("cleanup".to_string()),
            }),
        )
        .await;

        let (status, _) = res.expect("soft delete ok");
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(deleted_at_of(&pool, user).await.is_some());
        assert!(user_exists(&pool, user).await); // soft, row still present
    }

    #[tokio::test]
    async fn delete_user_soft_conflict_when_already_deleted() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let (_, _body) = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody { reason: None }),
        )
        .await
        .expect("first soft delete ok");

        let res = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody { reason: None }),
        )
        .await;

        let (status, _) = res.expect_err("second delete should conflict");
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn delete_user_not_found_for_unknown_user() {
        let pool = test_pool_or_skip!();

        let res = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(Uuid::new_v4()),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody { reason: None }),
        )
        .await;

        let (status, _) = res.expect_err("unknown user should 404");
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_user_force_hard_deletes_row() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Query(DeleteQuery { force: Some(true) }),
            Json(DeleteBody { reason: None }),
        )
        .await;

        let (status, _) = res.expect("hard delete ok");
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!user_exists(&pool, user).await); // row gone
    }

    #[tokio::test]
    async fn delete_user_force_conflict_when_referenced_by_fk() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        seed_team(&pool, owner).await; // teams.owner_id FK RESTRICT blocks the purge

        let res = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(owner),
            Query(DeleteQuery { force: Some(true) }),
            Json(DeleteBody { reason: None }),
        )
        .await;

        let (status, _) = res.expect_err("fk should block hard delete");
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(user_exists(&pool, owner).await); // still present
    }

    #[tokio::test]
    async fn restore_user_clears_deleted_at() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let (_, _body) = delete_user(
            State(pool.clone()),
            admin(),
            notifier(),
            Path(user),
            Query(DeleteQuery { force: None }),
            Json(DeleteBody { reason: None }),
        )
        .await
        .expect("soft delete ok");
        assert!(deleted_at_of(&pool, user).await.is_some());

        let res = restore_user(State(pool.clone()), admin(), Path(user)).await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        assert!(deleted_at_of(&pool, user).await.is_none());
    }

    #[tokio::test]
    async fn restore_user_conflict_once_purge_released_the_email() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        seed_team(&pool, owner).await;
        sqlx::query("UPDATE users SET deleted_at = now() - INTERVAL '31 days' WHERE id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .expect("soft-delete past grace");
        crate::user_purge::purge_expired(&pool, 30).await.expect("purge");

        let res = restore_user(State(pool.clone()), admin(), Path(owner)).await;

        assert_eq!(res.unwrap_err(), StatusCode::CONFLICT);
        assert!(deleted_at_of(&pool, owner).await.is_some());
    }

    #[tokio::test]
    async fn delete_user_force_succeeds_after_soft_delete() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        for force in [None, Some(true)] {
            let _ = delete_user(
                State(pool.clone()),
                admin(),
                notifier(),
                Path(user),
                Query(DeleteQuery { force }),
                Json(DeleteBody { reason: None }),
            )
            .await
            .expect("delete ok");
        }

        assert!(!user_exists(&pool, user).await);
    }

    #[tokio::test]
    async fn restore_user_not_found_when_not_deleted() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await; // never deleted

        let res = restore_user(State(pool.clone()), admin(), Path(user)).await;

        // No matching row (WHERE deleted_at IS NOT NULL) → rows_affected 0 → 404.
        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    // ── last_seen_on surfacing ───────────────────────────────────────────────
    // These hold the last_seen lock: they write last_seen_on, and the activity
    // count tests assert on before/after deltas of whole-table aggregates.

    fn users_query(search: &str) -> Query<UsersQuery> {
        Query(UsersQuery {
            page: None,
            limit: None,
            search: Some(search.to_string()),
            tier: None,
            banned: None,
            deleted: None,
            sort: None,
            dir: None,
        })
    }

    /// Seed a user whose email carries `tag`, so a test can select exactly its
    /// own rows out of a shared database via the `search` filter.
    async fn seed_tagged_user(pool: &PgPool, tag: &str, name: &str, seen_days_ago: Option<i32>) -> Uuid {
        let id = Uuid::new_v4();
        let handle = crate::handles::generate_unique_handle(pool)
            .await
            .expect("generate handle");
        sqlx::query(
            "INSERT INTO users (id, email, account_id, auth_hash, public_key, last_seen_on, handle)
             VALUES ($1, $2, $3, 'test-hash', 'test-pubkey',
                     CASE WHEN $4::int IS NULL THEN NULL ELSE current_date - $4::int END, $5)",
        )
        .bind(id)
        .bind(format!("{name}-{tag}@test.local"))
        .bind(Uuid::new_v4())
        .bind(seen_days_ago)
        .bind(&handle)
        .execute(pool)
        .await
        .expect("seed tagged user");
        id
    }

    async fn listed_ids(pool: &PgPool, q: Query<UsersQuery>) -> Vec<String> {
        let body = list_users(State(pool.clone()), q).await.expect("list users").0;
        body["users"]
            .as_array()
            .expect("users array")
            .iter()
            .map(|u| u["id"].as_str().expect("id").to_string())
            .collect()
    }

    fn sorted_query(search: &str, sort: &str, dir: &str) -> Query<UsersQuery> {
        let mut q = users_query(search);
        q.0.sort = Some(sort.to_string());
        q.0.dir = Some(dir.to_string());
        q
    }

    #[tokio::test]
    async fn list_users_sorted_by_last_seen_desc_puts_recent_first_nulls_last() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let tag = Uuid::new_v4().to_string();
        let recent = seed_tagged_user(&pool, &tag, "recent", Some(0)).await;
        let older = seed_tagged_user(&pool, &tag, "older", Some(40)).await;
        let never = seed_tagged_user(&pool, &tag, "never", None).await;

        let ids = listed_ids(&pool, sorted_query(&tag, "last_seen_on", "desc")).await;

        assert_eq!(
            ids,
            vec![recent.to_string(), older.to_string(), never.to_string()],
            "never-seen sorts last, not as the most recent"
        );
    }

    #[tokio::test]
    async fn list_users_sorted_by_last_seen_asc_puts_oldest_first_nulls_last() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let tag = Uuid::new_v4().to_string();
        let recent = seed_tagged_user(&pool, &tag, "recent", Some(0)).await;
        let older = seed_tagged_user(&pool, &tag, "older", Some(40)).await;
        let never = seed_tagged_user(&pool, &tag, "never", None).await;

        let ids = listed_ids(&pool, sorted_query(&tag, "last_seen_on", "asc")).await;

        assert_eq!(
            ids,
            vec![older.to_string(), recent.to_string(), never.to_string()],
            "oldest first for stale-hunting; unknown still sorts last, not first"
        );
    }

    #[tokio::test]
    async fn list_users_rejects_unknown_sort_column() {
        let pool = test_pool_or_skip!();

        let res = list_users(State(pool.clone()), sorted_query("nobody", "email; DROP TABLE users", "desc")).await;

        assert_eq!(res.unwrap_err(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn list_users_rejects_unknown_sort_direction() {
        let pool = test_pool_or_skip!();

        let res = list_users(State(pool.clone()), sorted_query("nobody", "last_seen_on", "sideways")).await;

        assert_eq!(res.unwrap_err(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn list_users_paginates_deterministically_when_sort_key_ties() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let tag = Uuid::new_v4().to_string();
        // Four users sharing one last_seen_on: without a unique tiebreak, LIMIT
        // OFFSET paging over equal keys can repeat or skip rows between pages.
        for n in 0..4 {
            seed_tagged_user(&pool, &tag, &format!("tie{n}"), Some(5)).await;
        }

        let mut seen = Vec::new();
        for page in 1..=2 {
            let mut q = sorted_query(&tag, "last_seen_on", "desc");
            q.0.limit = Some(2);
            q.0.page = Some(page);
            seen.extend(listed_ids(&pool, q).await);
        }

        let unique: std::collections::HashSet<_> = seen.iter().collect();
        assert_eq!(seen.len(), 4, "both pages full");
        assert_eq!(unique.len(), 4, "no row repeated across pages");
    }

    #[tokio::test]
    async fn list_users_returns_last_seen_on() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        sqlx::query("UPDATE users SET last_seen_on = current_date - 3 WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .expect("set last_seen_on");

        let body = list_users(State(pool.clone()), users_query(&format!("{user}@test.local")))
            .await
            .expect("list users")
            .0;

        let expected: chrono::NaiveDate = sqlx::query_scalar("SELECT current_date - 3")
            .fetch_one(&pool)
            .await
            .expect("expected date");
        assert_eq!(
            body["users"][0]["last_seen_on"].as_str(),
            Some(expected.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn list_users_finds_by_handle_bare_prefixed_or_uppercased() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let handle: String = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("read handle");

        for term in [handle.clone(), format!("@{handle}"), handle.to_uppercase()] {
            let body = list_users(State(pool.clone()), users_query(&term))
                .await
                .expect("list users")
                .0;
            assert_eq!(body["total"].as_i64(), Some(1), "search {term:?}");
            assert_eq!(
                body["users"][0]["handle"].as_str(),
                Some(handle.as_str()),
                "search {term:?}"
            );
        }
    }

    #[tokio::test]
    async fn list_users_reports_null_last_seen_on_for_never_seen_user() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await; // never stamped

        let body = list_users(State(pool.clone()), users_query(&format!("{user}@test.local")))
            .await
            .expect("list users")
            .0;

        assert!(
            body["users"][0]["last_seen_on"].is_null(),
            "never-seen user must be null, not a fabricated date"
        );
    }

    #[tokio::test]
    async fn get_user_returns_last_seen_on() {
        let _guard = crate::test_support::last_seen_lock().await;
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        sqlx::query("UPDATE users SET last_seen_on = current_date WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .expect("set last_seen_on");

        let detail = get_user(State(pool.clone()), Path(user)).await.expect("get user").0;
        let body = serde_json::to_value(&detail).expect("serialize detail");

        let today: chrono::NaiveDate = sqlx::query_scalar("SELECT current_date")
            .fetch_one(&pool)
            .await
            .expect("current_date");
        assert_eq!(body["last_seen_on"].as_str(), Some(today.to_string().as_str()));
    }

    #[tokio::test]
    async fn user_detail_exposes_the_scheduled_change() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let body = serde_json::to_value(get_user(State(pool.clone()), Path(user)).await.unwrap().0).unwrap();
        assert!(body["billing_scheduled_tier"].is_null());
        assert!(body["billing_scheduled_at"].is_null());
        sqlx::query(
            "UPDATE users SET billing_scheduled_tier = 'teams', billing_scheduled_seats = 4,
                 billing_scheduled_at = to_timestamp(1800000000) WHERE id = $1",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        let body = serde_json::to_value(get_user(State(pool.clone()), Path(user)).await.unwrap().0).unwrap();
        assert_eq!(body["billing_scheduled_tier"], "teams");
        assert_eq!(body["billing_scheduled_seats"], 4);
        assert_eq!(body["billing_scheduled_at"], "2027-01-15T08:00:00Z");
    }

    #[tokio::test]
    async fn user_detail_exposes_billing_provider() {
        let pool = test_pool_or_skip!();
        let stripe_user = seed_user(&pool).await;
        let ls_user = seed_user(&pool).await;
        sqlx::query(
            "UPDATE users SET billing_provider = CASE WHEN id = $1 THEN 'stripe' ELSE 'lemonsqueezy' END,
                 billing_customer_id = 'cus_' || left(id::text, 8),
                 billing_subscription_id = 'sub_' || left(id::text, 8)
             WHERE id IN ($1, $2)",
        )
        .bind(stripe_user)
        .bind(ls_user)
        .execute(&pool)
        .await
        .unwrap();
        let short = |id: Uuid| id.to_string()[..8].to_string();

        let body = serde_json::to_value(get_user(State(pool.clone()), Path(stripe_user)).await.unwrap().0).unwrap();
        assert_eq!(body["billing_provider"], "stripe");
        assert_eq!(body["billing_subscription_id"], format!("sub_{}", short(stripe_user)));
        assert_eq!(
            body["stripe_dashboard_url"],
            format!("https://dashboard.stripe.com/customers/cus_{}", short(stripe_user))
        );

        let body = serde_json::to_value(get_user(State(pool.clone()), Path(ls_user)).await.unwrap().0).unwrap();
        assert_eq!(body["billing_provider"], "lemonsqueezy");
        assert!(body["stripe_dashboard_url"].is_null());

        let resp = export_users_csv(State(pool.clone())).await.unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let csv = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(csv.starts_with(
            "id,email,handle,tier,trial_ends_at,trial_used,is_banned,created_at,billing_customer_id,billing_provider,billing_subscription_id,stripe_dashboard_url\n"
        ));
        let line = |id: Uuid| csv.lines().find(|l| l.starts_with(&id.to_string())).unwrap().to_string();
        assert!(line(stripe_user).ends_with(&format!(
            ",cus_{s},stripe,sub_{s},https://dashboard.stripe.com/customers/cus_{s}",
            s = short(stripe_user)
        )));
        assert!(line(ls_user).ends_with(&format!(",cus_{s},lemonsqueezy,sub_{s},", s = short(ls_user))));
    }

    use crate::features::Features;
    use crate::test_support::unique_handle;

    async fn user_with_email(pool: &PgPool, email: &str) -> (Uuid, String) {
        let id = seed_user(pool).await;
        sqlx::query("UPDATE users SET email = $1 WHERE id = $2")
            .bind(email)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
        (id, handle_of(pool, id).await)
    }

    async fn handle_of(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT handle FROM users WHERE id = $1").bind(id).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn override_sets_any_valid_handle_and_retires_the_old_one() {
        let pool = test_pool_or_skip!();
        let (id, old) = user_with_email(&pool, &format!("{}@corp.test", unique_handle("x"))).await;
        let target = unique_handle("jnovak");

        let status = set_user_handle(State(pool.clone()), admin(), notifier(), Path(id), Json(SetHandleRequest { handle: format!("@{target}") }))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(handle_of(&pool, id).await, target);
        let retired: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM retired_handles WHERE handle = $1)")
            .bind(&old).fetch_one(&pool).await.unwrap();
        assert!(retired);
    }

    #[tokio::test]
    async fn override_refuses_invalid_taken_and_missing() {
        let pool = test_pool_or_skip!();
        let (a, a_handle) = user_with_email(&pool, &format!("{}@corp.test", unique_handle("a"))).await;
        let (b, _) = user_with_email(&pool, &format!("{}@corp.test", unique_handle("b"))).await;
        let call = |id: Uuid, h: &str| set_user_handle(State(pool.clone()), admin(), notifier(), Path(id), Json(SetHandleRequest { handle: h.into() }));
        assert_eq!(call(b, "a").await, Err(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(call(b, "admin").await, Err(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(call(b, &a_handle).await, Err(StatusCode::CONFLICT));
        assert_eq!(call(Uuid::new_v4(), &unique_handle("z")).await, Err(StatusCode::NOT_FOUND));
        let _ = a;
    }

    #[tokio::test]
    async fn derive_reports_every_reason_and_dry_run_writes_nothing() {
        let pool = test_pool_or_skip!();
        let local = unique_handle("jn");
        let (first, first_old) = user_with_email(&pool, &format!("{local}@a.test")).await;
        let (second, second_old) = user_with_email(&pool, &format!("{local}@b.test")).await;
        let (reserved, _) = user_with_email(&pool, &format!("admin+{}@corp.test", Uuid::new_v4().simple())).await;
        let (short, _) = user_with_email(&pool, &format!("jn+{}@corp.test", Uuid::new_v4().simple())).await;
        let mine = unique_handle("me");
        let (already, _) = user_with_email(&pool, &format!("{mine}@corp.test")).await;
        sqlx::query("UPDATE users SET handle = $1 WHERE id = $2").bind(&mine).bind(already).execute(&pool).await.unwrap();

        let users = vec![
            (first, format!("{local}@a.test"), first_old.clone(), true),
            (second, format!("{local}@b.test"), second_old.clone(), true),
            (reserved, "admin@corp.test".into(), handle_of(&pool, reserved).await, true),
            (short, "jn@corp.test".into(), handle_of(&pool, short).await, true),
            (already, format!("{mine}@corp.test"), mine.clone(), true),
        ];
        let rows = derive_handles_for(&pool, "admin@test.local", users.clone(), true).await.unwrap();
        let reasons: Vec<_> = rows.iter().map(|r| (r.user_id, r.reason, r.new.clone())).collect();
        assert_eq!(reasons, vec![
            (first, "ok", Some(local.clone())),
            (second, "conflict", Some(local.clone())),
            (reserved, "reserved", None),
            (short, "invalid", None),
            (already, "already", Some(mine.clone())),
        ]);
        assert_eq!(handle_of(&pool, first).await, first_old, "dry run must not write");

        let applied = derive_handles_for(&pool, "admin@test.local", users, false).await.unwrap();
        assert_eq!(applied[0].reason, "ok");
        assert_eq!(handle_of(&pool, first).await, local);
        assert_eq!(handle_of(&pool, second).await, second_old);
        assert_eq!(handle_of(&pool, already).await, mine);
    }

    #[tokio::test]
    async fn derive_is_refused_when_the_switch_is_off() {
        let pool = test_pool_or_skip!();
        let res = derive_handles(
            State(pool.clone()),
            Extension(Features::open()),
            admin(),
            Json(DeriveHandlesRequest { dry_run: true }),
        )
        .await;
        assert_eq!(res.err(), Some(StatusCode::CONFLICT));
    }

    async fn set_handle_audits(pool: &PgPool, id: Uuid) -> Vec<Value> {
        sqlx::query_scalar("SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'set_handle'")
            .bind(id)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn derive_never_renames_unverified_emails_and_audits_each_rename() {
        let pool = test_pool_or_skip!();
        let ok_local = unique_handle("vf");
        let un_local = unique_handle("uv");
        let (ok, ok_old) = user_with_email(&pool, &format!("{ok_local}@corp.test")).await;
        let (unverified, un_old) = user_with_email(&pool, &format!("{un_local}@corp.test")).await;
        let users = vec![
            (ok, format!("{ok_local}@corp.test"), ok_old.clone(), true),
            (unverified, format!("{un_local}@corp.test"), un_old.clone(), false),
        ];
        let rows = derive_handles_for(&pool, "admin@test.local", users, false).await.unwrap();
        assert_eq!((rows[0].reason, rows[0].new.clone()), ("ok", Some(ok_local.clone())));
        assert_eq!((rows[1].reason, rows[1].new.clone()), ("unverified", None));
        assert_eq!(handle_of(&pool, unverified).await, un_old);
        assert_eq!(set_handle_audits(&pool, ok).await, vec![json!({ "old": ok_old, "new": ok_local, "via": "derive" })]);
        assert!(set_handle_audits(&pool, unverified).await.is_empty());
    }

    #[tokio::test]
    async fn derive_skips_a_user_whose_handle_changed_since_the_snapshot() {
        let pool = test_pool_or_skip!();
        let local = unique_handle("st");
        let (id, current) = user_with_email(&pool, &format!("{local}@corp.test")).await;
        let users = vec![(id, format!("{local}@corp.test"), "stale-snapshot-handle".to_string(), true)];
        let rows = derive_handles_for(&pool, "admin@test.local", users, false).await.unwrap();
        assert_eq!(rows[0].reason, "conflict");
        assert_eq!(handle_of(&pool, id).await, current);
        assert!(set_handle_audits(&pool, id).await.is_empty());
    }

    #[tokio::test]
    async fn overview_excludes_card_free_teams_trials() {
        let pool = test_pool_or_skip!();
        let set = |u: Uuid, tier: &'static str, seats: i32, trial_days: Option<i64>, sub: bool| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "UPDATE users SET subscription_tier = $1, seat_count = $2, \
                     trial_ends_at = CASE WHEN $3::bigint IS NULL THEN NULL ELSE now() + ($3 * interval '1 day') END, \
                     billing_subscription_id = CASE WHEN $4 THEN 'sub_' || id::text END WHERE id = $5",
                )
                .bind(tier)
                .bind(seats)
                .bind(trial_days)
                .bind(sub)
                .bind(u)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let (trial, paid, manual, biz_trial, pro_trial) = (
            seed_user(&pool).await,
            seed_user(&pool).await,
            seed_user(&pool).await,
            seed_user(&pool).await,
            seed_user(&pool).await,
        );
        set(trial, "teams", 10, Some(10), false).await;
        set(paid, "teams", 3, None, true).await;
        set(manual, "teams", 5, None, false).await;
        set(biz_trial, "business", 4, Some(10), false).await;
        set(pro_trial, "pro", 1, Some(5), false).await;
        let c = billing_counts(&pool, Some(vec![trial, paid, manual, biz_trial, pro_trial])).await.unwrap();
        assert_eq!((c.teams, c.teams_trial, c.business), (2, 1, 0));
        assert_eq!(c.paying(), 1);
        assert_eq!(c.mrr(), (0, 3 * PRICE_TEAMS_PER_SEAT, 0));
    }

    #[tokio::test]
    async fn overview_ignores_comped_accounts_in_mrr() {
        let pool = test_pool_or_skip!();
        let set = |u: Uuid, tier: &'static str, seats: Option<i32>, trial_days: Option<i64>, sub: bool| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "UPDATE users SET subscription_tier = $1, seat_count = $2, \
                     trial_ends_at = CASE WHEN $3::bigint IS NULL THEN NULL ELSE now() + ($3 * interval '1 day') END, \
                     billing_subscription_id = CASE WHEN $4 THEN 'sub_' || id::text END WHERE id = $5",
                )
                .bind(tier)
                .bind(seats)
                .bind(trial_days)
                .bind(sub)
                .bind(u)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let mut ids = Vec::new();
        for _ in 0..6 {
            ids.push(seed_user(&pool).await);
        }
        let (comped_biz, comped_biz_seats, paid_biz, comped_pro, lapsed_pro, paid_pro) =
            (ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]);
        set(comped_biz, "business", None, None, false).await;
        set(comped_biz_seats, "business", Some(20), None, false).await;
        set(paid_biz, "business", Some(2), None, true).await;
        set(comped_pro, "pro", None, None, false).await;
        set(lapsed_pro, "pro", None, Some(-1), false).await;
        set(paid_pro, "pro", None, None, true).await;
        let c = billing_counts(&pool, Some(ids)).await.unwrap();
        assert_eq!(c.paying(), 2);
        assert_eq!(c.mrr(), (PRICE_PRO, 0, 2 * PRICE_BUSINESS_PER_SEAT));
        assert_eq!((c.business, c.pro, c.pro_trial), (3, 3, 1));
    }

    #[tokio::test]
    async fn overview_reports_promo_funnel() {
        let pool = test_pool_or_skip!();
        let before = get_overview(State(pool.clone())).await.unwrap().0;
        let src = format!("t6-{}", Uuid::new_v4());
        let (u1, u2, u3) = (
            seed_user(&pool).await,
            seed_user(&pool).await,
            seed_user(&pool).await,
        );
        let ev = |u: Uuid, promo: &'static str, event: &'static str, ago: &'static str| {
            let pool = pool.clone();
            let src = src.clone();
            async move {
                sqlx::query(
                    "INSERT INTO promo_events (user_id, promo, event, source, created_at) VALUES ($1, $2, $3, $4, now() - $5::interval)",
                )
                .bind(u)
                .bind(promo)
                .bind(event)
                .bind(src)
                .bind(ago)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        for u in [u1, u2, u3] {
            ev(u, "pro_redeem", "shown", "1 day").await;
        }
        for u in [u1, u2] {
            ev(u, "pro_redeem", "clicked", "1 day").await;
            ev(u, "pro_redeem", "activated", "1 day").await;
        }
        // Outside the 30-day window: must be ignored everywhere.
        ev(u3, "pro_redeem", "activated", "40 days").await;
        ev(u3, "teams_promo", "shown", "40 days").await;
        sqlx::query("UPDATE users SET billing_subscription_id = 'sub_t6' WHERE id = $1")
            .bind(u1)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET billing_subscription_id = 'sub_t6' WHERE id = $1")
            .bind(u3)
            .execute(&pool)
            .await
            .unwrap();

        let after = get_overview(State(pool.clone())).await.unwrap().0;
        let mine: Vec<_> = after.promo_funnel.iter().filter(|r| r.source == src).collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].promo, "pro_redeem");
        assert_eq!(
            (mine[0].shown, mine[0].clicked, mine[0].activated),
            (3, 2, 2)
        );
        assert_eq!(after.trials_activated_30d - before.trials_activated_30d, 2);
        assert_eq!(after.trial_to_paid_30d - before.trial_to_paid_30d, 1);
    }

    #[tokio::test]
    async fn overview_promo_funnel_ignores_comped_and_admin_accounts() {
        let pool = test_pool_or_skip!();
        let src = format!("t7-{}", Uuid::new_v4());
        let (comped, admin) = (seed_user(&pool).await, seed_user(&pool).await);
        sqlx::query("UPDATE users SET admin_override = TRUE WHERE id = $1")
            .bind(comped)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET is_admin = TRUE WHERE id = $1")
            .bind(admin)
            .execute(&pool)
            .await
            .unwrap();
        for u in [comped, admin] {
            for event in ["shown", "clicked", "activated"] {
                sqlx::query(
                    "INSERT INTO promo_events (user_id, promo, event, source) VALUES ($1, 'pro_redeem', $2, $3)",
                )
                .bind(u)
                .bind(event)
                .bind(&src)
                .execute(&pool)
                .await
                .unwrap();
            }
        }

        let after = get_overview(State(pool.clone())).await.unwrap().0;
        assert!(after.promo_funnel.iter().all(|r| r.source != src));
    }

    #[tokio::test]
    async fn user_security_counts_second_factors_without_secrets() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        // A lock that already ran out: the column keeps the past timestamp.
        sqlx::query(
            "UPDATE users SET totp_secret = 'sealed-seed', totp_enabled_at = now(), totp_failed_attempts = 2,
                    totp_locked_until = now() - interval '1 hour' WHERE id = $1",
        )
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO user_passkeys (user_id, credential_id, credential, name) VALUES ($1, $2, '{\"key\":\"passkey-material\"}', 'YubiKey')",
        )
        .bind(user)
        .bind(format!("cred-{user}"))
        .execute(&pool)
        .await
        .unwrap();
        for (hash, used) in [("hash-a", false), ("hash-b", true), ("hash-c", false)] {
            sqlx::query(&format!(
                "INSERT INTO user_recovery_codes (user_id, code_hash, used_at) VALUES ($1, $2, {})",
                if used { "now()" } else { "NULL" }
            ))
            .bind(user)
            .bind(hash)
            .execute(&pool)
            .await
            .unwrap();
        }

        let security = get_user_security(State(pool.clone()), Path(user)).await.unwrap().0;
        assert!(security.totp_enabled_at.is_some());
        assert_eq!(security.second_factor_failed_attempts, 2);
        assert!(security.totp_locked_until.is_none(), "an expired lock must not read as locked");
        assert_eq!(security.passkeys.len(), 1);
        assert_eq!(security.passkeys[0].name, "YubiKey");
        assert_eq!((security.recovery_codes_left, security.recovery_codes_total), (2, 3));

        let json = serde_json::to_string(&security).unwrap();
        for secret in ["sealed-seed", "passkey-material", "hash-a", "cred-"] {
            assert!(!json.contains(secret), "{secret} reached the response");
        }
        assert_eq!(
            get_user_security(State(pool.clone()), Path(Uuid::new_v4())).await.err(),
            Some(StatusCode::NOT_FOUND)
        );
    }

    async fn is_staff(pool: &PgPool, user: Uuid) -> bool {
        sqlx::query_scalar("SELECT is_admin FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn flag_undeliverable(pool: &PgPool, user: Uuid) {
        sqlx::query("UPDATE users SET email_undeliverable_at = now() WHERE id = $1")
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn undeliverable_list_shows_bounced_live_accounts_only() {
        let pool = test_pool_or_skip!();
        let (bounced, fine, deleted) = (seed_user(&pool).await, seed_user(&pool).await, seed_user(&pool).await);
        flag_undeliverable(&pool, bounced).await;
        flag_undeliverable(&pool, deleted).await;
        sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
            .bind(deleted)
            .execute(&pool)
            .await
            .unwrap();

        let listed: Vec<Uuid> = list_undeliverable(State(pool.clone()))
            .await
            .unwrap()
            .0
            .users
            .into_iter()
            .map(|u| u.id)
            .collect();
        assert!(listed.contains(&bounced));
        assert!(!listed.contains(&fine) && !listed.contains(&deleted));

        // Proving the address later hides the row, although the flag stays.
        sqlx::query("UPDATE users SET email_proven_at = now() WHERE id = $1")
            .bind(bounced)
            .execute(&pool)
            .await
            .unwrap();
        let after = list_undeliverable(State(pool.clone())).await.unwrap().0;
        assert!(!after.users.iter().any(|u| u.id == bounced));
    }

    #[tokio::test]
    async fn resend_verification_skips_verified_and_refuses_without_mail() {
        let pool = test_pool_or_skip!();
        let verified = seed_user(&pool).await;
        sqlx::query("UPDATE users SET email_proven_at = now() WHERE id = $1")
            .bind(verified)
            .execute(&pool)
            .await
            .unwrap();
        let Json(body) = resend_verification(State(pool.clone()), admin(), Path(verified)).await.unwrap();
        assert_eq!(body["status"], "already_verified");

        assert_eq!(
            resend_verification(State(pool.clone()), admin(), Path(Uuid::new_v4())).await.err(),
            Some(StatusCode::NOT_FOUND)
        );

        // Without a mail transport (the test environment has none) nothing is
        // sent, and the bounce flag stays so the list still shows the account.
        if !crate::email::delivery_configured() {
            let bounced = seed_user(&pool).await;
            flag_undeliverable(&pool, bounced).await;
            assert_eq!(
                resend_verification(State(pool.clone()), admin(), Path(bounced)).await.err(),
                Some(StatusCode::CONFLICT)
            );
            let still_flagged: bool =
                sqlx::query_scalar("SELECT email_undeliverable_at IS NOT NULL FROM users WHERE id = $1")
                    .bind(bounced)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert!(still_flagged);
        }
    }

    async fn live_sessions(pool: &PgPool, user: Uuid) -> Vec<Uuid> {
        list_user_sessions(State(pool.clone()), Path(user))
            .await
            .unwrap()
            .0
            .sessions
            .into_iter()
            .map(|s| s.id)
            .collect()
    }

    async fn audit_actions_for(pool: &PgPool, user: Uuid) -> Vec<String> {
        sqlx::query_scalar("SELECT action FROM admin_audit_log WHERE target_id = $1 ORDER BY created_at")
            .bind(user)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn patch_user_marks_and_unmarks_a_staff_account() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        patch_seats(&pool, user, PatchUserRequest { is_admin: Some(true), ..patch_defaults() }).await;
        assert!(is_staff(&pool, user).await);
        // A patch that leaves the field out keeps it.
        patch_seats(&pool, user, PatchUserRequest { admin_notes: Some("qa".into()), ..patch_defaults() }).await;
        assert!(is_staff(&pool, user).await);
        patch_seats(&pool, user, PatchUserRequest { is_admin: Some(false), ..patch_defaults() }).await;
        assert!(!is_staff(&pool, user).await);

        let logged: Vec<Option<bool>> = sqlx::query_scalar(
            "SELECT (detail->>'is_admin')::boolean FROM admin_audit_log WHERE target_id = $1 ORDER BY created_at",
        )
        .bind(user)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(logged, [Some(true), None, Some(false)]);
    }

    #[tokio::test]
    async fn admin_ends_one_session_and_audits_it() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let device = crate::login_sessions::Device::default();
        let (a, b) = (
            crate::login_sessions::open(&pool, user, &device).await.unwrap(),
            crate::login_sessions::open(&pool, user, &device).await.unwrap(),
        );
        let mut live = live_sessions(&pool, user).await;
        live.sort();
        let mut both = vec![a, b];
        both.sort();
        assert_eq!(live, both);

        let bus = SyncNotifier::new();
        let mut events = bus.subscribe();
        let status = end_user_session(State(pool.clone()), admin(), Extension(bus), Path((user, a)))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(live_sessions(&pool, user).await, [b]);
        // The event is what closes that device's open sync and terminal streams.
        assert!(std::iter::from_fn(|| events.try_recv().ok()).any(|e| matches!(
            e,
            crate::sync_notifier::SyncEvent::LoginSessionsEnded {
                user_id,
                ended: crate::sync_notifier::EndedSessions::One(ended),
            } if user_id == user && ended == a
        )));
        assert_eq!(audit_actions_for(&pool, user).await, ["end_session"]);

        // Ending it again, or a session of someone else, is a 404 and writes nothing.
        assert_eq!(
            end_user_session(State(pool.clone()), admin(), notifier(), Path((user, a))).await,
            Err(StatusCode::NOT_FOUND)
        );
        let other = seed_user(&pool).await;
        assert_eq!(
            end_user_session(State(pool.clone()), admin(), notifier(), Path((other, b))).await,
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(live_sessions(&pool, user).await, [b]);
        assert_eq!(audit_actions_for(&pool, user).await, ["end_session"]);
    }

    #[tokio::test]
    async fn admin_ends_all_sessions_by_moving_the_token_version() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let device = crate::login_sessions::Device::default();
        crate::login_sessions::open(&pool, user, &device).await.unwrap();
        crate::login_sessions::open(&pool, user, &device).await.unwrap();
        let version = |pool: PgPool| async move {
            sqlx::query_scalar::<_, i32>("SELECT token_version FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let before = version(pool.clone()).await;

        let bus = SyncNotifier::new();
        let mut events = bus.subscribe();
        let status = end_all_user_sessions(State(pool.clone()), admin(), Extension(bus), Path(user))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(ends_every_login_session(&mut events, user));
        assert!(live_sessions(&pool, user).await.is_empty());
        assert_eq!(version(pool.clone()).await, before + 1, "older refresh tokens must stop working");
        assert_eq!(audit_actions_for(&pool, user).await, ["end_all_sessions"]);

        let stranger = Uuid::new_v4();
        assert_eq!(
            end_all_user_sessions(State(pool.clone()), admin(), notifier(), Path(stranger)).await,
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            list_user_sessions(State(pool.clone()), Path(stranger)).await.err(),
            Some(StatusCode::NOT_FOUND)
        );
    }

    fn audit_query() -> AuditQuery {
        AuditQuery {
            target_id: None,
            limit: None,
            action: None,
            admin_email: None,
            from: None,
            to: None,
            before: None,
            before_id: None,
        }
    }

    /// Writes one audit row per (action, minutes ago) for `admin`. Times come from
    /// this process's clock, the same one the filter bounds below use.
    async fn seed_audit(pool: &PgPool, admin: &str, rows: &[(&str, i64)]) {
        let now = Utc::now();
        for (action, ago) in rows {
            sqlx::query(
                "INSERT INTO admin_audit_log (admin_email, action, created_at) VALUES ($1, $2, $3)",
            )
            .bind(admin)
            .bind(action)
            .bind(now - chrono::Duration::minutes(*ago))
            .execute(pool)
            .await
            .unwrap();
        }
    }

    async fn audit_actions(pool: &PgPool, q: AuditQuery) -> Vec<String> {
        list_audit_log(State(pool.clone()), Query(q))
            .await
            .unwrap()
            .0
            .into_iter()
            .map(|r| r.action)
            .collect()
    }

    #[tokio::test]
    async fn audit_log_filters_by_action_admin_and_time() {
        let pool = test_pool_or_skip!();
        let admin = format!("auditor-{}@test.local", Uuid::new_v4());
        seed_audit(
            &pool,
            &admin,
            &[("ban", 50), ("unban", 40), ("ban", 30), ("patch_user", 5)],
        )
        .await;

        let mine = || AuditQuery {
            admin_email: Some(admin.clone()),
            ..audit_query()
        };
        assert_eq!(
            audit_actions(&pool, mine()).await,
            ["patch_user", "ban", "unban", "ban"]
        );
        assert_eq!(
            audit_actions(
                &pool,
                AuditQuery {
                    action: Some("ban".into()),
                    ..mine()
                }
            )
            .await,
            ["ban", "ban"]
        );
        // `from` is inclusive, `to` exclusive: 45 to 10 minutes ago holds the middle two.
        let now = Utc::now();
        assert_eq!(
            audit_actions(
                &pool,
                AuditQuery {
                    from: Some(now - chrono::Duration::minutes(45)),
                    to: Some(now - chrono::Duration::minutes(10)),
                    ..mine()
                }
            )
            .await,
            ["ban", "unban"]
        );
        // An empty filter value means no filter, as a form with an untouched picker sends it.
        assert_eq!(
            audit_actions(
                &pool,
                AuditQuery {
                    action: Some(String::new()),
                    ..mine()
                }
            )
            .await
            .len(),
            4
        );
    }

    #[tokio::test]
    async fn audit_log_pages_without_gaps_or_repeats() {
        let pool = test_pool_or_skip!();
        let admin = format!("auditor-{}@test.local", Uuid::new_v4());
        // Three rows share one instant, so the cursor has to break the tie on id.
        let at = Utc::now() - chrono::Duration::minutes(3);
        for _ in 0..3 {
            sqlx::query("INSERT INTO admin_audit_log (admin_email, action, created_at) VALUES ($1, 'tie', $2)")
                .bind(&admin)
                .bind(at)
                .execute(&pool)
                .await
                .unwrap();
        }
        seed_audit(&pool, &admin, &[("old", 60), ("new", 1)]).await;

        let mut seen = Vec::new();
        let mut cursor: Option<(DateTime<Utc>, Uuid)> = None;
        loop {
            let page = list_audit_log(
                State(pool.clone()),
                Query(AuditQuery {
                    admin_email: Some(admin.clone()),
                    limit: Some(2),
                    before: cursor.map(|c| c.0),
                    before_id: cursor.map(|c| c.1),
                    ..audit_query()
                }),
            )
            .await
            .unwrap()
            .0;
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|r| (r.created_at, r.id));
            seen.extend(page.into_iter().map(|r| (r.action, r.id)));
        }
        let actions: Vec<_> = seen.iter().map(|(a, _)| a.as_str()).collect();
        assert_eq!(actions, ["new", "tie", "tie", "tie", "old"]);
        let mut ids: Vec<_> = seen.iter().map(|(_, id)| *id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5, "a page repeated a row");
    }

    #[tokio::test]
    async fn audit_log_facets_list_distinct_actions_and_admins() {
        let pool = test_pool_or_skip!();
        let admin = format!("auditor-{}@test.local", Uuid::new_v4());
        let action = format!("facet_{}", Uuid::new_v4().simple());
        seed_audit(&pool, &admin, &[(action.as_str(), 2), (action.as_str(), 1)]).await;

        let facets = audit_log_facets(State(pool.clone())).await.unwrap().0;
        assert_eq!(facets.actions.iter().filter(|a| **a == action).count(), 1);
        assert_eq!(facets.admins.iter().filter(|a| **a == admin).count(), 1);
    }
}
