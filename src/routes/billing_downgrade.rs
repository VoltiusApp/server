use axum::{extract::State, http::StatusCode, response::Response, Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use tracing::{error, info};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::billing::{
    stripe::{self, DowngradePhases},
    Plan,
};
use crate::routes::billing::{
    clear_scheduled_change, fetch_billing_row, get_subscription, migration_pending_response,
    status_response, SubscriptionInfoResponse,
};
use crate::routes::billing_upgrade::{
    active_subscription, bad_gateway, check_seats, eligible, item_interval, plan_rank,
    stripe_error, target_price, Eligible,
};
use crate::routes::coded_error;
use crate::routes::teams::owner_seats_used;
use crate::self_host;

#[derive(Deserialize)]
pub struct DowngradeRequest {
    pub plan: String,
    pub seats: Option<u32>,
}

#[derive(Serialize)]
pub struct DowngradeResponse {
    #[serde(flatten)]
    pub subscription: SubscriptionInfoResponse,
    pub members_losing_access: i64,
}

struct Downgrade {
    sub_id: String,
    schedule_id: String,
    from_tier: String,
    plan: Plan,
    price_id: String,
    quantity: u32,
    period_end: i64,
    interval: &'static str,
}

async fn members_other_than_owner(pool: &PgPool, owner: Uuid) -> Result<i64, StatusCode> {
    sqlx::query_scalar(
        "SELECT COUNT(DISTINCT tm.user_id) FROM team_members tm JOIN teams t ON tm.team_id = t.id
         WHERE t.owner_id = $1 AND tm.user_id <> $1",
    )
    .bind(owner)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to count team members");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

async fn release_quietly(schedule_id: &str, sub_id: &str) {
    match stripe::release_schedule(schedule_id).await {
        Ok(_) => info!(
            subscription_id = sub_id,
            schedule_id, "Unfinished downgrade schedule released"
        ),
        Err(e) => {
            error!(error = ?e, subscription_id = sub_id, schedule_id, "Unfinished downgrade schedule NOT released: release it by hand")
        }
    }
}

#[allow(clippy::result_large_err)]
pub async fn schedule_downgrade(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Json(body): Json<DowngradeRequest>,
) -> Result<Json<DowngradeResponse>, Response> {
    let Eligible {
        sub_id, from_tier, ..
    } = eligible(&pool, auth.0).await?;
    let plan = Plan::parse(&body.plan).ok_or_else(|| status_response(StatusCode::BAD_REQUEST))?;
    if plan_rank(plan.as_tier()) >= plan_rank(&from_tier) {
        return Err(coded_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "NOT_A_DOWNGRADE",
        ));
    }
    let used = owner_seats_used(&pool, auth.0)
        .await
        .map_err(status_response)?;
    let seats = body.seats.filter(|_| plan.per_seat());
    if let Some(seats) = seats {
        check_seats(seats, used)?;
    }

    let sub = active_subscription(&sub_id).await?;
    let (_, yearly) = item_interval(&sub)?;
    let item = &sub["items"]["data"][0];
    let current_price = item["price"]["id"]
        .as_str()
        .ok_or_else(|| bad_gateway("items.data[0].price.id"))?;
    let current_qty = item["quantity"]
        .as_u64()
        .and_then(|q| u32::try_from(q).ok())
        .ok_or_else(|| bad_gateway("items.data[0].quantity"))?;
    let period_end = item["current_period_end"]
        .as_i64()
        .ok_or_else(|| bad_gateway("items.data[0].current_period_end"))?;
    let quantity = match (plan.per_seat(), seats) {
        (false, _) => 1,
        (true, Some(seats)) => seats,
        (true, None) => {
            check_seats(current_qty, used)?;
            current_qty
        }
    };
    let (price_id, _) = target_price(plan, yearly, &sub).await?;

    if let Some(old) = stripe::schedule_id(&sub) {
        stripe::release_schedule(old).await.map_err(stripe_error)?;
        info!(user_id = %auth.0, subscription_id = %sub_id, schedule_id = old, "Previous downgrade schedule released");
        if let Err(e) = clear_scheduled_change(&pool, auth.0).await {
            error!(error = %e, user_id = %auth.0, "Previous schedule released but its columns not cleared");
        }
    }
    let schedule = stripe::create_schedule_from(&sub_id)
        .await
        .map_err(stripe_error)?;
    let schedule_id = schedule["id"]
        .as_str()
        .ok_or_else(|| bad_gateway("subscription_schedule.id"))?
        .to_string();
    let Some(start_date) = schedule["phases"][0]["start_date"].as_i64() else {
        release_quietly(&schedule_id, &sub_id).await;
        return Err(bad_gateway("subscription_schedule.phases[0].start_date"));
    };
    let phases = DowngradePhases {
        schedule_id: &schedule_id,
        start_date,
        current_price,
        current_qty,
        period_end,
        target_price: &price_id,
        target_qty: quantity,
        metadata: &sub["metadata"],
    };
    if let Err(e) = stripe::set_downgrade_phases(&phases).await {
        release_quietly(&schedule_id, &sub_id).await;
        return Err(stripe_error(e));
    }

    let d = Downgrade {
        sub_id,
        schedule_id,
        from_tier,
        plan,
        price_id,
        quantity,
        period_end,
        interval: if yearly { "year" } else { "month" },
    };
    match record_downgrade(&pool, auth.0, &d).await {
        Ok(true) => {}
        Ok(false) => {
            error!(user_id = %auth.0, subscription_id = %d.sub_id, "Downgrade scheduled in Stripe but the row changed: schedule released");
            release_quietly(&d.schedule_id, &d.sub_id).await;
            return Err(status_response(StatusCode::INTERNAL_SERVER_ERROR));
        }
        Err(e) => {
            error!(error = %e, user_id = %auth.0, subscription_id = %d.sub_id, "Downgrade scheduled in Stripe but not stored: schedule released");
            release_quietly(&d.schedule_id, &d.sub_id).await;
            return Err(status_response(StatusCode::INTERNAL_SERVER_ERROR));
        }
    }

    let members_losing_access = if plan.per_seat() {
        0
    } else {
        members_other_than_owner(&pool, auth.0)
            .await
            .map_err(status_response)?
    };
    let Json(subscription) = get_subscription(State(pool), Extension(auth))
        .await
        .map_err(status_response)?;
    Ok(Json(DowngradeResponse {
        subscription,
        members_losing_access,
    }))
}

/// `Ok(false)` when the row was not updated (other subscription, or `admin_override`).
async fn record_downgrade(pool: &PgPool, user_id: Uuid, d: &Downgrade) -> sqlx::Result<bool> {
    let seats = if d.plan.per_seat() {
        Some(i32::try_from(d.quantity).map_err(|e| sqlx::Error::Decode(Box::new(e)))?)
    } else {
        None
    };
    let mut tx = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE users SET billing_scheduled_tier = $1, billing_scheduled_seats = $2,
            billing_scheduled_at = to_timestamp($3), billing_interval = $6
         WHERE id = $4 AND admin_override = FALSE AND billing_subscription_id = $5",
    )
    .bind(d.plan.as_tier())
    .bind(seats)
    .bind(d.period_end as f64)
    .bind(user_id)
    .bind(&d.sub_id)
    .bind(d.interval)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO admin_audit_log (admin_email, target_id, action, detail)
         VALUES ('system', $1, 'billing_downgrade_scheduled', $2)",
    )
    .bind(user_id)
    .bind(json!({
        "provider": "stripe",
        "subscription_id": d.sub_id,
        "schedule_id": d.schedule_id,
        "from_tier": d.from_tier,
        "to_tier": d.plan.as_tier(),
        "price_id": d.price_id,
        "seats": d.quantity,
        "effective_at": d.period_end,
    }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    info!(user_id = %user_id, subscription_id = %d.sub_id, to_tier = d.plan.as_tier(), effective_at = d.period_end, "Downgrade scheduled");
    Ok(true)
}

#[allow(clippy::result_large_err)]
pub async fn cancel_downgrade(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<SubscriptionInfoResponse>, Response> {
    if self_host::is_self_hosted() {
        return Err(status_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let row = fetch_billing_row(&pool, auth.0)
        .await
        .map_err(status_response)?;
    if row.is_lemonsqueezy() {
        return Err(migration_pending_response());
    }
    let sub_id = row
        .subscription_id
        .filter(|_| row.provider.as_deref() == Some("stripe"));
    let mut released = None;
    if let Some(sub_id) = &sub_id {
        let sub = stripe::get_subscription(sub_id)
            .await
            .map_err(stripe_error)?;
        if let Some(schedule) = stripe::schedule_id(&sub) {
            stripe::release_schedule(schedule)
                .await
                .map_err(stripe_error)?;
            released = Some(schedule.to_string());
        }
    }
    if !row.scheduled && released.is_none() {
        return Err(coded_error(StatusCode::NOT_FOUND, "NO_SCHEDULED_CHANGE"));
    }
    let db_err = |e: sqlx::Error| {
        error!(error = %e, user_id = %auth.0, "Scheduled change released in Stripe but not cleared: the webhook will converge");
        status_response(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let mut tx = pool.begin().await.map_err(db_err)?;
    let to_tier: Option<String> =
        sqlx::query_scalar("SELECT billing_scheduled_tier FROM users WHERE id = $1 FOR UPDATE")
            .bind(auth.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    clear_scheduled_change(&mut *tx, auth.0)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO admin_audit_log (admin_email, target_id, action, detail)
         VALUES ('system', $1, 'billing_downgrade_cancelled', $2)",
    )
    .bind(auth.0)
    .bind(json!({
        "provider": "stripe",
        "subscription_id": sub_id,
        "schedule_id": released,
        "to_tier": to_tier,
    }))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    info!(user_id = %auth.0, schedule_id = ?released, "Scheduled downgrade cancelled");
    get_subscription(State(pool), Extension(auth))
        .await
        .map_err(status_response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::stripe::tests::{form, has, mock_routes_with_status, Captured};
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_team, seed_user, BillingMode};
    use axum::body::to_bytes;
    use serde_json::Value;

    const VARS: [(&str, &str); 6] = [
        ("BILLING_PRICE_PRO_MONTHLY", "price_pm"),
        ("BILLING_PRICE_TEAMS_MONTHLY", "price_tm"),
        ("BILLING_PRICE_BUSINESS_MONTHLY", "price_bm"),
        ("BILLING_PRICE_PRO_YEARLY", "price_py"),
        ("BILLING_PRICE_TEAMS_YEARLY", "price_ty"),
        ("BILLING_PRICE_BUSINESS_YEARLY", "price_by"),
    ];
    const PERIOD_END: i64 = 1_828_483_200;
    const PERIOD_START: i64 = 1_796_947_200;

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

    fn sub(interval: &str, price: &str, quantity: u32, schedule: Option<&str>) -> Value {
        json!({"id": "sub_1", "customer": "cus_1", "status": "active", "currency": "usd",
            "cancel_at_period_end": false, "cancel_at": null, "ended_at": null,
            "pending_update": null, "schedule": schedule, "metadata": {"user_id": "u-1"},
            "latest_invoice": {"id": "in_1", "status": "paid"},
            "items": {"data": [{"id": "si_1", "quantity": quantity, "current_period_end": PERIOD_END,
                "price": {"id": price, "currency": "usd", "recurring": {"interval": interval}}}]}})
    }

    fn schedule_reply(id: &str, status: &str) -> String {
        json!({"id": id, "object": "subscription_schedule", "status": status,
            "subscription": "sub_1", "end_behavior": "release",
            "phases": [{"start_date": PERIOD_START, "end_date": PERIOD_END}]})
        .to_string()
    }

    const PRICE: &str = r#"{"id":"price_x","currency":"usd","unit_amount":900}"#;

    fn routes(current: Value) -> Vec<(String, u16, String)> {
        let s = current.to_string();
        vec![
            ("/v1/subscriptions/sub_1".into(), 200, s),
            ("/v1/prices/price_pm".into(), 200, PRICE.into()),
            ("/v1/prices/price_tm".into(), 200, PRICE.into()),
            ("/v1/prices/price_py".into(), 200, PRICE.into()),
            (
                "/v1/subscription_schedules".into(),
                200,
                schedule_reply("sub_sched_new", "active"),
            ),
            (
                "/v1/subscription_schedules/sub_sched_new".into(),
                200,
                schedule_reply("sub_sched_new", "active"),
            ),
            (
                "/v1/subscription_schedules/sub_sched_new/release".into(),
                200,
                schedule_reply("sub_sched_new", "released"),
            ),
            (
                "/v1/subscription_schedules/sub_sched_old/release".into(),
                200,
                schedule_reply("sub_sched_old", "released"),
            ),
        ]
    }

    async fn stripe_mock(current: Value) -> (String, Captured) {
        mock_routes_with_status(routes(current)).await
    }

    async fn user_with(pool: &PgPool, status: &str, tier: &str) -> Uuid {
        let user = seed_user(pool).await;
        sqlx::query(
            "UPDATE users SET billing_provider = 'stripe', billing_subscription_id = 'sub_1',
                billing_customer_id = 'cus_1', billing_subscription_status = $2,
                subscription_tier = $3 WHERE id = $1",
        )
        .bind(user)
        .bind(status)
        .bind(tier)
        .execute(pool)
        .await
        .unwrap();
        user
    }

    async fn add_members(pool: &PgPool, owner: Uuid, n: usize) {
        let team = seed_team(pool, owner).await;
        for _ in 0..n {
            let member = seed_user(pool).await;
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team)
                .bind(member)
                .execute(pool)
                .await
                .unwrap();
        }
    }

    #[allow(clippy::result_large_err)]
    async fn post(
        pool: &PgPool,
        user: Uuid,
        plan: &str,
        seats: Option<u32>,
    ) -> Result<Json<DowngradeResponse>, Response> {
        schedule_downgrade(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Json(DowngradeRequest {
                plan: plan.to_string(),
                seats,
            }),
        )
        .await
    }

    #[allow(clippy::result_large_err)]
    async fn delete(pool: &PgPool, user: Uuid) -> Result<Json<SubscriptionInfoResponse>, Response> {
        cancel_downgrade(State(pool.clone()), Extension(AuthUser(user))).await
    }

    async fn parts(res: Response) -> (StatusCode, Value) {
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn requests(cap: &Captured) -> Vec<String> {
        cap.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }

    fn sent(cap: &Captured, request: &str) -> (Option<String>, Vec<(String, String)>) {
        let c = cap.lock().unwrap();
        let hit = c.iter().find(|r| r.0 == request).expect(request);
        let key = hit
            .1
            .get("idempotency-key")
            .map(|v| v.to_str().unwrap().to_string());
        (key, form(&hit.2))
    }

    type Scheduled = (Option<String>, Option<i32>, Option<i64>);

    async fn scheduled(pool: &PgPool, user: Uuid) -> Scheduled {
        sqlx::query_as(
            "SELECT billing_scheduled_tier, billing_scheduled_seats,
                    extract(epoch FROM billing_scheduled_at)::bigint
             FROM users WHERE id = $1",
        )
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn audit(pool: &PgPool, user: Uuid, action: &str) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = $2",
        )
        .bind(user)
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    const NONE: Scheduled = (None, None, None);

    fn phases(f: &[(String, String)], current: (&str, &str), target: (&str, &str)) {
        let start = PERIOD_START.to_string();
        let end = PERIOD_END.to_string();
        for (k, v) in [
            ("end_behavior", "release"),
            ("proration_behavior", "none"),
            ("phases[0][items][0][price]", current.0),
            ("phases[0][items][0][quantity]", current.1),
            ("phases[0][start_date]", start.as_str()),
            ("phases[0][end_date]", end.as_str()),
            ("phases[0][proration_behavior]", "none"),
            ("phases[1][items][0][price]", target.0),
            ("phases[1][items][0][quantity]", target.1),
            ("phases[1][iterations]", "1"),
            ("phases[1][proration_behavior]", "none"),
        ] {
            assert!(has(f, k, v), "missing {k}={v}");
        }
    }

    #[tokio::test]
    async fn teams_to_pro_schedules_two_phases_and_records_it() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        add_members(&pool, user, 2).await;

        let res = post(&pool, user, "pro", None).await.expect("scheduled").0;

        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice",
                "GET /v1/prices/price_pm",
                "POST /v1/subscription_schedules",
                "POST /v1/subscription_schedules/sub_sched_new",
            ]
        );
        let (key, f) = sent(&cap, "POST /v1/subscription_schedules");
        assert_eq!(key, None);
        assert_eq!(f, [("from_subscription".into(), "sub_1".into())]);
        let (_, f) = sent(&cap, "POST /v1/subscription_schedules/sub_sched_new");
        phases(&f, ("price_tm", "3"), ("price_pm", "1"));
        assert!(has(&f, "phases[0][metadata][user_id]", "u-1"));
        assert!(has(&f, "phases[1][metadata][user_id]", "u-1"));
        assert_eq!(f.len(), 13);

        assert_eq!(
            scheduled(&pool, user).await,
            (Some("pro".into()), None, Some(PERIOD_END))
        );
        let detail = audit(&pool, user, "billing_downgrade_scheduled").await;
        assert_eq!(detail.len(), 1);
        assert_eq!(detail[0]["from_tier"], "teams");
        assert_eq!(detail[0]["to_tier"], "pro");
        assert_eq!(detail[0]["schedule_id"], "sub_sched_new");
        assert_eq!(detail[0]["price_id"], "price_pm");
        assert_eq!(detail[0]["effective_at"], PERIOD_END);

        assert_eq!(res.members_losing_access, 2);
        let v = serde_json::to_value(&res).unwrap();
        assert_eq!(v["tier"], "teams");
        assert_eq!(v["members_losing_access"], 2);
        assert_eq!(
            v["scheduled_change"],
            json!({"plan": "pro", "seats": null, "effective_at": PERIOD_END})
        );
    }

    #[tokio::test]
    async fn pro_yearly_target_keeps_the_interval() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("year", "price_ty", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let res = post(&pool, user, "pro", Some(9))
            .await
            .expect("scheduled")
            .0;
        assert_eq!(res.members_losing_access, 0);
        let (_, f) = sent(&cap, "POST /v1/subscription_schedules/sub_sched_new");
        phases(&f, ("price_ty", "3"), ("price_py", "1"));
        assert_eq!(res.subscription.interval.as_deref(), Some("year"));
    }

    #[tokio::test]
    async fn business_to_teams_uses_chosen_or_current_seats() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_bm", 5, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "business").await;
        let res = post(&pool, user, "teams", Some(4))
            .await
            .expect("scheduled")
            .0;
        assert_eq!(res.members_losing_access, 0);
        let (_, f) = sent(&cap, "POST /v1/subscription_schedules/sub_sched_new");
        phases(&f, ("price_bm", "5"), ("price_tm", "4"));
        assert_eq!(
            scheduled(&pool, user).await,
            (Some("teams".into()), Some(4), Some(PERIOD_END))
        );

        let (base, cap) = stripe_mock(sub("month", "price_bm", 5, None)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let other = user_with(&pool, "active", "business").await;
        let _ = post(&pool, other, "teams", None).await.expect("scheduled");
        let (_, f) = sent(&cap, "POST /v1/subscription_schedules/sub_sched_new");
        phases(&f, ("price_bm", "5"), ("price_tm", "5"));
    }

    #[tokio::test]
    async fn seats_below_members_is_422_before_stripe() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_bm", 5, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "business").await;
        add_members(&pool, user, 4).await;
        let (status, json) = parts(
            post(&pool, user, "teams", Some(3))
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json, json!({"error": "SEATS_BELOW_MEMBERS", "used": 4}));
        let res = post(&pool, user, "teams", Some(2)).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!(requests(&cap).is_empty());
        assert_eq!(scheduled(&pool, user).await, NONE);
    }

    #[tokio::test]
    async fn current_seats_below_members_is_422() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_bm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "business").await;
        add_members(&pool, user, 4).await;
        let (status, json) = parts(
            post(&pool, user, "teams", None)
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json, json!({"error": "SEATS_BELOW_MEMBERS", "used": 4}));
        assert!(!requests(&cap)
            .iter()
            .any(|r| r.contains("subscription_schedules")));
    }

    #[tokio::test]
    async fn same_or_higher_target_is_not_a_downgrade() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        for plan in ["teams", "business"] {
            let (status, json) = parts(
                post(&pool, user, plan, Some(3))
                    .await
                    .err()
                    .expect("refused"),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{plan}");
            assert_eq!(json, json!({"error": "NOT_A_DOWNGRADE"}), "{plan}");
        }
        let res = post(&pool, user, "free", None).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_REQUEST
        );
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn existing_schedule_is_released_before_a_new_one() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, Some("sub_sched_old"))).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let _ = post(&pool, user, "pro", None).await.expect("scheduled");
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1?expand%5B%5D=latest_invoice",
                "GET /v1/prices/price_pm",
                "POST /v1/subscription_schedules/sub_sched_old/release",
                "POST /v1/subscription_schedules",
                "POST /v1/subscription_schedules/sub_sched_new",
            ]
        );
        assert!(!requests(&cap).iter().any(|r| r.ends_with("/cancel")));
    }

    #[tokio::test]
    async fn admin_override_is_plan_managed_without_stripe() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        sqlx::query("UPDATE users SET admin_override = TRUE WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let (status, json) =
            parts(post(&pool, user, "pro", None).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "PLAN_MANAGED"}));
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn eligibility_chain_matches_the_upgrade() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let ls = user_with(&pool, "active", "teams").await;
        sqlx::query("UPDATE users SET billing_provider = 'lemonsqueezy' WHERE id = $1")
            .bind(ls)
            .execute(&pool)
            .await
            .unwrap();
        let (status, json) =
            parts(post(&pool, ls, "pro", None).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "BILLING_MIGRATION_PENDING"}));
        let cancelled = user_with(&pool, "cancelled", "teams").await;
        let (status, json) = parts(
            post(&pool, cancelled, "pro", None)
                .await
                .err()
                .expect("refused"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "RESUME_FIRST"}));
        let none = seed_user(&pool).await;
        let (status, json) =
            parts(post(&pool, none, "pro", None).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json, json!({"error": "NO_SUBSCRIPTION"}));
        assert!(requests(&cap).is_empty());

        let mut trialing = sub("month", "price_tm", 3, None);
        trialing["status"] = json!("trialing");
        let (base, cap) = stripe_mock(trialing).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let user = user_with(&pool, "active", "teams").await;
        let (status, json) =
            parts(post(&pool, user, "pro", None).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "TRIAL_ACTIVE"}));
        assert!(!requests(&cap)
            .iter()
            .any(|r| r.contains("subscription_schedules")));

        let mut eur = sub("month", "price_tm", 3, None);
        eur["currency"] = json!("eur");
        let (base, cap) = stripe_mock(eur).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let (status, json) =
            parts(post(&pool, user, "pro", None).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json, json!({"error": "UNSUPPORTED_CURRENCY"}));
        assert!(!requests(&cap)
            .iter()
            .any(|r| r.contains("subscription_schedules")));
    }

    #[tokio::test]
    async fn phase_failure_releases_the_new_schedule_and_is_502() {
        let pool = test_pool_or_skip!();
        let mut r = routes(sub("month", "price_tm", 3, None));
        r.retain(|(p, _, _)| p != "/v1/subscription_schedules/sub_sched_new");
        r.insert(
            0,
            (
                "/v1/subscription_schedules/sub_sched_new".into(),
                400,
                r#"{"error":{"message":"bad phase"}}"#.into(),
            ),
        );
        let (base, cap) = mock_routes_with_status(r).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let res = post(&pool, user, "pro", None).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            requests(&cap).last().map(String::as_str),
            Some("POST /v1/subscription_schedules/sub_sched_new/release")
        );
        assert_eq!(scheduled(&pool, user).await, NONE);
        assert!(audit(&pool, user, "billing_downgrade_scheduled")
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn delete_releases_and_clears() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, Some("sub_sched_new"))).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        sqlx::query(
            "UPDATE users SET billing_scheduled_tier = 'pro',
                billing_scheduled_at = to_timestamp($2) WHERE id = $1",
        )
        .bind(user)
        .bind(PERIOD_END as f64)
        .execute(&pool)
        .await
        .unwrap();

        let info = delete(&pool, user).await.expect("cancelled").0;

        assert_eq!(info.scheduled_change, None);
        assert_eq!(info.tier, "teams");
        assert_eq!(scheduled(&pool, user).await, NONE);
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1",
                "POST /v1/subscription_schedules/sub_sched_new/release",
            ]
        );
        let detail = audit(&pool, user, "billing_downgrade_cancelled").await;
        assert_eq!(detail.len(), 1);
        assert_eq!(detail[0]["schedule_id"], "sub_sched_new");
        assert_eq!(detail[0]["to_tier"], "pro");
    }

    #[tokio::test]
    async fn delete_with_nothing_scheduled_is_404() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let (status, json) = parts(delete(&pool, user).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json, json!({"error": "NO_SCHEDULED_CHANGE"}));
        assert_eq!(requests(&cap), ["GET /v1/subscriptions/sub_1"]);

        let none = seed_user(&pool).await;
        let (status, _) = parts(delete(&pool, none).await.err().expect("refused")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(requests(&cap).len(), 1);
    }

    #[tokio::test]
    async fn delete_releases_a_schedule_only_stripe_knows() {
        let pool = test_pool_or_skip!();
        let (base, cap) = stripe_mock(sub("month", "price_tm", 3, Some("sub_sched_new"))).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let info = delete(&pool, user).await.expect("released").0;
        assert_eq!(info.scheduled_change, None);
        assert_eq!(
            requests(&cap),
            [
                "GET /v1/subscriptions/sub_1",
                "POST /v1/subscription_schedules/sub_sched_new/release",
            ]
        );
        let detail = audit(&pool, user, "billing_downgrade_cancelled").await;
        assert_eq!(detail.len(), 1);
        assert_eq!(detail[0]["schedule_id"], "sub_sched_new");
        assert!(detail[0]["to_tier"].is_null());
    }

    #[tokio::test]
    async fn scheduling_the_same_change_twice_leaves_one_live_schedule() {
        let pool = test_pool_or_skip!();
        let (base, first) = stripe_mock(sub("month", "price_tm", 3, None)).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        let _ = post(&pool, user, "pro", None).await.expect("first");

        let mut r = routes(sub("month", "price_tm", 3, Some("sub_sched_new")));
        r.retain(|(p, _, _)| p != "/v1/subscription_schedules");
        for path in [
            "/v1/subscription_schedules",
            "/v1/subscription_schedules/sub_sched_2",
        ] {
            r.push((path.into(), 200, schedule_reply("sub_sched_2", "active")));
        }
        let (base, second) = mock_routes_with_status(r).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let _ = post(&pool, user, "pro", None).await.expect("second");

        let mut all = requests(&first);
        all.extend(requests(&second));
        let creates = all
            .iter()
            .filter(|r| *r == "POST /v1/subscription_schedules")
            .count();
        let releases: Vec<&String> = all.iter().filter(|r| r.ends_with("/release")).collect();
        assert_eq!(creates, 2);
        assert_eq!(
            releases,
            ["POST /v1/subscription_schedules/sub_sched_new/release"]
        );
        for cap in [&first, &second] {
            assert!(cap
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.1.get("idempotency-key").is_none()));
        }
        let (_, f) = sent(&second, "POST /v1/subscription_schedules/sub_sched_2");
        phases(&f, ("price_tm", "3"), ("price_pm", "1"));
        assert_eq!(
            scheduled(&pool, user).await,
            (Some("pro".into()), None, Some(PERIOD_END))
        );
        assert_eq!(
            audit(&pool, user, "billing_downgrade_scheduled")
                .await
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn failure_after_releasing_the_old_schedule_clears_the_columns() {
        let pool = test_pool_or_skip!();
        let mut r = routes(sub("month", "price_tm", 3, Some("sub_sched_old")));
        r.retain(|(p, _, _)| p != "/v1/subscription_schedules");
        r.push((
            "/v1/subscription_schedules".into(),
            500,
            r#"{"error":{}}"#.into(),
        ));
        let (base, cap) = mock_routes_with_status(r).await;
        let _env = env(&base);
        let user = user_with(&pool, "active", "teams").await;
        sqlx::query(
            "UPDATE users SET billing_scheduled_tier = 'pro',
                billing_scheduled_at = to_timestamp($2) WHERE id = $1",
        )
        .bind(user)
        .bind(PERIOD_END as f64)
        .execute(&pool)
        .await
        .unwrap();
        let res = post(&pool, user, "pro", None).await;
        assert_eq!(
            res.err().expect("refused").status(),
            StatusCode::BAD_GATEWAY
        );
        assert!(requests(&cap)
            .contains(&"POST /v1/subscription_schedules/sub_sched_old/release".to_string()));
        assert_eq!(scheduled(&pool, user).await, NONE);
    }
}
