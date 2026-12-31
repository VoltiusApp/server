use crate::billing::{
    self,
    stripe::{self, StripeError},
    LinkMode, PersistOutcome, SubscriptionState,
};
use crate::sync_notifier::SyncNotifier;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension,
};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use tracing::{error, info, warn};
use uuid::Uuid;

const DISPUTE_LOST: &str = "dispute_lost";

enum Failure {
    BadPayload(&'static str),
    Db(sqlx::Error),
    Stripe(StripeError),
}

impl From<sqlx::Error> for Failure {
    fn from(e: sqlx::Error) -> Self {
        Failure::Db(e)
    }
}

impl From<StripeError> for Failure {
    fn from(e: StripeError) -> Self {
        Failure::Stripe(e)
    }
}

impl Failure {
    fn status(self, event: &str) -> StatusCode {
        match self {
            Failure::BadPayload(what) => {
                error!(event, what, "Stripe webhook: malformed payload");
                StatusCode::BAD_REQUEST
            }
            Failure::Db(e) => {
                error!(event, error = %e, "Stripe webhook: DB error");
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Failure::Stripe(e) => {
                error!(event, error = ?e, "Stripe webhook: Stripe API error");
                e.into()
            }
        }
    }
}

pub async fn stripe_webhook(
    State(pool): State<PgPool>,
    Extension(notifier): Extension<SyncNotifier>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let Some(secret) = billing::stripe_webhook_secret() else {
        error!("STRIPE_WEBHOOK_SECRET is not set: rejecting Stripe webhook");
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let signature = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let now = chrono::Utc::now().timestamp();
    if signature.is_empty() || !stripe::verify_signature(&body, signature, &secret, now) {
        warn!("Stripe webhook: invalid signature");
        return StatusCode::UNAUTHORIZED;
    }

    let event: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            error!(error = %e, "Stripe webhook: failed to parse body");
            return StatusCode::BAD_REQUEST;
        }
    };
    let kind = event["type"].as_str().unwrap_or("unknown");
    let obj = &event["data"]["object"];
    info!(event = %kind, id = ?event["id"].as_str(), "Stripe webhook received");

    let result = match kind {
        "checkout.session.completed" => match obj["subscription"].as_str() {
            Some(sub) => {
                let hint = obj["client_reference_id"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok());
                sync_subscription(&pool, sub, hint).await
            }
            None => {
                info!("Stripe webhook: checkout session without subscription");
                Ok(None)
            }
        },
        "customer.subscription.created" | "customer.subscription.updated" => {
            match obj["id"].as_str() {
                Some(sub) => sync_subscription(&pool, sub, None).await,
                None => Err(Failure::BadPayload("subscription id")),
            }
        }
        "customer.subscription.deleted" => match obj["id"].as_str() {
            Some(sub) => end(&pool, sub, "subscription_expired").await,
            None => Err(Failure::BadPayload("subscription id")),
        },
        "subscription_schedule.released"
        | "subscription_schedule.canceled"
        | "subscription_schedule.completed" => schedule_ended(&pool, obj).await,
        "charge.refunded" => {
            if fully_refunded(obj) {
                revoke(&pool, obj, kind, "refunded").await
            } else {
                info!(charge = ?obj["id"].as_str(), "Stripe webhook: partial refund, access kept");
                Ok(None)
            }
        }
        "charge.dispute.closed" => {
            if obj["status"].as_str() == Some("lost") {
                revoke(&pool, obj, kind, DISPUTE_LOST).await
            } else {
                info!(dispute = ?obj["id"].as_str(), status = ?obj["status"].as_str(), "Stripe webhook: dispute not lost, access kept");
                Ok(None)
            }
        }
        _ => {
            info!(event = %kind, "Stripe webhook: unhandled event");
            Ok(None)
        }
    };

    match result {
        Ok(Some(uid)) => {
            notifier.notify(uid, "token_invalidated".to_string());
            let (pool, notifier) = (pool.clone(), notifier.clone());
            tokio::spawn(
                async move { crate::team_plan::reconcile_all_teams(&pool, &notifier).await },
            );
            StatusCode::OK
        }
        Ok(None) => StatusCode::OK,
        Err(f) => f.status(kind),
    }
}

fn fully_refunded(charge: &Value) -> bool {
    let amount = charge["amount"].as_i64().unwrap_or(0);
    let refunded = charge["amount_refunded"].as_i64().unwrap_or(0);
    charge["refunded"].as_bool() == Some(true) || (amount > 0 && refunded >= amount)
}

async fn end(pool: &PgPool, sub: &str, reason: &str) -> Result<Option<Uuid>, Failure> {
    let mut lock = billing::lock_subscription(pool, sub).await?;
    let uid = end_locked(lock.conn(), sub, reason).await?;
    lock.commit().await?;
    Ok(uid)
}

/// `end` for a caller already holding the subscription's lock.
async fn end_locked(
    conn: &mut PgConnection,
    sub: &str,
    reason: &str,
) -> Result<Option<Uuid>, Failure> {
    let uid = billing::end_subscription(conn, sub, reason).await?;
    match uid {
        Some(u) => {
            info!(user_id = %u, subscription_id = %sub, reason, "Stripe subscription ended, downgraded to free")
        }
        None => {
            info!(subscription_id = %sub, reason, "Stripe webhook: ended subscription is no user's current one")
        }
    }
    Ok(uid)
}

async fn revoke(
    pool: &PgPool,
    obj: &Value,
    event: &str,
    reason: &str,
) -> Result<Option<Uuid>, Failure> {
    let Some(payment) = stripe::subscription_for_payment(obj).await? else {
        let charge = obj["charge"].as_str().or(obj["id"].as_str());
        error!(event, charge = ?charge, reason, "Stripe webhook: cannot resolve the subscription to revoke, nothing changed");
        return Ok(None);
    };
    let sub = payment.subscription_id;
    let billing_reason = payment.billing_reason.as_deref();
    let revokes = match billing_reason {
        Some("subscription_create" | "subscription_cycle") => true,
        // Refunding an upgrade or added seats is our own gesture. Losing the dispute means
        // they were never paid for, and nothing is granted unpaid.
        Some("subscription_update") => reason == DISPUTE_LOST,
        _ => false,
    };
    if !revokes {
        warn!(subscription_id = %sub, billing_reason = ?billing_reason, reason, "Stripe webhook: this charge does not decide the subscription, access kept");
        return Ok(None);
    }
    match stripe::cancel_now(&sub).await {
        Ok(()) => {}
        Err(StripeError::Http(s @ (400 | 404))) => {
            warn!(subscription_id = %sub, status = s, "Stripe refused the immediate cancel (already ended?)")
        }
        Err(e) => return Err(e.into()),
    }
    end(pool, &sub, reason).await
}

/// Clears the stored scheduled change once the subscription carries no other schedule.
async fn schedule_ended(pool: &PgPool, obj: &Value) -> Result<Option<Uuid>, Failure> {
    let schedule = obj["id"]
        .as_str()
        .ok_or(Failure::BadPayload("schedule id"))?;
    let Some(sub) = obj["subscription"]
        .as_str()
        .or_else(|| obj["released_subscription"].as_str())
    else {
        info!(
            schedule_id = schedule,
            "Stripe webhook: schedule without subscription"
        );
        return Ok(None);
    };
    let mut lock = billing::lock_subscription(pool, sub).await?;
    let current = match stripe::get_subscription(sub).await {
        Ok(v) => stripe::schedule_id(&v).map(str::to_string),
        Err(StripeError::Http(404)) => None,
        Err(e) => return Err(e.into()),
    };
    if current.as_deref().is_some_and(|c| c != schedule) {
        info!(subscription_id = sub, schedule_id = schedule, current = ?current, "Stripe webhook: a newer schedule is attached, scheduled change kept");
        return Ok(None);
    }
    let cleared = sqlx::query(
        "UPDATE users SET billing_scheduled_tier = NULL, billing_scheduled_seats = NULL,
            billing_scheduled_at = NULL
         WHERE billing_subscription_id = $1 AND billing_scheduled_tier IS NOT NULL",
    )
    .bind(sub)
    .execute(lock.conn())
    .await?
    .rows_affected();
    lock.commit().await?;
    info!(
        subscription_id = sub,
        schedule_id = schedule,
        cleared,
        "Stripe webhook: schedule ended"
    );
    Ok(None)
}

struct Resolved {
    user_id: Uuid,
    mode: LinkMode,
    previous_subscription_id: Option<String>,
}

fn mode_for(current: Option<&str>, provider: Option<&str>, sub: &str) -> LinkMode {
    match current {
        Some(c) if c == sub => LinkMode::FirstLink,
        _ if provider == Some("lemonsqueezy") => LinkMode::MigrationRelink,
        None => LinkMode::FirstLink,
        Some(_) => LinkMode::CurrentOnly,
    }
}

async fn resolve_user(
    conn: &mut PgConnection,
    st: &SubscriptionState,
    hint: Option<Uuid>,
) -> Result<Option<Resolved>, Failure> {
    let sub = st.subscription_id.as_str();
    let row: Option<(Uuid, Option<String>, Option<String>)> = match hint {
        Some(uid) => {
            sqlx::query_as(
                "SELECT id, billing_subscription_id, billing_provider FROM users WHERE id = $1",
            )
            .bind(uid)
            .fetch_optional(&mut *conn)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT id, billing_subscription_id, billing_provider FROM users
                 WHERE billing_subscription_id = $1
                    OR ($2::text IS NOT NULL AND billing_customer_id = $2)
                 ORDER BY (billing_subscription_id = $1) DESC NULLS LAST
                 LIMIT 1",
            )
            .bind(sub)
            .bind(&st.customer_id)
            .fetch_optional(&mut *conn)
            .await?
        }
    };
    if let Some((user_id, current, provider)) = row {
        return Ok(Some(Resolved {
            user_id,
            mode: mode_for(current.as_deref(), provider.as_deref(), sub),
            previous_subscription_id: current,
        }));
    }
    if hint.is_some() {
        return Ok(None);
    }
    let Some(customer) = st.customer_id.as_deref() else {
        return Ok(None);
    };
    let Some(email) = stripe::customer_email(customer).await? else {
        return Ok(None);
    };
    let row: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT id, billing_subscription_id FROM users
         WHERE billing_provider = 'lemonsqueezy' AND lower(email) = lower($1)",
    )
    .bind(email.trim())
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(|(user_id, current)| Resolved {
        user_id,
        mode: LinkMode::MigrationRelink,
        previous_subscription_id: current,
    }))
}

async fn sync_subscription(
    pool: &PgPool,
    sub: &str,
    hint: Option<Uuid>,
) -> Result<Option<Uuid>, Failure> {
    let mut lock = billing::lock_subscription(pool, sub).await?;
    let v = stripe::get_subscription(sub).await?;
    let st = stripe::parse_subscription(&v).ok_or(StripeError::Parse)?;
    if st.status == "expired" {
        let uid = end_locked(lock.conn(), &st.subscription_id, "subscription_expired").await?;
        lock.commit().await?;
        return Ok(uid);
    }
    if billing::tier_for(st.price_id.as_deref(), st.product_id.as_deref()).is_none() {
        error!(
            subscription_id = %st.subscription_id,
            price_id = ?st.price_id,
            product_id = ?st.product_id,
            "Stripe subscription has an unknown price and product: stored tier left unchanged"
        );
    }
    let hint = stripe::subscription_user_id(&v).or(hint);
    let Some(r) = resolve_user(lock.conn(), &st, hint).await? else {
        warn!(
            subscription_id = %st.subscription_id,
            customer_id = ?st.customer_id,
            "Stripe webhook: no user matches this subscription, nothing changed"
        );
        return Ok(None);
    };

    let PersistOutcome::Updated(uid) =
        billing::persist_for_user(lock.conn(), r.user_id, &st, r.mode).await?
    else {
        if matches!(
            billing::stored_status(&st),
            "active" | "trialing" | "past_due"
        ) {
            error!(
                user_id = %r.user_id,
                subscription_id = %st.subscription_id,
                "Stripe webhook: paid subscription not applied (not current or admin_override): refund by hand?"
            );
        } else {
            info!(
                user_id = %r.user_id,
                subscription_id = %st.subscription_id,
                "Stripe webhook: subscription not applied (not current or admin_override)"
            );
        }
        return Ok(None);
    };
    let reached: bool = sqlx::query_scalar(
        "SELECT billing_scheduled_tier IS NOT NULL AND billing_scheduled_tier = subscription_tier
         FROM users WHERE id = $1",
    )
    .bind(uid)
    .fetch_one(lock.conn())
    .await?;
    let schedule = stripe::schedule_id(&v);
    if reached || schedule.is_none() {
        crate::routes::billing::clear_scheduled_change(lock.conn(), uid).await?;
    }
    if r.mode == LinkMode::MigrationRelink {
        sqlx::query(
            "INSERT INTO admin_audit_log (admin_email, target_id, action, detail)
             VALUES ('system', $1, 'billing_relinked', $2)",
        )
        .bind(uid)
        .bind(json!({
            "provider": "stripe",
            "subscription_id": st.subscription_id,
            "customer_id": st.customer_id,
            "previous_subscription_id": r.previous_subscription_id,
        }))
        .execute(lock.conn())
        .await?;
    }
    lock.commit().await?;
    if let (true, Some(schedule)) = (reached, schedule) {
        match stripe::release_schedule(schedule).await {
            Ok(_) => {
                info!(user_id = %uid, subscription_id = %st.subscription_id, schedule_id = schedule, "Scheduled downgrade applied: schedule released")
            }
            Err(e) => {
                warn!(error = ?e, user_id = %uid, subscription_id = %st.subscription_id, schedule_id = schedule, "Scheduled downgrade applied but its schedule was not released; later changes release it first")
            }
        }
    }
    if r.mode == LinkMode::MigrationRelink {
        info!(user_id = %uid, subscription_id = %st.subscription_id, "Legacy subscription relinked to Stripe by customer email");
    }
    info!(user_id = %uid, subscription_id = %st.subscription_id, status = %st.status, "Stripe subscription synced");
    Ok(Some(uid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing::stripe::tests::{fresh_secret, mock_routes, Captured};
    use crate::test_support::{seed_user, BillingMode};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use std::sync::LazyLock;

    static SECRET: LazyLock<String> = LazyLock::new(fresh_secret);
    const VARS: [&str; 5] = [
        "STRIPE_WEBHOOK_SECRET",
        "STRIPE_API_BASE",
        "BILLING_PRICE_PRO_MONTHLY",
        "BILLING_PRICE_TEAMS_MONTHLY",
        "BILLING_PRODUCT_PRO",
    ];
    const NOWHERE: &str = "http://127.0.0.1:1";

    struct Env(#[allow(dead_code)] BillingMode);

    impl Env {
        fn new(base: &str) -> Self {
            let g = BillingMode::hosted();
            std::env::set_var("STRIPE_WEBHOOK_SECRET", &*SECRET);
            std::env::set_var("STRIPE_API_BASE", base);
            std::env::set_var("BILLING_PRICE_PRO_MONTHLY", "price_wh_pro");
            std::env::set_var("BILLING_PRICE_TEAMS_MONTHLY", "price_wh_teams");
            std::env::set_var("BILLING_PRODUCT_PRO", "prod_ls_pro_m,prod_ls_pro_y");
            Env(g)
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            for v in VARS {
                std::env::remove_var(v);
            }
        }
    }

    fn sign(body: &str, secret: &str, now: i64) -> String {
        let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(format!("{now}.").as_bytes());
        m.update(body.as_bytes());
        format!("t={now},v1={}", hex::encode(m.finalize().into_bytes()))
    }

    fn event(kind: &str, object: Value) -> String {
        json!({"id": "evt_test", "type": kind, "data": {"object": object}}).to_string()
    }

    async fn send_raw(pool: &PgPool, body: String, sig: Option<String>) -> StatusCode {
        let mut h = HeaderMap::new();
        if let Some(s) = sig {
            h.insert("stripe-signature", s.parse().unwrap());
        }
        stripe_webhook(
            State(pool.clone()),
            Extension(SyncNotifier::new()),
            h,
            Bytes::from(body),
        )
        .await
    }

    async fn send(pool: &PgPool, kind: &str, object: Value) -> StatusCode {
        let body = event(kind, object);
        let sig = sign(&body, &SECRET, chrono::Utc::now().timestamp());
        send_raw(pool, body, Some(sig)).await
    }

    fn sub_json(
        id: &str,
        uid: Option<Uuid>,
        status: &str,
        price: &str,
        product: &str,
        customer: &str,
    ) -> String {
        let metadata = uid.map_or(json!({}), |u| json!({"user_id": u.to_string()}));
        json!({
            "id": id, "object": "subscription", "customer": customer, "status": status,
            "cancel_at_period_end": false, "cancel_at": null, "ended_at": null,
            "metadata": metadata,
            "items": {"data": [{"id": "si_1", "quantity": 1, "current_period_end": 1_900_000_000,
                "price": {"id": price, "product": product}}]}
        })
        .to_string()
    }

    type Row = (String, Option<String>, Option<String>, Option<String>);

    async fn row(pool: &PgPool, uid: Uuid) -> Row {
        sqlx::query_as(
            "SELECT subscription_tier, billing_provider, billing_subscription_id, billing_subscription_status FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn churn(pool: &PgPool, uid: Uuid) -> Vec<String> {
        sqlx::query_scalar("SELECT reason FROM churn_events WHERE user_id = $1")
            .bind(uid)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn paying_user(pool: &PgPool, sub: &str) -> Uuid {
        let uid = seed_user(pool).await;
        sqlx::query(
            "UPDATE users SET subscription_tier = 'pro', billing_provider = 'stripe',
                billing_subscription_id = $2, billing_subscription_status = 'active'
             WHERE id = $1",
        )
        .bind(uid)
        .bind(sub)
        .execute(pool)
        .await
        .unwrap();
        uid
    }

    fn paid(sub: &str) -> Row {
        (
            "pro".into(),
            Some("stripe".into()),
            Some(sub.into()),
            Some("active".into()),
        )
    }

    fn requests(cap: &Captured) -> Vec<String> {
        cap.lock().unwrap().iter().map(|c| c.0.clone()).collect()
    }

    fn refund_routes(sub: &str) -> Vec<(String, String)> {
        refund_routes_for(sub, "subscription_create")
    }

    fn refund_routes_for(sub: &str, billing_reason: &str) -> Vec<(String, String)> {
        let inv = format!("in_{sub}");
        vec![
            (
                "/v1/invoice_payments".into(),
                json!({"data": [{"invoice": inv}]}).to_string(),
            ),
            (
                format!("/v1/invoices/{inv}"),
                json!({"billing_reason": billing_reason,
                       "parent": {"subscription_details": {"subscription": sub}}})
                .to_string(),
            ),
            (
                format!("/v1/subscriptions/{sub}"),
                json!({"id": sub, "status": "canceled"}).to_string(),
            ),
        ]
    }

    #[tokio::test]
    async fn bad_signature_is_401() {
        let pool = crate::test_support::dead_pool().await;
        let _env = Env::new(NOWHERE);
        let body = event("customer.subscription.deleted", json!({"id": "sub_x"}));
        let now = chrono::Utc::now().timestamp();
        let wrong = sign(&body, &fresh_secret(), now);
        assert_eq!(
            send_raw(&pool, body.clone(), Some(wrong)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send_raw(&pool, body.clone(), None).await,
            StatusCode::UNAUTHORIZED
        );
        let tampered = sign(&body, &SECRET, now);
        let other = event("customer.subscription.deleted", json!({"id": "sub_y"}));
        assert_eq!(
            send_raw(&pool, other, Some(tampered)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn stale_signature_is_401() {
        let pool = crate::test_support::dead_pool().await;
        let _env = Env::new(NOWHERE);
        let body = event("customer.subscription.deleted", json!({"id": "sub_x"}));
        let stale = sign(&body, &SECRET, chrono::Utc::now().timestamp() - 301);
        assert_eq!(
            send_raw(&pool, body, Some(stale)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn missing_secret_is_503() {
        let pool = crate::test_support::dead_pool().await;
        let _env = Env::new(NOWHERE);
        std::env::set_var("STRIPE_WEBHOOK_SECRET", "  ");
        let body = event("customer.subscription.deleted", json!({"id": "sub_x"}));
        let no_secret = String::new();
        let sig = sign(&body, &no_secret, chrono::Utc::now().timestamp());
        assert_eq!(
            send_raw(&pool, body, Some(sig)).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn checkout_completed_links_user_from_metadata() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let sub = format!("sub_co_{}", uid.simple());
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_json(
                &sub,
                Some(uid),
                "active",
                "price_wh_teams",
                "prod_any",
                "cus_co",
            ),
        )])
        .await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "checkout.session.completed",
            json!({"id": "cs_1", "object": "checkout.session", "mode": "subscription",
                   "subscription": sub, "client_reference_id": uid.to_string()}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            row(&pool, uid).await,
            (
                "teams".into(),
                Some("stripe".into()),
                Some(sub),
                Some("active".into())
            )
        );
    }

    #[tokio::test]
    async fn migrated_subscription_relinks_lemonsqueezy_row_by_email() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let email = format!("First-{}@Example.com", uid.simple());
        sqlx::query(
            "UPDATE users SET email = $2, subscription_tier = 'pro', billing_provider = 'lemonsqueezy',
                billing_subscription_id = $3, billing_customer_id = $4, billing_subscription_status = 'active'
             WHERE id = $1",
        )
        .bind(uid)
        .bind(&email)
        .bind(format!("ls_{}", uid.simple()))
        .bind(format!("ls_cus_{}", uid.simple()))
        .execute(&pool)
        .await
        .unwrap();
        let sub = format!("sub_mig_{}", uid.simple());
        let cus = format!("cus_mig_{}", uid.simple());
        let (base, _cap) = mock_routes(vec![
            (
                format!("/v1/subscriptions/{sub}"),
                sub_json(
                    &sub,
                    None,
                    "trialing",
                    "price_ls_migrated",
                    "prod_ls_pro_y",
                    &cus,
                ),
            ),
            (
                format!("/v1/customers/{cus}"),
                json!({"id": cus, "email": email.to_lowercase()}).to_string(),
            ),
        ])
        .await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "customer.subscription.created",
            json!({"id": sub, "object": "subscription"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
        let customer: Option<String> =
            sqlx::query_scalar("SELECT billing_customer_id FROM users WHERE id = $1")
                .bind(uid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(customer, Some(cus));
        let audits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM admin_audit_log WHERE target_id = $1 AND action = 'billing_relinked'",
        )
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 1);

        let status = send(
            &pool,
            "customer.subscription.updated",
            json!({"id": sub, "object": "subscription"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
    }

    #[tokio::test]
    async fn migrated_subscription_with_user_id_metadata_relinks_lemonsqueezy_row() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let ls_sub = format!("ls_md_{}", uid.simple());
        sqlx::query(
            "UPDATE users SET subscription_tier = 'pro', billing_provider = 'lemonsqueezy',
                billing_subscription_id = $2, billing_subscription_status = 'active'
             WHERE id = $1",
        )
        .bind(uid)
        .bind(&ls_sub)
        .execute(&pool)
        .await
        .unwrap();
        let sub = format!("sub_md_{}", uid.simple());
        let cus = format!("cus_md_{}", uid.simple());
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_json(
                &sub,
                Some(uid),
                "trialing",
                "price_ls_migrated",
                "prod_ls_pro_y",
                &cus,
            ),
        )])
        .await;
        let _env = Env::new(&base);
        let obj = json!({"id": sub, "object": "subscription"});
        let status = send(&pool, "customer.subscription.created", obj.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
        let detail: serde_json::Value = sqlx::query_scalar(
            "SELECT detail FROM admin_audit_log WHERE target_id = $1 AND action = 'billing_relinked'",
        )
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(detail["previous_subscription_id"], ls_sub.as_str());

        let status = send(&pool, "customer.subscription.updated", obj).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
    }

    type Offers = (bool, bool, bool, Option<i64>, Option<String>);

    async fn offers(pool: &PgPool, uid: Uuid) -> Offers {
        sqlx::query_as(
            "SELECT trial_used, pro_trial_available, teams_trial_available,
                    extract(epoch FROM trial_ends_at)::bigint, last_plan_ended_kind
             FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn sync_with_status(pool: &PgPool, uid: Uuid, sub: &str, status: &str, kind: &str) {
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_json(
                sub,
                Some(uid),
                status,
                "price_wh_teams",
                "prod_any",
                "cus_inc",
            ),
        )])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let obj = json!({"id": sub, "object": "subscription"});
        assert_eq!(send(pool, kind, obj).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn incomplete_subscription_grants_nothing_until_active() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        sqlx::query(
            "UPDATE users SET trial_used = FALSE, pro_trial_available = TRUE,
                teams_trial_available = TRUE WHERE id = $1",
        )
        .bind(uid)
        .execute(&pool)
        .await
        .unwrap();
        let before = offers(&pool, uid).await;
        let sub = format!("sub_inc_{}", uid.simple());
        let _env = Env::new(NOWHERE);

        sync_with_status(
            &pool,
            uid,
            &sub,
            "incomplete",
            "customer.subscription.created",
        )
        .await;
        assert_eq!(
            row(&pool, uid).await,
            (
                "free".into(),
                Some("stripe".into()),
                Some(sub.clone()),
                Some("incomplete".into())
            )
        );
        assert_eq!(offers(&pool, uid).await, before);

        sync_with_status(&pool, uid, &sub, "active", "customer.subscription.updated").await;
        assert_eq!(row(&pool, uid).await.0, "teams");
        assert_eq!(offers(&pool, uid).await, (true, false, false, None, None));
    }

    #[tokio::test]
    async fn incomplete_subscription_that_expires_leaves_no_trace() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        sqlx::query(
            "UPDATE users SET subscription_tier = 'pro', trial_ends_at = now() + interval '5 days',
                trial_used = FALSE, pro_trial_available = FALSE, teams_trial_available = TRUE
             WHERE id = $1",
        )
        .bind(uid)
        .execute(&pool)
        .await
        .unwrap();
        let before = offers(&pool, uid).await;
        let sub = format!("sub_ince_{}", uid.simple());
        let _env = Env::new(NOWHERE);

        sync_with_status(
            &pool,
            uid,
            &sub,
            "incomplete",
            "customer.subscription.created",
        )
        .await;
        assert_eq!(offers(&pool, uid).await, before);
        assert_eq!(
            send(&pool, "customer.subscription.deleted", json!({"id": sub})).await,
            StatusCode::OK
        );

        let r = row(&pool, uid).await;
        assert_eq!((r.0.as_str(), r.2, r.3), ("pro", None, None));
        assert_eq!(offers(&pool, uid).await, before);
        assert!(churn(&pool, uid).await.is_empty());
    }

    #[tokio::test]
    async fn stripe_row_with_matching_email_is_not_relinked() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let email = format!("Stripe-{}@Example.com", uid.simple());
        let current = format!("sub_cur_{}", uid.simple());
        sqlx::query(
            "UPDATE users SET email = $2, subscription_tier = 'pro', billing_provider = 'stripe',
                billing_subscription_id = $3, billing_customer_id = $4, billing_subscription_status = 'active'
             WHERE id = $1",
        )
        .bind(uid)
        .bind(&email)
        .bind(&current)
        .bind(format!("cus_cur_{}", uid.simple()))
        .execute(&pool)
        .await
        .unwrap();
        let sub = format!("sub_other_{}", uid.simple());
        let cus = format!("cus_other_{}", uid.simple());
        let (base, _cap) = mock_routes(vec![
            (
                format!("/v1/subscriptions/{sub}"),
                sub_json(&sub, None, "active", "price_wh_pro", "prod_any", &cus),
            ),
            (
                format!("/v1/customers/{cus}"),
                json!({"id": cus, "email": email.to_lowercase()}).to_string(),
            ),
        ])
        .await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "customer.subscription.created",
            json!({"id": sub, "object": "subscription"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&current));
        let audits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM admin_audit_log WHERE target_id = $1 AND action = 'billing_relinked'",
        )
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 0);
    }

    #[tokio::test]
    async fn deleted_old_subscription_does_not_downgrade() {
        let pool = crate::test_pool_or_skip!();
        let seed = seed_user(&pool).await;
        let new = format!("sub_new_{}", seed.simple());
        let uid = paying_user(&pool, &new).await;
        let _env = Env::new(NOWHERE);
        let old = format!("sub_old_{}", seed.simple());
        let status = send(&pool, "customer.subscription.deleted", json!({"id": old})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&new));
        assert!(churn(&pool, uid).await.is_empty());

        let status = send(&pool, "customer.subscription.deleted", json!({"id": new})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await.0, "free");
        assert_eq!(
            churn(&pool, uid).await,
            vec!["subscription_expired".to_string()]
        );
    }

    #[tokio::test]
    async fn full_refund_ends_access() {
        let pool = crate::test_pool_or_skip!();
        let seed = seed_user(&pool).await;
        let sub = format!("sub_rf_{}", seed.simple());
        let uid = paying_user(&pool, &sub).await;
        let (base, cap) = mock_routes(refund_routes(&sub)).await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "charge.refunded",
            json!({"id": "ch_1", "object": "charge", "amount": 4800, "amount_refunded": 4800,
                   "refunded": true, "payment_intent": "pi_1"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let r = row(&pool, uid).await;
        assert_eq!((r.0.as_str(), r.2), ("free", None));
        assert_eq!(churn(&pool, uid).await, vec!["refunded".to_string()]);
        assert!(requests(&cap).contains(&format!("DELETE /v1/subscriptions/{sub}")));
    }

    async fn full_refund(pool: &PgPool, billing_reason: &str) -> (Uuid, String, Captured) {
        let seed = seed_user(pool).await;
        let sub = format!("sub_rr_{}", seed.simple());
        let uid = paying_user(pool, &sub).await;
        let (base, cap) = mock_routes(refund_routes_for(&sub, billing_reason)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let status = send(
            pool,
            "charge.refunded",
            json!({"id": "ch_rr", "object": "charge", "amount": 1200, "amount_refunded": 1200,
                   "refunded": true, "payment_intent": "pi_rr"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        (uid, sub, cap)
    }

    #[tokio::test]
    async fn full_refund_of_a_proration_invoice_keeps_access() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        for reason in ["subscription_update", "manual"] {
            let (uid, sub, cap) = full_refund(&pool, reason).await;
            assert_eq!(row(&pool, uid).await, paid(&sub), "{reason}");
            assert!(churn(&pool, uid).await.is_empty(), "{reason}");
            assert!(
                !requests(&cap).iter().any(|r| r.starts_with("DELETE")),
                "{reason}"
            );
        }
    }

    #[tokio::test]
    async fn full_refund_of_a_renewal_ends_access() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let (uid, sub, cap) = full_refund(&pool, "subscription_cycle").await;
        assert_eq!(row(&pool, uid).await.0, "free");
        assert_eq!(churn(&pool, uid).await, vec!["refunded".to_string()]);
        assert!(requests(&cap).contains(&format!("DELETE /v1/subscriptions/{sub}")));
    }

    #[tokio::test]
    async fn partial_refund_keeps_access() {
        let pool = crate::test_pool_or_skip!();
        let seed = seed_user(&pool).await;
        let sub = format!("sub_pr_{}", seed.simple());
        let uid = paying_user(&pool, &sub).await;
        let (base, cap) = mock_routes(refund_routes(&sub)).await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "charge.refunded",
            json!({"id": "ch_2", "object": "charge", "amount": 4800, "amount_refunded": 1000,
                   "refunded": false, "payment_intent": "pi_2"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
        assert!(churn(&pool, uid).await.is_empty());
        assert!(requests(&cap).is_empty());
    }

    async fn lost_dispute(pool: &PgPool, billing_reason: &str) -> (Uuid, String, Captured) {
        let seed = seed_user(pool).await;
        let sub = format!("sub_dl_{}", seed.simple());
        let uid = paying_user(pool, &sub).await;
        let (base, cap) = mock_routes(refund_routes_for(&sub, billing_reason)).await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let status = send(
            pool,
            "charge.dispute.closed",
            json!({"id": "dp_1", "object": "dispute", "status": "lost",
                   "charge": "ch_3", "payment_intent": "pi_3"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        (uid, sub, cap)
    }

    #[tokio::test]
    async fn lost_dispute_ends_access() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        for reason in [
            "subscription_create",
            "subscription_cycle",
            "subscription_update",
        ] {
            let (uid, sub, cap) = lost_dispute(&pool, reason).await;
            assert_eq!(row(&pool, uid).await.0, "free", "{reason}");
            assert_eq!(churn(&pool, uid).await, [DISPUTE_LOST], "{reason}");
            assert!(
                requests(&cap).contains(&format!("DELETE /v1/subscriptions/{sub}")),
                "{reason}"
            );
        }
    }

    #[tokio::test]
    async fn lost_dispute_on_a_manual_invoice_keeps_access() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let (uid, sub, cap) = lost_dispute(&pool, "manual").await;
        assert_eq!(row(&pool, uid).await, paid(&sub));
        assert!(!requests(&cap).iter().any(|r| r.starts_with("DELETE")));
    }

    #[tokio::test]
    async fn won_dispute_keeps_access() {
        let pool = crate::test_pool_or_skip!();
        let seed = seed_user(&pool).await;
        let sub = format!("sub_dw_{}", seed.simple());
        let uid = paying_user(&pool, &sub).await;
        let (base, cap) = mock_routes(refund_routes(&sub)).await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "charge.dispute.closed",
            json!({"id": "dp_2", "object": "dispute", "status": "won",
                   "charge": "ch_4", "payment_intent": "pi_4"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await, paid(&sub));
        assert!(churn(&pool, uid).await.is_empty());
        assert!(requests(&cap).is_empty());
    }

    #[tokio::test]
    async fn out_of_order_updated_before_created_is_consistent() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let sub = format!("sub_oo_{}", uid.simple());
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_json(
                &sub,
                Some(uid),
                "active",
                "price_wh_pro",
                "prod_any",
                "cus_oo",
            ),
        )])
        .await;
        let _env = Env::new(&base);
        let obj = json!({"id": sub, "object": "subscription"});
        let full = |pool: PgPool| async move {
            sqlx::query_as::<
                _,
                (
                    String,
                    Option<String>,
                    Option<String>,
                    Option<i64>,
                    Option<i32>,
                ),
            >(
                "SELECT subscription_tier, billing_subscription_id, billing_subscription_status,
                        extract(epoch FROM subscription_renews_at)::bigint, seat_count
                 FROM users WHERE id = $1",
            )
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        assert_eq!(
            send(&pool, "customer.subscription.updated", obj.clone()).await,
            StatusCode::OK
        );
        let after_updated = full(pool.clone()).await;
        assert_eq!(
            send(&pool, "customer.subscription.created", obj).await,
            StatusCode::OK
        );
        let after_created = full(pool.clone()).await;
        assert_eq!(after_updated, after_created);
        assert_eq!(
            after_created,
            (
                "pro".into(),
                Some(sub),
                Some("active".into()),
                Some(1_900_000_000),
                Some(1)
            )
        );
    }

    async fn scheduled_teams_user(pool: &PgPool, sub: &str) -> Uuid {
        let uid = paying_user(pool, sub).await;
        sqlx::query(
            "UPDATE users SET subscription_tier = 'teams', billing_scheduled_tier = 'pro',
                billing_scheduled_seats = NULL, billing_scheduled_at = to_timestamp(1900000000)
             WHERE id = $1",
        )
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
        uid
    }

    async fn scheduled(pool: &PgPool, uid: Uuid) -> (Option<String>, Option<i32>, bool) {
        sqlx::query_as(
            "SELECT billing_scheduled_tier, billing_scheduled_seats, billing_scheduled_at IS NOT NULL
             FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    const CLEARED: (Option<String>, Option<i32>, bool) = (None, None, false);

    fn kept() -> (Option<String>, Option<i32>, bool) {
        (Some("pro".into()), None, true)
    }

    fn sub_with_schedule(sub: &str, uid: Uuid, price: &str, schedule: Option<&str>) -> String {
        let mut v: Value = serde_json::from_str(&sub_json(
            sub,
            Some(uid),
            "active",
            price,
            "prod_any",
            "cus_s",
        ))
        .unwrap();
        v["schedule"] = json!(schedule);
        v.to_string()
    }

    async fn updated_with(
        pool: &PgPool,
        uid: Uuid,
        sub: &str,
        price: &str,
        schedule: Option<&str>,
    ) {
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_with_schedule(sub, uid, price, schedule),
        )])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let obj = json!({"id": sub, "object": "subscription"});
        assert_eq!(
            send(pool, "customer.subscription.updated", obj).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn renewal_to_the_scheduled_tier_clears_the_scheduled_change() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let seed = seed_user(&pool).await;
        let sub = format!("sub_sc1_{}", seed.simple());
        let uid = scheduled_teams_user(&pool, &sub).await;

        updated_with(&pool, uid, &sub, "price_wh_teams", Some("sub_sched_1")).await;
        assert_eq!(scheduled(&pool, uid).await, kept());

        updated_with(&pool, uid, &sub, "price_wh_pro", Some("sub_sched_1")).await;
        assert_eq!(row(&pool, uid).await.0, "pro");
        assert_eq!(scheduled(&pool, uid).await, CLEARED);
    }

    #[tokio::test]
    async fn renewal_to_the_scheduled_tier_releases_the_schedule_and_stores_the_interval() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let seed = seed_user(&pool).await;
        let sub = format!("sub_sc6_{}", seed.simple());
        let uid = scheduled_teams_user(&pool, &sub).await;
        let mut v: Value = serde_json::from_str(&sub_with_schedule(
            &sub,
            uid,
            "price_wh_pro",
            Some("sub_sched_6"),
        ))
        .unwrap();
        v["items"]["data"][0]["price"]["recurring"] = json!({"interval": "year"});
        let (base, cap) = mock_routes(vec![
            (format!("/v1/subscriptions/{sub}"), v.to_string()),
            (
                "/v1/subscription_schedules/sub_sched_6/release".into(),
                json!({"id": "sub_sched_6", "status": "released"}).to_string(),
            ),
        ])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let obj = json!({"id": sub, "object": "subscription"});
        assert_eq!(
            send(&pool, "customer.subscription.updated", obj).await,
            StatusCode::OK
        );
        assert_eq!(row(&pool, uid).await.0, "pro");
        assert_eq!(scheduled(&pool, uid).await, CLEARED);
        assert_eq!(
            requests(&cap),
            [
                format!("GET /v1/subscriptions/{sub}"),
                "POST /v1/subscription_schedules/sub_sched_6/release".to_string(),
            ]
        );
        let interval: Option<String> =
            sqlx::query_scalar("SELECT billing_interval FROM users WHERE id = $1")
                .bind(uid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(interval.as_deref(), Some("year"));
    }

    #[tokio::test]
    async fn subscription_without_schedule_clears_the_scheduled_change() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let seed = seed_user(&pool).await;
        let sub = format!("sub_sc2_{}", seed.simple());
        let uid = scheduled_teams_user(&pool, &sub).await;

        updated_with(&pool, uid, &sub, "price_wh_teams", None).await;
        assert_eq!(row(&pool, uid).await.0, "teams");
        assert_eq!(scheduled(&pool, uid).await, CLEARED);
    }

    #[tokio::test]
    async fn schedule_end_events_clear_the_scheduled_change() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        for (kind, field) in [
            ("subscription_schedule.released", "released_subscription"),
            ("subscription_schedule.canceled", "subscription"),
            ("subscription_schedule.completed", "subscription"),
        ] {
            let seed = seed_user(&pool).await;
            let sub = format!("sub_sc3_{}", seed.simple());
            let uid = scheduled_teams_user(&pool, &sub).await;
            let (base, cap) = mock_routes(vec![(
                format!("/v1/subscriptions/{sub}"),
                sub_with_schedule(&sub, uid, "price_wh_teams", None),
            )])
            .await;
            std::env::set_var("STRIPE_API_BASE", &base);
            let mut obj = json!({"id": "sub_sched_1", "object": "subscription_schedule",
                "subscription": null, "released_subscription": null});
            obj[field] = json!(sub);
            assert_eq!(send(&pool, kind, obj).await, StatusCode::OK, "{kind}");
            assert_eq!(scheduled(&pool, uid).await, CLEARED, "{kind}");
            assert_eq!(row(&pool, uid).await.0, "teams", "{kind}");
            assert_eq!(requests(&cap), [format!("GET /v1/subscriptions/{sub}")]);
        }
    }

    #[tokio::test]
    async fn release_of_an_older_schedule_keeps_the_new_one() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let seed = seed_user(&pool).await;
        let sub = format!("sub_sc4_{}", seed.simple());
        let uid = scheduled_teams_user(&pool, &sub).await;
        let (base, _cap) = mock_routes(vec![(
            format!("/v1/subscriptions/{sub}"),
            sub_with_schedule(&sub, uid, "price_wh_teams", Some("sub_sched_new")),
        )])
        .await;
        std::env::set_var("STRIPE_API_BASE", &base);
        let obj = json!({"id": "sub_sched_old", "object": "subscription_schedule",
            "subscription": null, "released_subscription": sub});
        assert_eq!(
            send(&pool, "subscription_schedule.released", obj).await,
            StatusCode::OK
        );
        assert_eq!(scheduled(&pool, uid).await, kept());
    }

    #[tokio::test]
    async fn deleted_subscription_clears_the_scheduled_change() {
        let pool = crate::test_pool_or_skip!();
        let _env = Env::new(NOWHERE);
        let seed = seed_user(&pool).await;
        let sub = format!("sub_sc5_{}", seed.simple());
        let uid = scheduled_teams_user(&pool, &sub).await;
        let status = send(&pool, "customer.subscription.deleted", json!({"id": sub})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, uid).await.0, "free");
        assert_eq!(scheduled(&pool, uid).await, CLEARED);
    }

    /// Stripe whose first answer about a subscription is slow; later ones are `then`.
    /// The receiver fires once the first request has arrived.
    async fn slow_first_read(
        first: String,
        then: String,
    ) -> (String, tokio::sync::oneshot::Receiver<()>) {
        use axum::{routing::any, Router};
        use std::sync::{Arc, Mutex};
        let (arrived, wait) = tokio::sync::oneshot::channel();
        let first = Arc::new(Mutex::new(Some((first, arrived))));
        let app = Router::new().route(
            "/{*p}",
            any(move || {
                let (first, then) = (first.lock().unwrap().take(), then.clone());
                async move {
                    let Some((first, arrived)) = first else {
                        return then;
                    };
                    let _ = arrived.send(());
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    first
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (base, wait)
    }

    /// Delivers `later` while the first delivery is still waiting for its answer from Stripe.
    async fn overlapping(pool: &PgPool, uid: Uuid, sub: &str, read: (&str, &str), later: &str) {
        let json = |status| {
            sub_json(
                sub,
                Some(uid),
                status,
                "price_wh_pro",
                "prod_any",
                "cus_race",
            )
        };
        let (base, arrived) = slow_first_read(json(read.0), json(read.1)).await;
        let _env = Env::new(&base);
        let obj = json!({"id": sub, "object": "subscription"});
        let (a, b) = tokio::join!(
            send(pool, "customer.subscription.created", obj.clone()),
            async {
                arrived.await.unwrap();
                send(pool, later, obj.clone()).await
            }
        );
        assert_eq!((a, b), (StatusCode::OK, StatusCode::OK));
    }

    #[tokio::test]
    async fn an_older_read_never_overwrites_a_newer_one() {
        let pool = crate::test_pool_or_skip!();
        let uid = seed_user(&pool).await;
        let sub = format!("sub_race_{}", uid.simple());
        overlapping(
            &pool,
            uid,
            &sub,
            ("incomplete", "active"),
            "customer.subscription.updated",
        )
        .await;
        assert_eq!(row(&pool, uid).await, paid(&sub));
    }

    #[tokio::test]
    async fn a_read_from_before_the_end_does_not_link_the_subscription_again() {
        let pool = crate::test_pool_or_skip!();
        let uid = paying_user(&pool, &format!("sub_end_{}", Uuid::new_v4().simple())).await;
        let sub = row(&pool, uid).await.2.expect("linked");
        overlapping(
            &pool,
            uid,
            &sub,
            ("active", "canceled"),
            "customer.subscription.deleted",
        )
        .await;
        let after = row(&pool, uid).await;
        assert_eq!((after.0.as_str(), after.2), ("free", None));
    }

    #[tokio::test]
    async fn unknown_user_is_200_and_changes_nothing() {
        let pool = crate::test_pool_or_skip!();
        let bystander = seed_user(&pool).await;
        let ls_sub = format!("ls_{}", bystander.simple());
        sqlx::query(
            "UPDATE users SET subscription_tier = 'pro', billing_provider = 'lemonsqueezy',
                billing_subscription_id = $2, billing_subscription_status = 'active'
             WHERE id = $1",
        )
        .bind(bystander)
        .bind(&ls_sub)
        .execute(&pool)
        .await
        .unwrap();
        let before = row(&pool, bystander).await;
        let sub = format!("sub_unk_{}", bystander.simple());
        let cus = format!("cus_unk_{}", bystander.simple());
        let (base, _cap) = mock_routes(vec![
            (
                format!("/v1/subscriptions/{sub}"),
                sub_json(&sub, None, "active", "price_wh_pro", "prod_any", &cus),
            ),
            (
                format!("/v1/customers/{cus}"),
                json!({"id": cus, "email": format!("nobody-{}@example.invalid", bystander.simple())})
                    .to_string(),
            ),
        ])
        .await;
        let _env = Env::new(&base);
        let status = send(
            &pool,
            "customer.subscription.updated",
            json!({"id": sub, "object": "subscription"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(row(&pool, bystander).await, before);
        let linked: i64 =
            sqlx::query_scalar("SELECT count(*) FROM users WHERE billing_subscription_id = $1")
                .bind(&sub)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(linked, 0);
    }
}
