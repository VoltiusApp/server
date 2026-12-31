pub mod config;
pub mod metrics;
pub mod stripe;

pub use config::{
    price_id_for, startup_misconfiguration, stripe_secret_key, stripe_webhook_secret, tier_for,
    Plan,
};

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{Semaphore, SemaphorePermit};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SubscriptionState {
    pub provider: &'static str,
    pub customer_id: Option<String>,
    pub subscription_id: String,
    pub price_id: Option<String>,
    pub product_id: Option<String>,
    pub status: String,
    pub cancelled: bool,
    pub renews_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub seat_count: Option<i32>,
    /// `month` or `year`; any other Stripe interval is stored as unknown.
    pub interval: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    CurrentOnly,
    FirstLink,
    MigrationRelink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistOutcome {
    Updated(Uuid),
    Ignored,
}

pub fn normalise_stripe_status(s: &str) -> &'static str {
    match s {
        "active" => "active",
        "trialing" => "trialing",
        "past_due" | "paused" => "past_due",
        "unpaid" => "unpaid",
        "canceled" | "incomplete_expired" => "expired",
        _ => "incomplete",
    }
}

pub(crate) fn stored_status(st: &SubscriptionState) -> &str {
    let live = matches!(st.status.as_str(), "active" | "trialing");
    if st.cancelled && live {
        "cancelled"
    } else if st.provider == "stripe" && st.status == "trialing" {
        // Checkout never sets a Stripe trial: only migrated subscriptions trial.
        "active"
    } else {
        &st.status
    }
}

pub async fn persist_for_user<'e>(
    exec: impl sqlx::PgExecutor<'e>,
    user_id: Uuid,
    st: &SubscriptionState,
    link: LinkMode,
) -> sqlx::Result<PersistOutcome> {
    let status = stored_status(st);
    let grants = status != "incomplete";
    let tier = tier_for(st.price_id.as_deref(), st.product_id.as_deref()).filter(|_| grants);
    let current_only = link == LinkMode::CurrentOnly;
    let row = sqlx::query_as::<_, (Uuid,)>(
        "UPDATE users SET
            subscription_tier = COALESCE($1, subscription_tier),
            billing_provider = $2,
            billing_customer_id = COALESCE($3, billing_customer_id),
            billing_subscription_id = $4,
            billing_subscription_status = $5,
            billing_price_id = COALESCE($6, billing_price_id),
            subscription_cancelled = $7,
            subscription_renews_at = $8,
            subscription_ends_at = $9,
            seat_count = CASE WHEN $13 THEN COALESCE($10, seat_count) ELSE seat_count END,
            trial_used = trial_used OR $13,
            trial_ends_at = CASE WHEN $13 THEN NULL ELSE trial_ends_at END,
            pro_trial_available = pro_trial_available AND NOT $13,
            teams_trial_available = teams_trial_available AND NOT $13,
            billing_interval = COALESCE($14, billing_interval)
         WHERE id = $11 AND admin_override = FALSE
           AND (NOT $12 OR billing_subscription_id = $4)
         RETURNING id",
    )
    .bind(tier)
    .bind(st.provider)
    .bind(&st.customer_id)
    .bind(&st.subscription_id)
    .bind(status)
    .bind(&st.price_id)
    .bind(st.cancelled)
    .bind(st.renews_at)
    .bind(st.ends_at)
    .bind(st.seat_count)
    .bind(user_id)
    .bind(current_only)
    .bind(grants)
    .bind(st.interval)
    .fetch_optional(exec)
    .await?;
    Ok(row.map_or(PersistOutcome::Ignored, |(id,)| PersistOutcome::Updated(id)))
}

/// How many locks this process holds or waits for at once. Each keeps a database connection
/// while Stripe answers, so a slow Stripe must not use up the pool. Others wait without one.
static LOCK_SLOTS: Semaphore = Semaphore::const_new(3);

/// A transaction holding the lock of one subscription.
pub struct SubscriptionLock {
    tx: Transaction<'static, Postgres>,
    _slot: SemaphorePermit<'static>,
}

impl SubscriptionLock {
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> sqlx::Result<()> {
        self.tx.commit().await
    }
}

/// Take the lock before reading the subscription from Stripe and store through it:
/// otherwise two webhooks can read in one order and write in the other, leaving the
/// older state behind.
pub async fn lock_subscription(
    pool: &PgPool,
    subscription_id: &str,
) -> sqlx::Result<SubscriptionLock> {
    let slot = LOCK_SLOTS
        .acquire()
        .await
        .map_err(|_| sqlx::Error::PoolClosed)?;
    let mut tx = pool.begin().await?;
    // The holder may be waiting for Stripe. Giving up answers 500, and Stripe sends the event again.
    sqlx::query("SET LOCAL lock_timeout = '15s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('billing_subscription:' || $1, 0))")
        .bind(subscription_id)
        .execute(&mut *tx)
        .await?;
    Ok(SubscriptionLock { tx, _slot: slot })
}

pub async fn end_subscription(
    conn: &mut PgConnection,
    subscription_id: &str,
    reason: &str,
) -> sqlx::Result<Option<Uuid>> {
    // An `incomplete` subscription never granted anything, so ending it only unlinks it.
    let ended = sqlx::query_as::<_, (Uuid, String, bool)>(
        "WITH old AS (
            SELECT id, subscription_tier,
                   billing_subscription_status IS NOT DISTINCT FROM 'incomplete' AS unpaid
              FROM users
             WHERE billing_subscription_id = $1 AND admin_override = FALSE
               FOR UPDATE
         )
         UPDATE users u SET
            subscription_tier = CASE WHEN old.unpaid THEN u.subscription_tier ELSE 'free' END,
            billing_subscription_id = NULL,
            billing_subscription_status = NULL,
            billing_price_id = NULL,
            subscription_cancelled = FALSE,
            subscription_renews_at = NULL,
            billing_scheduled_tier = NULL,
            billing_scheduled_seats = NULL,
            billing_scheduled_at = NULL,
            billing_interval = NULL,
            subscription_ends_at = CASE WHEN old.unpaid THEN u.subscription_ends_at
                                        ELSE COALESCE(u.subscription_ends_at, NOW()) END,
            trial_used = u.trial_used OR NOT old.unpaid,
            last_plan_ended_at = CASE WHEN old.unpaid THEN u.last_plan_ended_at ELSE now() END,
            last_plan_ended_kind = CASE WHEN old.unpaid THEN u.last_plan_ended_kind
                                        ELSE 'subscription' END
           FROM old
          WHERE u.id = old.id
         RETURNING u.id, old.subscription_tier, old.unpaid",
    )
    .bind(subscription_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((user_id, old_tier, unpaid)) = ended else {
        return Ok(None);
    };
    if unpaid {
        return Ok(Some(user_id));
    }
    sqlx::query(
        "INSERT INTO churn_events (user_id, from_tier, to_tier, reason) VALUES ($1, $2, 'free', $3)",
    )
    .bind(user_id)
    .bind(&old_tier)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    Ok(Some(user_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{env_lock, seed_user, EnvLockGuard};

    fn state(sub: &str, price: Option<&str>, status: &str) -> SubscriptionState {
        SubscriptionState {
            provider: "stripe",
            customer_id: Some("cus_1".into()),
            subscription_id: sub.into(),
            price_id: price.map(Into::into),
            product_id: None,
            status: status.into(),
            cancelled: false,
            renews_at: None,
            ends_at: None,
            seat_count: Some(3),
            interval: Some("year"),
        }
    }

    async fn row(
        pool: &PgPool,
        id: Uuid,
    ) -> (String, Option<String>, Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT subscription_tier, billing_provider, billing_subscription_id, billing_subscription_status FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[test]
    fn normalise_stripe_status_table() {
        for (i, o) in [
            ("active", "active"),
            ("trialing", "trialing"),
            ("past_due", "past_due"),
            ("unpaid", "unpaid"),
            ("incomplete", "incomplete"),
            ("canceled", "expired"),
            ("incomplete_expired", "expired"),
            ("paused", "past_due"),
        ] {
            assert_eq!(normalise_stripe_status(i), o, "{i}");
        }
    }

    #[test]
    fn stripe_trialing_is_stored_active_in_every_link_mode() {
        let mut st = state("sub_t", None, "trialing");
        assert_eq!(stored_status(&st), "active");
        st.cancelled = true;
        assert_eq!(stored_status(&st), "cancelled");
    }

    #[tokio::test]
    async fn stripe_trialing_persists_active_for_first_link_and_current_only() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        let sub = format!("sub_tr_{}", uid.simple());
        for link in [LinkMode::FirstLink, LinkMode::CurrentOnly] {
            let out = persist_for_user(&pool, uid, &state(&sub, None, "trialing"), link)
                .await
                .unwrap();
            assert_eq!(out, PersistOutcome::Updated(uid), "{link:?}");
            assert_eq!(
                row(&pool, uid).await.3.as_deref(),
                Some("active"),
                "{link:?}"
            );
        }
    }

    #[tokio::test]
    async fn persist_current_only_ignores_other_subscription() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        sqlx::query("UPDATE users SET billing_subscription_id='sub_new', subscription_tier='pro' WHERE id=$1")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        let out = persist_for_user(
            &pool,
            uid,
            &state("sub_old", None, "active"),
            LinkMode::CurrentOnly,
        )
        .await
        .unwrap();
        assert_eq!(out, PersistOutcome::Ignored);
        let r = row(&pool, uid).await;
        assert_eq!(r.0, "pro");
        assert_eq!(r.2.as_deref(), Some("sub_new"));
    }

    #[tokio::test]
    async fn persist_unknown_tier_keeps_stored_tier() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        sqlx::query(
            "UPDATE users SET billing_subscription_id='sub_1', subscription_tier='pro' WHERE id=$1",
        )
        .bind(uid)
        .execute(&pool)
        .await
        .unwrap();
        let out = persist_for_user(
            &pool,
            uid,
            &state("sub_1", Some("price_zzz_unknown"), "past_due"),
            LinkMode::CurrentOnly,
        )
        .await
        .unwrap();
        assert_eq!(out, PersistOutcome::Updated(uid));
        let r = row(&pool, uid).await;
        assert_eq!(r.0, "pro");
        assert_eq!(r.3.as_deref(), Some("past_due"));
    }

    #[tokio::test]
    async fn persist_first_link_sets_provider_and_clears_trials() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        std::env::set_var("BILLING_PRICE_TEAMS_MONTHLY", "price_t3_test");
        let uid = seed_user(&pool).await;
        sqlx::query("UPDATE users SET trial_ends_at = now() + interval '5 days', pro_trial_available=TRUE, teams_trial_available=TRUE WHERE id=$1")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        let out = persist_for_user(
            &pool,
            uid,
            &state("sub_f", Some("price_t3_test"), "active"),
            LinkMode::FirstLink,
        )
        .await
        .unwrap();
        std::env::remove_var("BILLING_PRICE_TEAMS_MONTHLY");
        assert_eq!(out, PersistOutcome::Updated(uid));
        let r = row(&pool, uid).await;
        assert_eq!((r.0.as_str(), r.1.as_deref()), ("teams", Some("stripe")));
        let t: (bool, bool, bool, bool, Option<i32>) = sqlx::query_as(
            "SELECT trial_ends_at IS NULL, trial_used, pro_trial_available, teams_trial_available, seat_count FROM users WHERE id=$1",
        )
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(t, (true, true, false, false, Some(3)));
    }

    #[tokio::test]
    async fn migration_relink_stores_trialing_as_active() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        sqlx::query("UPDATE users SET billing_provider='lemonsqueezy', billing_subscription_id='ls_1', subscription_tier='pro' WHERE id=$1")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        persist_for_user(
            &pool,
            uid,
            &state("sub_m", None, "trialing"),
            LinkMode::MigrationRelink,
        )
        .await
        .unwrap();
        let r = row(&pool, uid).await;
        assert_eq!(r.0, "pro");
        assert_eq!(r.1.as_deref(), Some("stripe"));
        assert_eq!(r.2.as_deref(), Some("sub_m"));
        assert_eq!(r.3.as_deref(), Some("active"));
    }

    #[tokio::test]
    async fn cancelled_live_subscription_is_stored_cancelled() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        let mut st = state("sub_c", None, "active");
        st.cancelled = true;
        persist_for_user(&pool, uid, &st, LinkMode::FirstLink)
            .await
            .unwrap();
        assert_eq!(row(&pool, uid).await.3.as_deref(), Some("cancelled"));
    }

    #[tokio::test]
    async fn admin_override_rows_untouched() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        sqlx::query("UPDATE users SET admin_override=TRUE, subscription_tier='business', billing_subscription_id='sub_a' WHERE id=$1")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        let out = persist_for_user(
            &pool,
            uid,
            &state("sub_a", None, "unpaid"),
            LinkMode::FirstLink,
        )
        .await
        .unwrap();
        assert_eq!(out, PersistOutcome::Ignored);
        assert_eq!(
            end_subscription(&mut pool.acquire().await.unwrap(), "sub_a", "x")
                .await
                .unwrap(),
            None
        );
        let r = row(&pool, uid).await;
        assert_eq!(r.0, "business");
        assert_eq!(r.3, None);
    }

    #[tokio::test]
    async fn end_subscription_clears_interval_and_scheduled_change() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        let sub = format!("sub_i_{}", uid.simple());
        sqlx::query(
            "UPDATE users SET subscription_tier = 'teams', billing_subscription_id = $2,
                billing_subscription_status = 'active', billing_interval = 'year',
                billing_scheduled_tier = 'pro', billing_scheduled_at = now() WHERE id = $1",
        )
        .bind(uid)
        .bind(&sub)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            end_subscription(&mut pool.acquire().await.unwrap(), &sub, "stripe_deleted")
                .await
                .unwrap(),
            Some(uid)
        );
        let r: (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT subscription_tier, billing_interval, billing_scheduled_tier FROM users WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(r, ("free".into(), None, None));
    }

    #[tokio::test]
    async fn end_subscription_downgrades_and_records_churn() {
        let pool = crate::test_pool_or_skip!();
        let _g = EnvLockGuard(env_lock());
        let uid = seed_user(&pool).await;
        sqlx::query("UPDATE users SET subscription_tier='pro', billing_subscription_id='sub_e', billing_subscription_status='active', billing_price_id='p' WHERE id=$1")
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            end_subscription(
                &mut pool.acquire().await.unwrap(),
                "sub_e",
                "stripe_deleted"
            )
            .await
            .unwrap(),
            Some(uid)
        );
        let r = row(&pool, uid).await;
        assert_eq!((r.0.as_str(), r.2, r.3), ("free", None, None));
        let k: (Option<String>, Option<String>) =
            sqlx::query_as("SELECT last_plan_ended_kind, billing_price_id FROM users WHERE id=$1")
                .bind(uid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(k, (Some("subscription".into()), None));
        let reason: String = sqlx::query_scalar("SELECT reason FROM churn_events WHERE user_id=$1")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(reason, "stripe_deleted");
    }
}
