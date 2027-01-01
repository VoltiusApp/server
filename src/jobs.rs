use std::future::Future;
use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::{PgPool, Postgres};
use tracing::{debug, warn};

#[derive(Clone, Copy, Debug)]
pub enum Job {
    Daily,
    Teams,
    Instances,
    Presence,
    RateLimits,
    Sessions,
    Billing,
    SignIns,
    CompanyDomains,
}

impl Job {
    pub fn key(self) -> i64 {
        match self {
            Job::Daily => 0x0076_6F6C_7469_0001,
            Job::Teams => 0x0076_6F6C_7469_0002,
            Job::Instances => 0x0076_6F6C_7469_0003,
            Job::Presence => 0x0076_6F6C_7469_0004,
            Job::RateLimits => 0x0076_6F6C_7469_0005,
            Job::Sessions => 0x0076_6F6C_7469_0006,
            Job::Billing => 0x0076_6F6C_7469_0007,
            Job::SignIns => 0x0076_6F6C_7469_0008,
            Job::CompanyDomains => 0x0076_6F6C_7469_0009,
        }
    }
}

// A session lock outlives a panic or a dropped future unless its connection dies with it.
struct Held(Option<PoolConnection<Postgres>>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            drop(conn.detach());
        }
    }
}

pub async fn exclusive<F, Fut>(pool: &PgPool, job: Job, run: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut conn = match pool.acquire().await {
        Ok(conn) => conn,
        Err(e) => {
            warn!(?job, error = %e, "Job skipped: no database connection");
            return false;
        }
    };
    let taken = sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
        .bind(job.key())
        .fetch_one(&mut *conn)
        .await;
    match taken {
        Ok(true) => {}
        Ok(false) => {
            debug!(?job, "Job skipped: another instance is running it");
            return false;
        }
        Err(e) => {
            warn!(?job, error = %e, "Job skipped: could not take its lock");
            return false;
        }
    }

    let mut held = Held(Some(conn));
    run().await;
    let Some(mut conn) = held.0.take() else {
        return true;
    };
    if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(job.key())
        .execute(&mut *conn)
        .await
    {
        warn!(?job, error = %e, "Job lock release failed; dropping its connection");
        drop(conn.detach());
    }
    true
}

pub fn spawn_every<F, Fut>(pool: PgPool, job: Job, period: Duration, run: F)
where
    F: Fn(PgPool) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            exclusive(&pool, job, || run(pool.clone())).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pool_or_skip;
    use sqlx::{Connection, PgConnection};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    async fn connect() -> PgConnection {
        PgConnection::connect(&std::env::var("TEST_DATABASE_URL").unwrap())
            .await
            .unwrap()
    }

    async fn can_take(conn: &mut PgConnection, job: Job) -> bool {
        for _ in 0..50 {
            let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                .bind(job.key())
                .fetch_one(&mut *conn)
                .await
                .unwrap();
            if taken {
                sqlx::query("SELECT pg_advisory_unlock($1)")
                    .bind(job.key())
                    .execute(&mut *conn)
                    .await
                    .unwrap();
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    #[tokio::test]
    async fn skips_the_run_while_another_session_holds_the_lock() {
        let pool = test_pool_or_skip!();
        let mut other = connect().await;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(Job::Teams.key())
            .execute(&mut other)
            .await
            .unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let result = exclusive(&pool, Job::Teams, || async move { flag.store(true, Ordering::SeqCst) }).await;
        assert!(!result);
        assert!(!ran.load(Ordering::SeqCst));
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(Job::Teams.key())
            .execute(&mut other)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn runs_and_releases_the_lock() {
        let pool = test_pool_or_skip!();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        assert!(exclusive(&pool, Job::Instances, || async move { flag.store(true, Ordering::SeqCst) }).await);
        assert!(ran.load(Ordering::SeqCst));
        assert!(can_take(&mut connect().await, Job::Instances).await);
    }

    #[tokio::test]
    async fn releases_the_lock_when_the_job_panics() {
        let pool = test_pool_or_skip!();
        let job = tokio::spawn({
            let pool = pool.clone();
            async move {
                exclusive(&pool, Job::Daily, || async { panic!("job failed") }).await;
            }
        });
        assert!(job.await.is_err());
        assert!(can_take(&mut connect().await, Job::Daily).await);
    }

    #[test]
    fn jobs_have_distinct_keys() {
        let keys = [
            Job::Daily.key(),
            Job::Teams.key(),
            Job::Instances.key(),
            Job::Presence.key(),
            Job::RateLimits.key(),
            Job::Sessions.key(),
            Job::Billing.key(),
            crate::single_instance::LOCK_KEY,
        ];
        for (i, a) in keys.iter().enumerate() {
            for b in &keys[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
