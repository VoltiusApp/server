use crate::settings::{self, Setting};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::postgres::PgConnectOptions;
use sqlx::PgPool;
use tokio::time::Instant;
use tracing::{error, info, warn};
use uuid::Uuid;

pub const LEASE: Duration = Duration::from_secs(15);
pub const RENEW_EVERY: Duration = Duration::from_secs(5);
const DEREGISTER_WITHIN: Duration = Duration::from_secs(5);

pub struct Instance {
    id: Uuid,
    internal_url: String,
    draining: AtomicBool,
    stopped: AtomicBool,
    failing: AtomicBool,
    renewed_at: Mutex<Option<Instant>>,
    writes: tokio::sync::Mutex<()>,
}

impl Instance {
    fn new(internal_url: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            internal_url,
            draining: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            failing: AtomicBool::new(false),
            renewed_at: Mutex::new(None),
            writes: tokio::sync::Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn renewed(renewed_at: Option<Instant>) -> Arc<Self> {
        let instance = Self::serving("http://test:8081".into());
        *instance.renewed_at.lock().unwrap() = renewed_at;
        instance
    }

    #[cfg(test)]
    pub(crate) fn serving(internal_url: String) -> Arc<Self> {
        Arc::new(Self::new(internal_url))
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn internal_url(&self) -> &str {
        &self.internal_url
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub fn lease_is_fresh(&self) -> bool {
        self.renewed_at
            .lock()
            .unwrap()
            .is_some_and(|at| at.elapsed() < LEASE)
    }

    pub async fn renew(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let _writing = self.writes.lock().await;
        if self.stopped.load(Ordering::SeqCst) {
            return Ok(());
        }
        let started = Instant::now();
        sqlx::query(
            "INSERT INTO server_instances (id, internal_url, lease_until, draining) \
             VALUES ($1, $2, now() + make_interval(secs => $3), $4) \
             ON CONFLICT (id) DO UPDATE SET lease_until = EXCLUDED.lease_until, draining = EXCLUDED.draining",
        )
        .bind(self.id)
        .bind(&self.internal_url)
        .bind(LEASE.as_secs_f64())
        .bind(self.is_draining())
        .execute(pool)
        .await?;
        *self.renewed_at.lock().unwrap() = Some(started);
        Ok(())
    }

    async fn renew_logged(&self, pool: &PgPool) {
        match self.renew(pool).await {
            Ok(()) => {
                if self.failing.swap(false, Ordering::SeqCst) {
                    info!(instance = %self.id, "Instance lease renewed again");
                }
            }
            Err(e) => {
                if !self.failing.swap(true, Ordering::SeqCst) {
                    warn!(instance = %self.id, error = %e, "Instance lease renewal failed");
                }
            }
        }
    }

    pub fn spawn_renewal(self: &Arc<Self>, pool: PgPool) {
        let instance = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(RENEW_EVERY);
            interval.tick().await;
            loop {
                interval.tick().await;
                if instance.stopped.load(Ordering::SeqCst) {
                    return;
                }
                instance.renew_logged(&pool).await;
            }
        });
    }

    pub async fn mark_draining(&self, pool: &PgPool) {
        self.draining.store(true, Ordering::SeqCst);
        self.renew_logged(pool).await;
    }

    pub async fn deregister(&self, pool: &PgPool) {
        self.stopped.store(true, Ordering::SeqCst);
        let delete = async {
            let _writing = self.writes.lock().await;
            sqlx::query("DELETE FROM server_instances WHERE id = $1")
                .bind(self.id)
                .execute(pool)
                .await
        };
        let error = match tokio::time::timeout(DEREGISTER_WITHIN, delete).await {
            Ok(Ok(_)) => return,
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timed out".to_string(),
        };
        warn!(instance = %self.id, %error, "Could not remove the instance row; its lease will expire");
    }
}

pub async fn register(pool: &PgPool, internal_url: String) -> Arc<Instance> {
    let instance = Arc::new(Instance::new(internal_url));
    match instance.renew(pool).await {
        Ok(()) => info!(instance = %instance.id, internal_url = %instance.internal_url, "Instance registered"),
        Err(e) => {
            instance.failing.store(true, Ordering::SeqCst);
            error!(instance = %instance.id, error = %e, "Instance registration failed; retrying with the lease renewal");
        }
    }
    instance
}

/// SQL that is true while the instance named by `instance_column` holds a fresh lease.
pub fn holds_fresh_lease(instance_column: &str) -> String {
    format!("EXISTS (SELECT 1 FROM server_instances i WHERE i.id = {instance_column} AND i.lease_until >= now())")
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Registered {
    pub id: Uuid,
    pub internal_url: String,
    pub started_at: DateTime<Utc>,
    pub lease_until: DateTime<Utc>,
    pub draining: bool,
}

pub async fn live(pool: &PgPool) -> Result<Vec<Registered>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, internal_url, started_at, lease_until, draining FROM server_instances \
         WHERE lease_until >= now() ORDER BY started_at, id",
    )
    .fetch_all(pool)
    .await
}

pub async fn sweep_expired(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM server_instances WHERE lease_until < now() - interval '1 hour'")
        .execute(pool)
        .await?;
    Ok(done.rows_affected())
}

pub fn internal_url(configured: Option<&str>, port: u16, database_url: &str) -> String {
    if let Some(url) = configured.map(str::trim).filter(|u| !u.is_empty()) {
        return url.to_string();
    }
    if let Some(ip) = local_ip_towards(database_url) {
        return format!("http://{}", SocketAddr::new(ip, port));
    }
    let host = settings::get(Setting::Hostname)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| Ipv4Addr::LOCALHOST.to_string());
    format!("http://{host}:{port}")
}

fn local_ip_towards(database_url: &str) -> Option<IpAddr> {
    let options = PgConnectOptions::from_str(database_url).ok()?;
    let host = options.get_host();
    if host.starts_with('/') {
        return None;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((host, options.get_port())).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pool_or_skip;

    async fn row(pool: &PgPool, id: Uuid) -> Option<(f64, bool)> {
        sqlx::query_as(
            "SELECT EXTRACT(EPOCH FROM lease_until - now())::float8, draining \
             FROM server_instances WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn register_writes_a_row_with_a_fifteen_second_lease() {
        let pool = test_pool_or_skip!();
        let instance = register(&pool, "http://a:8081".into()).await;
        let (left, draining) = row(&pool, instance.id()).await.expect("row");
        assert!((10.0..=15.0).contains(&left), "lease left: {left}");
        assert!(!draining);
        assert!(instance.lease_is_fresh());
        instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn renew_recreates_a_row_the_sweeper_deleted() {
        let pool = test_pool_or_skip!();
        let instance = register(&pool, "http://a:8081".into()).await;
        sqlx::query("DELETE FROM server_instances WHERE id = $1")
            .bind(instance.id())
            .execute(&pool)
            .await
            .unwrap();
        instance.renew(&pool).await.unwrap();
        assert!(row(&pool, instance.id()).await.is_some());
        instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn mark_draining_sets_the_flag_and_the_column() {
        let pool = test_pool_or_skip!();
        let instance = register(&pool, "http://a:8081".into()).await;
        instance.mark_draining(&pool).await;
        assert!(instance.is_draining());
        assert!(row(&pool, instance.id()).await.unwrap().1);
        instance.renew(&pool).await.unwrap();
        assert!(row(&pool, instance.id()).await.unwrap().1);
        instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn deregister_deletes_the_row_and_stops_renewing() {
        let pool = test_pool_or_skip!();
        let instance = register(&pool, "http://a:8081".into()).await;
        instance.deregister(&pool).await;
        assert!(row(&pool, instance.id()).await.is_none());
        instance.renew(&pool).await.unwrap();
        assert!(row(&pool, instance.id()).await.is_none());
    }

    #[tokio::test]
    async fn renew_after_deregister_never_recreates_the_row() {
        let pool = test_pool_or_skip!();
        for _ in 0..20 {
            let instance = register(&pool, "http://a:8081".into()).await;
            let renewing = {
                let (instance, pool) = (instance.clone(), pool.clone());
                tokio::spawn(async move { instance.renew(&pool).await })
            };
            instance.deregister(&pool).await;
            renewing.await.unwrap().unwrap();
            assert!(row(&pool, instance.id()).await.is_none());
        }
    }

    #[tokio::test]
    async fn sweep_removes_only_rows_expired_for_over_an_hour() {
        let pool = test_pool_or_skip!();
        let old = crate::test_support::expired_instance(&pool, "2 hours").await;
        let recent = crate::test_support::expired_instance(&pool, "10 minutes").await;
        sweep_expired(&pool).await.unwrap();
        let left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM server_instances WHERE id = ANY($1)")
            .bind(vec![old, recent])
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(left, vec![recent]);
        sqlx::query("DELETE FROM server_instances WHERE id = $1")
            .bind(recent)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_older_than_fifteen_seconds_is_not_fresh() {
        let instance = Instance::renewed(Some(Instant::now()));
        assert!(instance.lease_is_fresh());
        tokio::time::advance(LEASE + Duration::from_secs(1)).await;
        assert!(!instance.lease_is_fresh());
        assert!(!Instance::renewed(None).lease_is_fresh());
    }

    #[test]
    fn internal_url_prefers_the_configured_value() {
        let db = "postgres://u:p@127.0.0.1:5432/db";
        assert_eq!(internal_url(Some("http://a:1"), 8081, db), "http://a:1");
        assert_eq!(internal_url(None, 8081, db), "http://127.0.0.1:8081");
        assert_eq!(internal_url(Some("  "), 8081, db), "http://127.0.0.1:8081");
    }
}
