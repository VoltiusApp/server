use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use sqlx::PgPool;

use crate::instances::Instance;
use crate::sync_notifier::SyncNotifier;

pub async fn health() -> &'static str {
    "ok\n"
}

pub async fn health_deep(State(pool): State<PgPool>) -> Response {
    let size = pool.size();
    let idle = pool.num_idle();

    match sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&pool).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({ "database": "ok", "pool_size": size, "pool_idle": idle })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "deep health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "database": "unreachable", "pool_size": size, "pool_idle": idle })),
            )
                .into_response()
        }
    }
}

pub async fn ready(
    State(pool): State<PgPool>,
    Extension(instance): Extension<Arc<Instance>>,
    Extension(notifier): Extension<SyncNotifier>,
) -> Response {
    let not_ready = |reason: &str| {
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "ready": false, "reason": reason }))).into_response()
    };
    if instance.is_draining() {
        return not_ready("draining");
    }
    if !instance.lease_is_fresh() {
        return not_ready("lease");
    }
    if !notifier.is_listening() {
        return not_ready("listener");
    }
    if sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&pool).await.is_err() {
        return not_ready("database");
    }
    (StatusCode::OK, Json(json!({ "ready": true, "instance": instance.id() }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_is_static_and_does_not_touch_the_database() {
        let app = Router::new().route("/health", get(health));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&bytes[..], b"ok\n");
    }

    #[tokio::test]
    async fn health_deep_reports_ok_against_a_live_pool() {
        let pool = crate::test_pool_or_skip!();
        let app = Router::new()
            .route("/health/deep", get(health_deep))
            .with_state(pool);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health/deep")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["database"], "ok");
        assert!(body["pool_size"].is_number());
        assert!(body["pool_idle"].is_number());
    }

    #[tokio::test]
    async fn health_deep_reports_503_when_the_database_is_unreachable() {
        let pool = crate::test_support::dead_pool().await;
        let app = Router::new()
            .route("/health/deep", get(health_deep))
            .with_state(pool);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health/deep")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["database"], "unreachable");
    }

    async fn ready_response(pool: PgPool, instance: Arc<Instance>) -> (StatusCode, serde_json::Value) {
        ready_with(pool, instance, SyncNotifier::new()).await
    }

    async fn ready_with(pool: PgPool, instance: Arc<Instance>, notifier: SyncNotifier) -> (StatusCode, serde_json::Value) {
        let app = Router::new()
            .route("/ready", get(ready))
            .layer(Extension(instance))
            .layer(Extension(notifier))
            .with_state(pool);
        let resp = app
            .oneshot(Request::builder().uri("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn ready_is_200_for_a_registered_instance() {
        let pool = crate::test_pool_or_skip!();
        let instance = crate::instances::register(&pool, "http://a:8081".into()).await;
        let (status, body) = ready_response(pool.clone(), instance.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ready"], true);
        instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn ready_is_503_while_draining() {
        let pool = crate::test_pool_or_skip!();
        let instance = crate::instances::register(&pool, "http://a:8081".into()).await;
        instance.mark_draining(&pool).await;
        let (status, body) = ready_response(pool.clone(), instance.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], "draining");
        instance.deregister(&pool).await;
    }

    #[tokio::test]
    async fn ready_is_503_when_the_lease_is_stale() {
        let pool = crate::test_support::dead_pool().await;
        let (status, body) = ready_response(pool, Instance::renewed(None)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], "lease");
    }

    #[tokio::test]
    async fn ready_is_503_while_the_listener_is_down() {
        let pool = crate::test_pool_or_skip!();
        let url = std::env::var("TEST_DATABASE_URL").unwrap();
        let notifier = SyncNotifier::start(pool.clone(), &url).await;
        let name = notifier.listener_name().unwrap();
        let instance = Instance::renewed(Some(tokio::time::Instant::now()));
        let mut saw_listener_down = false;
        sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1")
            .bind(&name)
            .execute(&pool)
            .await
            .unwrap();
        for _ in 0..200 {
            let (status, body) = ready_with(pool.clone(), instance.clone(), notifier.clone()).await;
            if status == StatusCode::SERVICE_UNAVAILABLE && body["reason"] == "listener" {
                saw_listener_down = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(saw_listener_down, "listener loss reported as not ready");
    }

    #[tokio::test]
    async fn ready_is_503_when_the_database_is_unreachable() {
        let pool = crate::test_support::dead_pool().await;
        let instance = Instance::renewed(Some(tokio::time::Instant::now()));
        let (status, body) = ready_response(pool, instance).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["reason"], "database");
    }
}
