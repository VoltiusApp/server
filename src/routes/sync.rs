use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware,
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, put},
    Extension, Json, Router,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::convert::Infallible;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tracing::{error, info, warn};
use uuid::Uuid;
use crate::auth::AuthUser;
use crate::sync_notifier::{SyncEvent, SyncNotifier};

const MAX_BLOB_SIZE: usize = 5 * 1024 * 1024; // 5 MB
/// A full blob in base64, plus room for the JSON around it.
const MAX_PUT_BODY: usize = MAX_BLOB_SIZE.div_ceil(3) * 4 + 64 * 1024;

/// Blob routes, Pro only: auth, then the sync rate limit, then the tier check.
pub fn pro_routes(pool: &PgPool, limiter: crate::rate_limit::SyncRateLimiter, notifier: SyncNotifier) -> Router<PgPool> {
    Router::new()
        .route("/v1/sync/blob", get(get_blob))
        .route("/v1/sync/blob", put(put_blob).layer(DefaultBodyLimit::max(MAX_PUT_BODY)))
        .route("/v1/sync/versions", get(list_versions))
        .route("/v1/sync/versions/{id}", get(get_version))
        .layer(middleware::from_fn(crate::auth::require_pro))
        .layer(middleware::from_fn(crate::rate_limit::sync_rate_limit))
        .layer(Extension(limiter))
        .layer(middleware::from_fn_with_state(pool.clone(), crate::auth::auth_middleware))
        .layer(Extension(notifier))
}

// ─── Get blob ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct GetBlobQuery {
    pub device_id: Option<String>,
}

#[derive(Serialize)]
pub struct BlobResponse {
    pub blob: String, // base64
    pub metadata: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

pub async fn get_blob(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Query(query): axum::extract::Query<GetBlobQuery>,
) -> Result<Json<BlobResponse>, StatusCode> {
    let row = if let Some(device_id) = &query.device_id {
        sqlx::query_as::<_, (Vec<u8>, serde_json::Value, DateTime<Utc>)>(
            "SELECT blob, metadata, updated_at FROM sync_blobs WHERE user_id = $1 AND device_id = $2",
        )
        .bind(auth.0)
        .bind(device_id)
        .fetch_optional(&pool)
        .await
    } else {
        sqlx::query_as::<_, (Vec<u8>, serde_json::Value, DateTime<Utc>)>(
            "SELECT blob, metadata, updated_at FROM sync_blobs WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(auth.0)
        .fetch_optional(&pool)
        .await
    }
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, "Failed to fetch sync blob");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or_else(|| {
        warn!(user_id = %auth.0, device_id = ?query.device_id, "Sync blob not found");
        StatusCode::NOT_FOUND
    })?;

    info!(user_id = %auth.0, device_id = ?query.device_id, "Sync blob fetched");

    Ok(Json(BlobResponse {
        blob: base64::engine::general_purpose::STANDARD.encode(&row.0),
        metadata: row.1,
        updated_at: row.2,
    }))
}

// ─── Versions ────────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow)]
pub struct VersionSummary {
    pub id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub device_id: String,
    pub metadata: serde_json::Value,
    pub size_bytes: i32,
    pub reason: String,
}

#[derive(Serialize)]
pub struct VersionList {
    pub versions: Vec<VersionSummary>,
}

pub async fn list_versions(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<VersionList>, StatusCode> {
    let versions = sqlx::query_as::<_, VersionSummary>(
        "SELECT id, captured_at, device_id, metadata, size_bytes, reason \
         FROM sync_blob_versions WHERE user_id = $1 ORDER BY captured_at DESC",
    )
    .bind(auth.0)
    .fetch_all(&pool)
    .await
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, "Failed to list vault versions");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(VersionList { versions }))
}

#[derive(Serialize)]
pub struct VersionBlob {
    pub blob: String, // base64
    pub metadata: serde_json::Value,
    pub captured_at: DateTime<Utc>,
    pub reason: String,
}

pub async fn get_version(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<VersionBlob>, StatusCode> {
    let row = sqlx::query_as::<_, (Vec<u8>, serde_json::Value, DateTime<Utc>, String)>(
        "SELECT blob, metadata, captured_at, reason FROM sync_blob_versions WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(auth.0)
    .fetch_optional(&pool)
    .await
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, "Failed to fetch vault version");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(VersionBlob {
        blob: base64::engine::general_purpose::STANDARD.encode(&row.0),
        metadata: row.1,
        captured_at: row.2,
        reason: row.3,
    }))
}

// ─── Put blob ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PutBlobRequest {
    pub device_id: String,
    pub blob: String, // base64
    pub metadata: serde_json::Value,
    #[serde(default)]
    pub snapshot_before: bool,
}

#[derive(Serialize)]
pub struct PutBlobResponse {
    pub updated_at: DateTime<Utc>,
}

pub async fn put_blob(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    Json(body): Json<PutBlobRequest>,
) -> Result<Json<PutBlobResponse>, StatusCode> {
    let blob_bytes = base64::engine::general_purpose::STANDARD
        .decode(&body.blob)
        .map_err(|_| {
            warn!(user_id = %auth.0, device_id = %body.device_id, "Invalid base64 blob payload");
            StatusCode::BAD_REQUEST
        })?;

    if blob_bytes.len() > MAX_BLOB_SIZE {
        warn!(
            user_id = %auth.0,
            device_id = %body.device_id,
            blob_size = blob_bytes.len(),
            max_blob_size = MAX_BLOB_SIZE,
            "Blob payload exceeds size limit"
        );
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let size_bytes = blob_bytes.len() as i32;

    let mut tx = pool.begin().await.map_err(|err| {
        error!(error = %err, user_id = %auth.0, "Failed to begin sync blob transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    crate::vault_history::capture_before_put(
        &mut tx,
        auth.0,
        &body.device_id,
        body.snapshot_before,
        crate::vault_history::history_days(),
    )
        .await
        .map_err(|err| {
            error!(error = %err, user_id = %auth.0, device_id = %body.device_id, "Failed to capture vault version");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let row = sqlx::query_as::<_, (DateTime<Utc>,)>(
        r#"
        INSERT INTO sync_blobs (user_id, device_id, blob, metadata, size_bytes)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (user_id, device_id)
        DO UPDATE SET blob = EXCLUDED.blob, metadata = EXCLUDED.metadata,
                      size_bytes = EXCLUDED.size_bytes, updated_at = now()
        RETURNING updated_at
        "#,
    )
    .bind(auth.0)
    .bind(&body.device_id)
    .bind(&blob_bytes)
    .bind(&body.metadata)
    .bind(size_bytes)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, device_id = %body.device_id, "Failed to upsert sync blob");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    tx.commit().await.map_err(|err| {
        error!(error = %err, user_id = %auth.0, device_id = %body.device_id, "Failed to commit sync blob");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    info!(
        user_id = %auth.0,
        device_id = %body.device_id,
        blob_size = blob_bytes.len(),
        "Sync blob upserted"
    );

    notifier.notify(auth.0, body.device_id.clone());

    Ok(Json(PutBlobResponse {
        updated_at: row.0,
    }))
}

// ─── List devices ────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub metadata: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct DevicesResponse {
    pub devices: Vec<DeviceInfo>,
}

pub async fn list_devices(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<DevicesResponse>, StatusCode> {
    let rows = sqlx::query_as::<_, (String, serde_json::Value, DateTime<Utc>)>(
        "SELECT device_id, metadata, updated_at FROM sync_blobs WHERE user_id = $1 ORDER BY updated_at DESC",
    )
    .bind(auth.0)
    .fetch_all(&pool)
    .await
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, "Failed to list sync devices");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    info!(user_id = %auth.0, device_count = rows.len(), "Sync devices listed");

    let devices = rows
        .into_iter()
        .map(|(device_id, metadata, updated_at)| DeviceInfo {
            device_id,
            metadata,
            updated_at,
        })
        .collect();

    Ok(Json(DevicesResponse { devices }))
}

// ─── Delete blob ─────────────────────────────────────────────────────────────

pub async fn delete_blob(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Path(device_id): axum::extract::Path<String>,
) -> Result<StatusCode, StatusCode> {
    sqlx::query("DELETE FROM sync_blobs WHERE user_id = $1 AND device_id = $2")
        .bind(auth.0)
        .bind(&device_id)
        .execute(&pool)
        .await
        .map_err(|err| {
            error!(error = %err, user_id = %auth.0, device_id = %device_id, "Failed to delete sync blob");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    info!(user_id = %auth.0, device_id = %device_id, "Sync blob deleted");

    Ok(StatusCode::NO_CONTENT)
}

// ─── SSE stream ──────────────────────────────────────────────────────────────

struct PresenceGuard {
    stream: crate::presence::Stream,
    pool: PgPool,
}

impl Drop for PresenceGuard {
    fn drop(&mut self) {
        crate::presence::close_stream(self.pool.clone(), self.stream);
    }
}

/// Long-lived SSE connection. Sends the pusher's device_id whenever another
/// device uploads a blob for this account. The client ignores events where
/// the device_id matches its own (preventing push→event→push loops).
pub async fn sync_stream(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(current): axum::Extension<crate::auth::CurrentSession>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::Extension(instance): axum::Extension<std::sync::Arc<crate::instances::Instance>>,
    axum::Extension(drain): axum::Extension<crate::shutdown::Drain>,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let user_id = auth.0;

    // Opening the stream is the app starting up or reconnecting — the coarsest
    // honest "this account is still in use" signal we have. Fire-and-forget.
    crate::last_seen::touch(&pool, user_id);

    let guard = PresenceGuard { stream: crate::presence::Stream::new(user_id, instance.id()), pool: pool.clone() };
    if let Err(e) = crate::presence::open_stream(&pool, &notifier, &guard.stream).await {
        error!(error = %e, %user_id, "Presence stream not recorded; refusing the stream so the app retries");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    let rx = notifier.subscribe();

    let events = BroadcastStream::new(rx).take_while(move |msg| match msg {
        Ok(event) => stream_continues(event, user_id, current.0),
        Err(_) => true,
    });

    let stream = events.filter_map(move |msg| {
        let _guard = &guard;
        match msg {
            Ok(SyncEvent::BlobPushed { user_id: uid, device_id }) if uid == user_id => {
                Some(Ok(Event::default().data(device_id)))
            }
            Ok(SyncEvent::MembershipChanged { user_id: uid, team_id, added }) if uid == user_id => {
                let kind = if added { "added" } else { "removed" };
                Some(Ok(Event::default().data(format!("membership_changed:{}:{}", kind, team_id))))
            }
            Ok(SyncEvent::VaultKeyChanged { user_id: uid }) if uid == user_id => {
                Some(Ok(Event::default().data("vault_key_changed")))
            }
            Ok(SyncEvent::PlanChanged { user_id: uid }) if uid == user_id => {
                Some(Ok(Event::default().data("plan_changed")))
            }
            Ok(SyncEvent::PresenceChanged { recipient, subject, online }) if recipient == user_id => {
                let status = if online { "online" } else { "offline" };
                Some(Ok(Event::default().data(format!("presence:{}:{}", subject, status))))
            }
            Ok(SyncEvent::ConnectionUsageChanged { recipient, subject, connection_id, in_use })
                if recipient == user_id =>
            {
                let flag = if in_use { 1 } else { 0 };
                Some(Ok(Event::default().data(format!(
                    "using:{}:{}:{}",
                    subject, connection_id, flag
                ))))
            }
            Ok(SyncEvent::SessionShared { recipient, session_id, host_user_id }) if recipient == user_id => {
                Some(Ok(Event::default().data(format!("session_shared:{}:{}", session_id, host_user_id))))
            }
            Ok(SyncEvent::SessionEnded { recipient, session_id }) if recipient == user_id => {
                Some(Ok(Event::default().data(format!("session_ended:{}", session_id))))
            }
            Ok(_) => None,
            // Lagged: we missed some events, tell the client to sync anyway
            Err(_) => Some(Ok(Event::default().data("sync"))),
        }
    });

    // Ending the stream is what lets a draining server finish this response.
    let stream = futures_util::StreamExt::take_until(stream, drain.stopping());
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(30))
            .text("heartbeat"),
    ))
}

fn stream_continues(event: &SyncEvent, user_id: Uuid, session: Option<Uuid>) -> bool {
    match event {
        SyncEvent::LoginSessionsEnded { user_id: uid, ended } => *uid != user_id || !ended.covers(session),
        SyncEvent::ListenerLost => false,
        _ => true,
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    #[tokio::test]
    async fn a_stream_whose_presence_cannot_be_recorded_is_refused() {
        let refused = sync_stream(
            State(crate::test_support::dead_pool().await),
            axum::Extension(AuthUser(Uuid::new_v4())),
            axum::Extension(crate::auth::CurrentSession(None)),
            axum::Extension(SyncNotifier::new()),
            axum::Extension(crate::instances::Instance::renewed(None)),
            axum::Extension(crate::shutdown::Drain::new()),
        )
        .await;
        assert_eq!(refused.err(), Some(StatusCode::SERVICE_UNAVAILABLE));
    }
    use crate::sync_notifier::EndedSessions;

    #[test]
    fn the_stream_ends_on_listener_loss_and_on_its_own_sign_out_only() {
        let (user, other, session) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        assert!(!stream_continues(&SyncEvent::ListenerLost, user, Some(session)));
        assert!(!stream_continues(&SyncEvent::ListenerLost, user, None));
        let ended = |user_id| SyncEvent::LoginSessionsEnded { user_id, ended: EndedSessions::One(session) };
        assert!(!stream_continues(&ended(user), user, Some(session)));
        assert!(stream_continues(&ended(other), user, Some(session)));
        assert!(stream_continues(&SyncEvent::AccessChanged { team: None }, user, Some(session)));
        assert!(stream_continues(&SyncEvent::PlanChanged { user_id: user }, user, Some(session)));
    }
}

#[cfg(test)]
mod authz_tests {
    use super::*;
    use crate::auth::AuthUser;
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::seed_user;
    use axum::extract::{Query, State};
    use axum::http::StatusCode;
    use axum::{Extension, Json};

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    async fn insert_version(pool: &PgPool, user: Uuid, bytes: &[u8], at: &str, reason: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason) \
             VALUES ($1, 'd', $2, '{\"k\":1}', $3, $4::timestamptz, $5) RETURNING id",
        )
        .bind(user)
        .bind(bytes)
        .bind(bytes.len() as i32)
        .bind(at)
        .bind(reason)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn list_versions_newest_first_without_blobs() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let old = insert_version(&pool, user, b"old", "2026-01-01T10:00:00Z", "auto").await;
        let new = insert_version(&pool, user, b"newer", "2026-01-02T10:00:00Z", "pre_restore").await;

        let Json(res) = list_versions(State(pool.clone()), Extension(AuthUser(user))).await.unwrap();
        let json = serde_json::to_value(&res).unwrap();
        assert!(!json.to_string().contains("\"blob\""));
        let v = json["versions"].as_array().unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["id"], new.to_string());
        assert_eq!(v[0]["reason"], "pre_restore");
        assert_eq!(v[0]["size_bytes"], 5);
        assert_eq!(v[0]["device_id"], "d");
        assert_eq!(v[0]["metadata"]["k"], 1);
        assert_eq!(v[1]["id"], old.to_string());
        assert!(v[0]["captured_at"].as_str().unwrap().starts_with("2026-01-02T10:00:00"));
    }

    #[tokio::test]
    async fn get_version_returns_the_bytes() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let id = insert_version(&pool, user, b"vault-bytes", "2026-01-01T10:00:00Z", "auto").await;

        let Json(res) = get_version(State(pool.clone()), Extension(AuthUser(user)), axum::extract::Path(id)).await.unwrap();
        assert_eq!(res.blob, b64(b"vault-bytes"));
        assert_eq!(res.reason, "auto");
        assert_eq!(res.metadata["k"], 1);
    }

    #[tokio::test]
    async fn get_version_of_another_user_is_404() {
        let pool = test_pool_or_skip!();
        let alice = seed_user(&pool).await;
        let bob = seed_user(&pool).await;
        let id = insert_version(&pool, bob, b"bob-secret", "2026-01-01T10:00:00Z", "auto").await;

        let res = get_version(State(pool.clone()), Extension(AuthUser(alice)), axum::extract::Path(id)).await;
        assert!(matches!(res, Err(StatusCode::NOT_FOUND)));
        let Json(list) = list_versions(State(pool.clone()), Extension(AuthUser(alice))).await.unwrap();
        assert!(list.versions.is_empty());
    }

    #[tokio::test]
    async fn get_version_unknown_id_is_404() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let res = get_version(State(pool.clone()), Extension(AuthUser(user)), axum::extract::Path(Uuid::new_v4())).await;
        assert!(matches!(res, Err(StatusCode::NOT_FOUND)));
    }

    #[tokio::test]
    async fn get_blob_not_found_when_absent() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = get_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Query(GetBlobQuery { device_id: None }),
        ).await;

        assert!(matches!(res, Err(StatusCode::NOT_FOUND)));
    }

    #[tokio::test]
    async fn get_blob_is_isolated_across_users() {
        let pool = test_pool_or_skip!();
        let alice = seed_user(&pool).await;
        let bob = seed_user(&pool).await;

        // Bob stores a blob under device "shared-name".
        let _ = put_blob(
            State(pool.clone()),
            Extension(AuthUser(bob)),
            Extension(SyncNotifier::new()),
            Json(PutBlobRequest {
                device_id: "shared-name".into(),
                blob: b64(b"bob-secret"),
                metadata: serde_json::json!({}),
                snapshot_before: false,
            }),
        ).await.unwrap();

        // Alice asks for the SAME device_id → must not see Bob's blob.
        let res = get_blob(
            State(pool.clone()),
            Extension(AuthUser(alice)),
            Query(GetBlobQuery { device_id: Some("shared-name".into()) }),
        ).await;

        assert!(matches!(res, Err(StatusCode::NOT_FOUND)), "cross-user blob must not leak");
    }

    #[tokio::test]
    async fn put_blob_rejects_invalid_base64() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = put_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(SyncNotifier::new()),
            Json(PutBlobRequest {
                device_id: "d1".into(),
                blob: "!!!not-base64!!!".into(),
                metadata: serde_json::json!({}),
                snapshot_before: false,
            }),
        ).await;

        assert!(matches!(res, Err(StatusCode::BAD_REQUEST)));
    }

    /// A Pro user's upload of `decoded` blob bytes through the whole pro route stack.
    async fn upload(pool: &PgPool, user: Uuid, decoded: usize) -> StatusCode {
        use tower::ServiceExt;
        let token = crate::auth::jwt::create_access_token(
            user,
            crate::auth::jwt::PlanClaims::own("pro"),
            None,
            false,
            false,
            false,
            true,
            None,
        )
        .unwrap();
        let limiter = crate::rate_limit::SyncRateLimiter(crate::rate_limit::RateLimiter::new(100, Duration::from_secs(3600)));
        let app = pro_routes(pool, limiter, SyncNotifier::new()).with_state(pool.clone());
        let body = serde_json::json!({"device_id": "big", "blob": b64(&vec![7u8; decoded]), "metadata": {}}).to_string();
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri("/v1/sync/blob")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_free_user_gets_402_on_the_versions_list() {
        use tower::ServiceExt;
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let token = crate::auth::jwt::create_access_token(
            user,
            crate::auth::jwt::PlanClaims::own("free"),
            None,
            false,
            false,
            false,
            true,
            None,
        )
        .unwrap();
        let limiter = crate::rate_limit::SyncRateLimiter(crate::rate_limit::RateLimiter::new(100, Duration::from_secs(3600)));
        let app = pro_routes(&pool, limiter, SyncNotifier::new()).with_state(pool.clone());
        let req = axum::http::Request::builder()
            .uri("/v1/sync/versions")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn a_pro_upload_of_three_mib_is_stored() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        assert_eq!(upload(&pool, user, 3 * 1024 * 1024).await, StatusCode::OK);

        let stored: i32 = sqlx::query_scalar("SELECT size_bytes FROM sync_blobs WHERE user_id = $1 AND device_id = 'big'")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, 3 * 1024 * 1024);
    }

    #[tokio::test]
    async fn an_upload_just_over_the_blob_cap_is_too_large() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        assert_eq!(upload(&pool, user, MAX_BLOB_SIZE + 1).await, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(upload(&pool, user, MAX_BLOB_SIZE + 512 * 1024).await, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn put_get_list_delete_roundtrip() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let _ = put_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(SyncNotifier::new()),
            Json(PutBlobRequest {
                device_id: "dev-x".into(),
                blob: b64(b"payload"),
                metadata: serde_json::json!({"os": "linux"}),
                snapshot_before: false,
            }),
        ).await.unwrap();

        // get returns the stored bytes (re-encoded base64).
        let Json(got) = get_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Query(GetBlobQuery { device_id: Some("dev-x".into()) }),
        ).await.unwrap();
        assert_eq!(got.blob, b64(b"payload"));

        // list_devices shows the one device.
        let Json(devices) = list_devices(State(pool.clone()), Extension(AuthUser(user))).await.unwrap();
        assert_eq!(devices.devices.len(), 1);
        assert_eq!(devices.devices[0].device_id, "dev-x");

        // delete removes it → subsequent get is 404.
        let del = delete_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            axum::extract::Path("dev-x".to_string()),
        ).await.unwrap();
        assert_eq!(del, StatusCode::NO_CONTENT);
        let after = get_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Query(GetBlobQuery { device_id: Some("dev-x".into()) }),
        ).await;
        assert!(matches!(after, Err(StatusCode::NOT_FOUND)));
    }
}
