use axum::{extract::State, http::StatusCode, response::sse::{Event, KeepAlive, Sse}, Json};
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
use crate::{PresenceMap, UsageMap};

const MAX_BLOB_SIZE: usize = 5 * 1024 * 1024; // 5 MB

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

// ─── Put blob ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PutBlobRequest {
    pub device_id: String,
    pub blob: String, // base64
    pub metadata: serde_json::Value,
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
    .fetch_one(&pool)
    .await
    .map_err(|err| {
        error!(error = %err, user_id = %auth.0, device_id = %body.device_id, "Failed to upsert sync blob");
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

const TEAMMATES_SQL: &str =
    "SELECT DISTINCT tm2.user_id \
     FROM team_members tm1 \
     JOIN team_members tm2 ON tm1.team_id = tm2.team_id \
     WHERE tm1.user_id = $1 AND tm2.user_id != $1";

struct PresenceGuard {
    user_id: Uuid,
    presence: PresenceMap,
    usage: UsageMap,
    notifier: SyncNotifier,
    pool: PgPool,
}

fn presence_join(presence: &PresenceMap, user_id: Uuid) {
    *presence.entry(user_id).or_insert(0) += 1;
}

/// `Some(stale connection ids)` only when this was the user's last open stream.
/// Usage is cleared under the presence entry lock so a concurrent join can't lose its announcements.
fn presence_leave(presence: &PresenceMap, usage: &UsageMap, user_id: Uuid) -> Option<Vec<String>> {
    let dashmap::mapref::entry::Entry::Occupied(mut entry) = presence.entry(user_id) else {
        return None;
    };
    if *entry.get() > 1 {
        *entry.get_mut() -= 1;
        return None;
    }
    let stale = usage
        .remove(&user_id)
        .map(|(_, set)| set.iter().map(|s| s.clone()).collect())
        .unwrap_or_default();
    entry.remove();
    Some(stale)
}

impl Drop for PresenceGuard {
    fn drop(&mut self) {
        let Some(stale_connections) = presence_leave(&self.presence, &self.usage, self.user_id) else {
            return;
        };
        let (notifier, pool, user_id) = (self.notifier.clone(), self.pool.clone(), self.user_id);
        tokio::spawn(async move {
            let teammates: Vec<Uuid> = sqlx::query_scalar(TEAMMATES_SQL)
                .bind(user_id)
                .fetch_all(&pool)
                .await
                .unwrap_or_default();
            for recipient in &teammates {
                notifier.notify_presence_changed(*recipient, user_id, false);
            }
            // For each connection the user was broadcasting, fan out stop events to
            // teammates who can currently View that connection.
            for connection_id in stale_connections {
                let recipients = crate::object_authz::connection_viewers(&pool, &connection_id, user_id)
                    .await
                    .unwrap_or_default();
                for recipient in recipients {
                    notifier.notify_connection_usage_changed(
                        recipient,
                        user_id,
                        connection_id.clone(),
                        false,
                    );
                }
            }
        });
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
    axum::Extension(presence): axum::Extension<PresenceMap>,
    axum::Extension(usage): axum::Extension<UsageMap>,
    axum::Extension(drain): axum::Extension<crate::shutdown::Drain>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let user_id = auth.0;

    // Opening the stream is the app starting up or reconnecting — the coarsest
    // honest "this account is still in use" signal we have. Fire-and-forget.
    crate::last_seen::touch(&pool, user_id);

    // Register as online and fan-out to teammates.
    presence_join(&presence, user_id);
    let guard = PresenceGuard { user_id, presence, usage, notifier: notifier.clone(), pool: pool.clone() };
    let teammates: Vec<Uuid> = sqlx::query_scalar(TEAMMATES_SQL)
        .bind(user_id)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();
    for recipient in &teammates {
        notifier.notify_presence_changed(*recipient, user_id, true);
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
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(30))
            .text("heartbeat"),
    )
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
mod presence_tests {
    use super::*;
    use dashmap::DashMap;
    use std::sync::Arc;

    fn maps() -> (PresenceMap, UsageMap) {
        (Arc::new(DashMap::new()), Arc::new(DashMap::new()))
    }

    fn announce(usage: &UsageMap, user: Uuid, connection_id: &str) {
        usage.entry(user).or_default().insert(connection_id.to_string());
    }

    #[test]
    fn closing_one_of_two_streams_keeps_user_online_and_usage() {
        let (presence, usage) = maps();
        let user = Uuid::new_v4();
        presence_join(&presence, user);
        presence_join(&presence, user);
        announce(&usage, user, "conn-1");

        assert_eq!(presence_leave(&presence, &usage, user), None);
        assert!(presence.contains_key(&user));
        assert!(usage.get(&user).is_some_and(|s| s.contains("conn-1")));
    }

    #[test]
    fn closing_last_stream_goes_offline_and_returns_stale_usage() {
        let (presence, usage) = maps();
        let user = Uuid::new_v4();
        presence_join(&presence, user);
        presence_join(&presence, user);
        announce(&usage, user, "conn-1");

        assert_eq!(presence_leave(&presence, &usage, user), None);
        assert_eq!(presence_leave(&presence, &usage, user), Some(vec!["conn-1".to_string()]));
        assert!(!presence.contains_key(&user));
        assert!(usage.get(&user).is_none());
    }

    #[test]
    fn leave_without_join_is_a_no_op() {
        let (presence, usage) = maps();
        let user = Uuid::new_v4();
        announce(&usage, user, "conn-1");

        assert_eq!(presence_leave(&presence, &usage, user), None);
        assert!(usage.get(&user).is_some());
    }

    #[test]
    fn other_users_are_untouched() {
        let (presence, usage) = maps();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        presence_join(&presence, a);
        presence_join(&presence, b);
        announce(&usage, b, "conn-b");

        assert_eq!(presence_leave(&presence, &usage, a), Some(vec![]));
        assert!(presence.contains_key(&b));
        assert!(usage.get(&b).is_some());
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
            }),
        ).await;

        assert!(matches!(res, Err(StatusCode::BAD_REQUEST)));
    }

    #[tokio::test]
    async fn put_blob_rejects_oversize_payload() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let too_big = vec![0u8; 5 * 1024 * 1024 + 1]; // MAX_BLOB_SIZE + 1

        let res = put_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(SyncNotifier::new()),
            Json(PutBlobRequest {
                device_id: "d1".into(),
                blob: b64(&too_big),
                metadata: serde_json::json!({}),
            }),
        ).await;

        assert!(matches!(res, Err(StatusCode::PAYLOAD_TOO_LARGE)));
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
