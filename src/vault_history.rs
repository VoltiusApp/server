use sqlx::PgConnection;
use uuid::Uuid;

/// Saves the device's live row as a version before an upload replaces it.
/// Must run in the same transaction as the upsert.
pub async fn capture_before_put(
    tx: &mut PgConnection,
    user_id: Uuid,
    device_id: &str,
    snapshot_before: bool,
) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('vault_history:' || $1::text))")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    let live: Option<(bool,)> = sqlx::query_as(
        "SELECT true FROM sync_blobs WHERE user_id = $1 AND device_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    if live.is_none() {
        return Ok(());
    }

    let reason = if snapshot_before { "pre_restore" } else { "auto" };
    sqlx::query(
        r#"
        INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason)
        SELECT user_id, device_id, blob, metadata, size_bytes, updated_at, $3
        FROM sync_blobs
        WHERE user_id = $1 AND device_id = $2
          AND ($4 OR NOT EXISTS (
              SELECT 1 FROM sync_blob_versions
              WHERE user_id = $1 AND reason = 'auto' AND created_at >= date_trunc('hour', now())
          ))
        "#,
    )
    .bind(user_id)
    .bind(device_id)
    .bind(reason)
    .bind(snapshot_before)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::auth::AuthUser;
    use crate::routes::sync::{put_blob, PutBlobRequest};
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::seed_user;
    use axum::extract::State;
    use axum::{Extension, Json};
    use base64::Engine;
    use sqlx::PgPool;
    use uuid::Uuid;

    async fn put(pool: &PgPool, user: Uuid, device: &str, bytes: &[u8], snapshot_before: bool) {
        let _ = put_blob(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(SyncNotifier::new()),
            Json(PutBlobRequest {
                device_id: device.into(),
                blob: base64::engine::general_purpose::STANDARD.encode(bytes),
                metadata: serde_json::json!({}),
                snapshot_before,
            }),
        )
        .await
        .unwrap();
    }

    async fn count(pool: &PgPool, user: Uuid, reason: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sync_blob_versions WHERE user_id = $1 AND reason = $2")
            .bind(user)
            .bind(reason)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn first_upload_of_a_device_stores_no_version() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v1", false).await;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_blob_versions WHERE user_id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn second_upload_saves_the_previous_state() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v1", false).await;
        let v1_updated: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM sync_blobs WHERE user_id = $1 AND device_id = 'a'")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        put(&pool, user, "a", b"v2", false).await;
        let rows: Vec<(Vec<u8>, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT blob, reason, captured_at FROM sync_blob_versions WHERE user_id = $1",
        )
        .bind(user)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, b"v1");
        assert_eq!(rows[0].1, "auto");
        assert_eq!(rows[0].2, v1_updated);
    }

    #[tokio::test]
    async fn one_auto_version_per_hour_per_user() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        for b in [&b"v1"[..], b"v2", b"v3"] {
            put(&pool, user, "a", b, false).await;
        }
        for b in [&b"w1"[..], b"w2"] {
            put(&pool, user, "b", b, false).await;
        }
        assert_eq!(count(&pool, user, "auto").await, 1);
    }

    #[tokio::test]
    async fn next_hour_saves_again() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v1", false).await;
        put(&pool, user, "a", b"v2", false).await;
        sqlx::query("UPDATE sync_blob_versions SET created_at = now() - interval '61 minutes' WHERE user_id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        put(&pool, user, "a", b"v3", false).await;
        assert_eq!(count(&pool, user, "auto").await, 2);
    }

    #[tokio::test]
    async fn snapshot_before_always_saves_the_devices_previous_row() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v1", false).await;
        put(&pool, user, "a", b"v2", false).await;
        put(&pool, user, "a", b"v3", true).await;
        let blob: Vec<u8> = sqlx::query_scalar(
            "SELECT blob FROM sync_blob_versions WHERE user_id = $1 AND reason = 'pre_restore'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(blob, b"v2");
    }

    #[tokio::test]
    async fn versions_are_per_user() {
        let pool = test_pool_or_skip!();
        let alice = seed_user(&pool).await;
        let bob = seed_user(&pool).await;
        for (u, first, second) in [(alice, &b"alice1"[..], &b"alice2"[..]), (bob, b"bob1", b"bob2")] {
            put(&pool, u, "same", first, false).await;
            put(&pool, u, "same", second, false).await;
        }
        for (u, expected) in [(alice, &b"alice1"[..]), (bob, b"bob1")] {
            let blobs: Vec<Vec<u8>> = sqlx::query_scalar("SELECT blob FROM sync_blob_versions WHERE user_id = $1")
                .bind(u)
                .fetch_all(&pool)
                .await
                .unwrap();
            assert_eq!(blobs, vec![expected.to_vec()]);
        }
    }
}
