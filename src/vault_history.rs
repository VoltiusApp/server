use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const PRE_RESTORE_PER_DAY: i64 = 5;
const PRE_RESTORE_KEPT: i64 = 10;

pub fn history_days() -> i64 {
    static DAYS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *DAYS.get_or_init(|| {
        std::env::var("VAULT_HISTORY_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|d| *d > 0)
            .unwrap_or(30)
    })
}

/// Saves the device's live row as a version before an upload replaces it.
/// Must run in the same transaction as the upsert.
pub async fn capture_before_put(
    tx: &mut PgConnection,
    user_id: Uuid,
    device_id: &str,
    snapshot_before: bool,
    history_days: i64,
) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('vault_history:' || $1::text))")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

    let live: Option<(bool,)> = sqlx::query_as(
        "SELECT updated_at < now() - ($3 * INTERVAL '1 day') FROM sync_blobs WHERE user_id = $1 AND device_id = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(history_days)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((stale,)) = live else {
        return Ok(());
    };

    let pre_restore = snapshot_before && {
        let recent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sync_blob_versions \
             WHERE user_id = $1 AND reason = 'pre_restore' AND created_at > now() - interval '24 hours'",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        recent < PRE_RESTORE_PER_DAY
    };
    if stale && !pre_restore {
        return Ok(());
    }

    let reason = if pre_restore { "pre_restore" } else { "auto" };
    sqlx::query(
        r#"
        INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason)
        SELECT user_id, device_id, blob, metadata, size_bytes, updated_at, $3
        FROM sync_blobs
        WHERE user_id = $1 AND device_id = $2
          AND ($4 OR NOT EXISTS (
              SELECT 1 FROM sync_blob_versions
              WHERE user_id = $1 AND reason = 'auto' AND created_at >= date_trunc('hour', now(), 'UTC')
          ))
        "#,
    )
    .bind(user_id)
    .bind(device_id)
    .bind(reason)
    .bind(pre_restore)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Expires versions past `days` and thins `auto` ones older than 24 h to the
/// newest per user per UTC day. Only the newest 10 `pre_restore` per user are kept.
pub async fn prune(pool: &PgPool, days: i64) -> sqlx::Result<u64> {
    let expired = sqlx::query(
        "DELETE FROM sync_blob_versions WHERE captured_at < now() - ($1 * INTERVAL '1 day')",
    )
    .bind(days)
    .execute(pool)
    .await?
    .rows_affected();
    let thinned = sqlx::query(
        r#"
        DELETE FROM sync_blob_versions v
        WHERE v.reason = 'auto'
          AND v.captured_at < now() - interval '24 hours'
          AND EXISTS (
              SELECT 1 FROM sync_blob_versions n
              WHERE n.user_id = v.user_id
                AND n.reason = 'auto'
                AND date_trunc('day', n.captured_at, 'UTC') = date_trunc('day', v.captured_at, 'UTC')
                AND (n.captured_at, n.id) > (v.captured_at, v.id)
          )
        "#,
    )
    .execute(pool)
    .await?
    .rows_affected();
    let capped = sqlx::query(
        r#"
        DELETE FROM sync_blob_versions
        WHERE id IN (
            SELECT id FROM (
                SELECT id, row_number() OVER (PARTITION BY user_id ORDER BY captured_at DESC, id DESC) AS rn
                FROM sync_blob_versions WHERE reason = 'pre_restore'
            ) ranked WHERE rn > $1
        )
        "#,
    )
    .bind(PRE_RESTORE_KEPT)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(expired + thinned + capped)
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

    async fn ins(pool: &PgPool, user: Uuid, reason: &str, captured: &str) {
        sqlx::query(&format!(
            "INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason) \
             VALUES ($1, 'a', 'x', '{{}}', 1, {captured}, $2)"
        ))
        .bind(user)
        .bind(reason)
        .execute(pool)
        .await
        .unwrap();
    }

    const DAY3: &str = "date_trunc('day', now() - interval '3 days', 'UTC')";

    async fn at_day3(pool: &PgPool, user: Uuid, reason: &str, hour: i32) {
        sqlx::query(&format!(
            "INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason) \
             VALUES ($1, 'a', 'x', '{{}}', 1, {DAY3} + make_interval(hours => $2), $3)"
        ))
        .bind(user)
        .bind(hour)
        .bind(reason)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn total(pool: &PgPool, user: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sync_blob_versions WHERE user_id = $1")
            .bind(user)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn prune_deletes_versions_past_the_window() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        for r in ["auto", "pre_restore"] {
            sqlx::query(
                "INSERT INTO sync_blob_versions (user_id, device_id, blob, metadata, size_bytes, captured_at, reason) \
                 VALUES ($1, 'a', 'x', '{}', 1, now() - interval '31 days', $2), ($1, 'a', 'x', '{}', 1, now() - interval '29 days', $2)",
            )
            .bind(user)
            .bind(r)
            .execute(&pool)
            .await
            .unwrap();
        }
        super::prune(&pool, 30).await.unwrap();
        assert_eq!(count(&pool, user, "pre_restore").await, 1);
        assert_eq!(count(&pool, user, "auto").await, 1);
        let old: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sync_blob_versions WHERE user_id = $1 AND captured_at < now() - interval '30 days'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(old, 0);
    }

    #[tokio::test]
    async fn prune_keeps_every_auto_version_of_the_last_24h() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        for h in [1, 5, 9, 14, 23] {
            ins(&pool, user, "auto", &format!("now() - interval '{h} hours'")).await;
        }
        super::prune(&pool, 30).await.unwrap();
        assert_eq!(total(&pool, user).await, 5);
    }

    #[tokio::test]
    async fn prune_keeps_the_newest_auto_per_utc_day_after_24h() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        for h in [8, 12, 21] {
            at_day3(&pool, user, "auto", h).await;
        }
        super::prune(&pool, 30).await.unwrap();
        let hours: Vec<f64> = sqlx::query_scalar(&format!(
            "SELECT extract(hour from captured_at at time zone 'UTC')::float8 FROM sync_blob_versions WHERE user_id = $1 AND captured_at >= {DAY3}"
        ))
        .bind(user)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(hours, vec![21.0]);
        assert_eq!(total(&pool, user).await, 1);
    }

    #[tokio::test]
    async fn prune_never_thins_pre_restore() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        at_day3(&pool, user, "pre_restore", 8).await;
        at_day3(&pool, user, "pre_restore", 12).await;
        at_day3(&pool, user, "auto", 18).await;
        super::prune(&pool, 30).await.unwrap();
        assert_eq!(total(&pool, user).await, 3);
    }

    #[tokio::test]
    async fn prune_is_per_user() {
        let pool = test_pool_or_skip!();
        let alice = seed_user(&pool).await;
        let bob = seed_user(&pool).await;
        for u in [alice, bob] {
            for h in [8, 20] {
                at_day3(&pool, u, "auto", h).await;
            }
        }
        super::prune(&pool, 30).await.unwrap();
        assert_eq!(total(&pool, alice).await, 1);
        assert_eq!(total(&pool, bob).await, 1);
    }

    #[tokio::test]
    async fn pre_restore_is_capped_at_5_per_24h() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v0", false).await;
        for i in 0..7 {
            put(&pool, user, "a", format!("r{i}").as_bytes(), true).await;
        }
        assert_eq!(count(&pool, user, "pre_restore").await, 5);
        assert_eq!(count(&pool, user, "auto").await, 1);
    }

    #[tokio::test]
    async fn prune_keeps_only_newest_10_pre_restore_per_user() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let other = seed_user(&pool).await;
        for h in 1..=12 {
            ins(&pool, user, "pre_restore", &format!("now() - interval '{h} hours'")).await;
        }
        ins(&pool, other, "pre_restore", "now() - interval '1 hours'").await;
        super::prune(&pool, 30).await.unwrap();
        assert_eq!(count(&pool, user, "pre_restore").await, 10);
        assert_eq!(count(&pool, other, "pre_restore").await, 1);
        let oldest: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sync_blob_versions WHERE user_id = $1 AND captured_at < now() - interval '10.5 hours'",
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(oldest, 0);
    }

    #[tokio::test]
    async fn stale_device_row_is_not_versioned() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        put(&pool, user, "a", b"v1", false).await;
        sqlx::query("UPDATE sync_blobs SET updated_at = now() - interval '45 days' WHERE user_id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        put(&pool, user, "a", b"v2", false).await;
        assert_eq!(total(&pool, user).await, 0);
        sqlx::query("UPDATE sync_blobs SET updated_at = now() - interval '45 days' WHERE user_id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        put(&pool, user, "a", b"v3", true).await;
        assert_eq!(count(&pool, user, "pre_restore").await, 1);
    }
}
