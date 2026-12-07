use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::sync_notifier::SyncNotifier;

pub const SWEEP_EVERY: Duration = Duration::from_secs(5);
const GRACE: Duration = Duration::from_secs(45);

pub async fn sweep(pool: &PgPool, notifier: &SyncNotifier, own: Uuid) -> Result<u64, sqlx::Error> {
    sweep_sessions(pool, notifier, own, None).await
}

#[cfg(test)]
async fn sweep_only(pool: &PgPool, notifier: &SyncNotifier, sessions: &[Uuid]) -> Result<u64, sqlx::Error> {
    sweep_sessions(pool, notifier, Uuid::new_v4(), Some(sessions)).await
}

// The running instance is alive whatever its lease says (a lapse during a Postgres outage).
async fn sweep_sessions(pool: &PgPool, notifier: &SyncNotifier, own: Uuid, only: Option<&[Uuid]>) -> Result<u64, sqlx::Error> {
    let owner_gone = format!(
        "ts.owner_instance IS DISTINCT FROM $2 AND NOT {}",
        crate::instances::holds_fresh_lease("ts.owner_instance")
    );
    sqlx::query(&format!(
        "UPDATE terminal_sessions ts \
         SET host_gone_at = COALESCE((SELECT i.lease_until FROM server_instances i WHERE i.id = ts.owner_instance), now()) \
         WHERE ts.ended_at IS NULL AND ts.host_gone_at IS NULL AND ($1::uuid[] IS NULL OR ts.id = ANY($1)) \
           AND {owner_gone}"
    ))
    .bind(only)
    .bind(own)
    .execute(pool)
    .await?;

    let gone: Vec<(Uuid, Uuid)> = sqlx::query_as(&format!(
        "SELECT ts.id, ts.host_user_id FROM terminal_sessions ts \
         WHERE ts.ended_at IS NULL AND ts.host_gone_at < now() - make_interval(secs => $3) \
           AND ($1::uuid[] IS NULL OR ts.id = ANY($1)) AND {owner_gone}"
    ))
    .bind(only)
    .bind(own)
    .bind(GRACE.as_secs_f64())
    .fetch_all(pool)
    .await?;

    let mut ended = 0;
    for (session_id, host_user_id) in gone {
        if let Ok(true) = crate::routes::terminal::end_active_session(pool, notifier, session_id, host_user_id).await {
            ended += 1;
        }
    }
    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_notifier::{SessionCommand, SyncEvent};
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_session, seed_user};

    async fn dead_instance(pool: &PgPool, expired_ago: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO server_instances (id, internal_url, lease_until) VALUES ($1, 'http://gone:8081', now() - $2::interval)",
        )
        .bind(id)
        .bind(expired_ago)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn owned_session(pool: &PgPool, owner: Option<Uuid>) -> Uuid {
        let session_id = seed_session(pool, seed_user(pool).await, "direct").await;
        sqlx::query("UPDATE terminal_sessions SET owner_instance = $2 WHERE id = $1")
            .bind(session_id)
            .bind(owner)
            .execute(pool)
            .await
            .unwrap();
        session_id
    }

    async fn state(pool: &PgPool, session_id: Uuid) -> (bool, bool) {
        sqlx::query_as("SELECT host_gone_at IS NOT NULL, ended_at IS NOT NULL FROM terminal_sessions WHERE id = $1")
            .bind(session_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn forget_instance(pool: &PgPool, id: Uuid) {
        sqlx::query("DELETE FROM server_instances WHERE id = $1").bind(id).execute(pool).await.unwrap();
    }

    #[tokio::test]
    async fn an_owner_with_a_fresh_lease_is_never_swept() {
        let pool = test_pool_or_skip!();
        let running = crate::instances::register(&pool, "http://a:8081".into()).await;
        let draining = crate::instances::register(&pool, "http://b:8081".into()).await;
        draining.mark_draining(&pool).await;
        let sessions = [owned_session(&pool, Some(running.id())).await, owned_session(&pool, Some(draining.id())).await];

        let ended = sweep_only(&pool, &SyncNotifier::new(), &sessions).await.unwrap();

        running.deregister(&pool).await;
        draining.deregister(&pool).await;
        assert_eq!(ended, 0);
        for session_id in sessions {
            assert_eq!(state(&pool, session_id).await, (false, false));
        }
    }

    #[tokio::test]
    async fn the_sweeping_instance_keeps_its_sessions_through_a_lease_lapse() {
        let pool = test_pool_or_skip!();
        let me = dead_instance(&pool, "20 seconds").await;
        let session_id = owned_session(&pool, Some(me)).await;
        let recovered = crate::instances::register(&pool, "http://c:8081".into()).await;
        let stale = owned_session(&pool, Some(recovered.id())).await;
        sqlx::query("UPDATE terminal_sessions SET host_gone_at = now() - interval '2 minutes' WHERE id = $1")
            .bind(stale)
            .execute(&pool)
            .await
            .unwrap();

        let ended = sweep_sessions(&pool, &SyncNotifier::new(), me, Some(&[session_id, stale])).await.unwrap();

        recovered.deregister(&pool).await;
        forget_instance(&pool, me).await;
        assert_eq!(ended, 0);
        assert_eq!(state(&pool, session_id).await, (false, false));
        assert_eq!(state(&pool, stale).await, (true, false), "a recovered owner keeps its session");
    }

    #[tokio::test]
    async fn a_dead_owner_starts_the_grace_clock_at_its_lease_expiry() {
        let pool = test_pool_or_skip!();
        let owner = dead_instance(&pool, "10 seconds").await;
        let session_id = owned_session(&pool, Some(owner)).await;

        sweep_only(&pool, &SyncNotifier::new(), &[session_id]).await.unwrap();

        let at_expiry: bool = sqlx::query_scalar(
            "SELECT ts.host_gone_at = i.lease_until FROM terminal_sessions ts JOIN server_instances i ON i.id = ts.owner_instance \
             WHERE ts.id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        forget_instance(&pool, owner).await;
        assert!(at_expiry);
        assert_eq!(state(&pool, session_id).await, (true, false), "still inside its grace");
    }

    #[tokio::test]
    async fn a_session_past_its_grace_is_ended_for_everyone() {
        let pool = test_pool_or_skip!();
        let owner = dead_instance(&pool, "1 minute").await;
        let session_id = owned_session(&pool, Some(owner)).await;
        let guest = seed_user(&pool).await;
        sqlx::query(
            "INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) \
             SELECT id, $2, host_user_id FROM terminal_sessions WHERE id = $1",
        )
        .bind(session_id)
        .bind(guest)
        .execute(&pool)
        .await
        .unwrap();
        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();

        let ended = sweep_only(&pool, &notifier, &[session_id]).await.unwrap();

        forget_instance(&pool, owner).await;
        assert_eq!(ended, 1);
        assert_eq!(state(&pool, session_id).await, (true, true));
        let published: Vec<SyncEvent> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        assert!(published.iter().any(|e| matches!(e,
            SyncEvent::SessionCommand { session, command: SessionCommand::End } if *session == session_id)));
        assert!(published.iter().any(|e| matches!(e,
            SyncEvent::SessionEnded { recipient, session_id: s } if *recipient == guest && *s == session_id)));
    }

    #[tokio::test]
    async fn a_row_without_owner_is_ended_after_the_grace() {
        let pool = test_pool_or_skip!();
        let session_id = owned_session(&pool, None).await;
        let notifier = SyncNotifier::new();

        assert_eq!(sweep_only(&pool, &notifier, &[session_id]).await.unwrap(), 0);
        assert_eq!(state(&pool, session_id).await, (true, false));

        sqlx::query("UPDATE terminal_sessions SET host_gone_at = now() - interval '46 seconds' WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(sweep_only(&pool, &notifier, &[session_id]).await.unwrap(), 1);
        assert_eq!(state(&pool, session_id).await, (true, true));
    }
}
