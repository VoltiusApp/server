use std::collections::HashSet;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use tracing::warn;
use uuid::Uuid;

use crate::sync_notifier::SyncNotifier;

pub const GRACE: Duration = Duration::from_secs(30);
pub const SWEEP_EVERY: Duration = Duration::from_secs(5);
const LOCK_CLASS: i32 = 0x766F_6C70;

pub const TEAMMATES_SQL: &str = "SELECT DISTINCT tm2.user_id \
     FROM team_members tm1 \
     JOIN team_members tm2 ON tm1.team_id = tm2.team_id \
     WHERE tm1.user_id = $1 AND tm2.user_id != $1";

const ALIVE: &str = "(s.closed_at IS NULL OR s.closed_at > now() - make_interval(secs => $2))";

fn grace_secs() -> f64 {
    GRACE.as_secs_f64()
}

async fn lock_user(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(LOCK_CLASS)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn teammates(pool: &PgPool, user_id: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(TEAMMATES_SQL).bind(user_id).fetch_all(pool).await.unwrap_or_else(|e| {
        warn!(error = %e, %user_id, "Teammates not listed; presence change not announced");
        Vec::new()
    })
}

pub async fn open_stream(
    pool: &PgPool,
    notifier: &SyncNotifier,
    user_id: Uuid,
    instance_id: Uuid,
) -> Result<Uuid, sqlx::Error> {
    let stream_id = Uuid::new_v4();
    let mut tx = pool.begin().await?;
    lock_user(&mut tx, user_id).await?;
    sqlx::query("INSERT INTO presence_streams (id, user_id, instance_id) VALUES ($1, $2, $3)")
        .bind(stream_id)
        .bind(user_id)
        .bind(instance_id)
        .execute(&mut *tx)
        .await?;
    let came_online = sqlx::query_scalar::<_, bool>(
        "INSERT INTO user_presence (user_id, online) VALUES ($1, true) \
         ON CONFLICT (user_id) DO UPDATE SET online = true, changed_at = now() WHERE NOT user_presence.online \
         RETURNING true",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?
    .is_some();
    tx.commit().await?;
    if came_online {
        for recipient in teammates(pool, user_id).await {
            notifier.notify_presence_changed(recipient, user_id, true);
        }
    }
    Ok(stream_id)
}

pub fn close_stream(pool: PgPool, stream_id: Uuid) {
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(1);
        for _ in 0..6 {
            match sqlx::query("UPDATE presence_streams SET closed_at = now() WHERE id = $1 AND closed_at IS NULL")
                .bind(stream_id)
                .execute(&pool)
                .await
            {
                Ok(_) => return,
                Err(e) => warn!(error = %e, %stream_id, "Presence stream not marked closed; retrying"),
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
        }
    });
}

async fn alive_in(executor: impl sqlx::PgExecutor<'_>, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS(SELECT 1 FROM presence_streams s WHERE s.user_id = $1 AND {ALIVE})"
    ))
    .bind(user_id)
    .bind(grace_secs())
    .fetch_one(executor)
    .await
}

pub async fn has_alive_stream(pool: &PgPool, user_id: Uuid) -> Result<bool, sqlx::Error> {
    alive_in(pool, user_id).await
}

pub async fn sweep(pool: &PgPool, notifier: &SyncNotifier) -> Result<u64, sqlx::Error> {
    sweep_users(pool, notifier, None).await
}

async fn sweep_users(pool: &PgPool, notifier: &SyncNotifier, only: Option<&[Uuid]>) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE presence_streams s \
         SET closed_at = COALESCE((SELECT i.lease_until FROM server_instances i WHERE i.id = s.instance_id), now()) \
         WHERE s.closed_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM server_instances i \
                           WHERE i.id = s.instance_id AND i.lease_until >= now() - make_interval(secs => $1))",
    )
    .bind(grace_secs())
    .execute(pool)
    .await?;

    let candidates: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT p.user_id FROM user_presence p \
         WHERE p.online AND ($1::uuid[] IS NULL OR p.user_id = ANY($1)) \
           AND NOT EXISTS (SELECT 1 FROM presence_streams s WHERE s.user_id = p.user_id AND {ALIVE})"
    ))
    .bind(only)
    .bind(grace_secs())
    .fetch_all(pool)
    .await?;

    let mut went_offline = 0;
    for user_id in candidates {
        let mut tx = pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        if alive_in(&mut *tx, user_id).await? {
            continue;
        }
        let flipped = sqlx::query("UPDATE user_presence SET online = false, changed_at = now() WHERE user_id = $1 AND online")
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
        if !flipped {
            continue;
        }
        let stale: Vec<String> =
            sqlx::query_scalar("DELETE FROM connection_usage WHERE user_id = $1 RETURNING connection_id")
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        went_offline += 1;
        for recipient in teammates(pool, user_id).await {
            notifier.notify_presence_changed(recipient, user_id, false);
        }
        for connection_id in stale {
            let viewers = crate::object_authz::connection_viewers(pool, &connection_id, user_id).await.unwrap_or_default();
            for recipient in viewers {
                notifier.notify_connection_usage_changed(recipient, user_id, connection_id.clone(), false);
            }
        }
    }

    sqlx::query("DELETE FROM presence_streams WHERE closed_at < now() - make_interval(secs => $1)")
        .bind(grace_secs())
        .execute(pool)
        .await?;
    Ok(went_offline)
}

pub async fn set_usage(pool: &PgPool, user_id: Uuid, connection_id: &str, in_use: bool) -> Result<bool, sqlx::Error> {
    if !in_use {
        sqlx::query("DELETE FROM connection_usage WHERE user_id = $1 AND connection_id = $2")
            .bind(user_id)
            .bind(connection_id)
            .execute(pool)
            .await?;
        return Ok(true);
    }
    let mut tx = pool.begin().await?;
    lock_user(&mut tx, user_id).await?;
    if !alive_in(&mut *tx, user_id).await? {
        return Ok(false);
    }
    sqlx::query("INSERT INTO connection_usage (user_id, connection_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(user_id)
        .bind(connection_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

pub async fn usage_of(pool: &PgPool, users: &[Uuid]) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT user_id, connection_id FROM connection_usage WHERE user_id = ANY($1)")
        .bind(users)
        .fetch_all(pool)
        .await
}

pub async fn online_among(pool: &PgPool, users: &[Uuid]) -> Result<HashSet<Uuid>, sqlx::Error> {
    let online: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM user_presence WHERE online AND user_id = ANY($1)")
        .bind(users)
        .fetch_all(pool)
        .await?;
    Ok(online.into_iter().collect())
}

pub async fn online_users(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT user_id FROM user_presence WHERE online ORDER BY user_id").fetch_all(pool).await
}

pub async fn online_teammates(pool: &PgPool, user_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT p.user_id FROM user_presence p WHERE p.online AND p.user_id IN ({TEAMMATES_SQL}) ORDER BY p.user_id"
    ))
    .bind(user_id)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
pub(crate) async fn live_instance(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO server_instances (id, internal_url, lease_until) VALUES ($1, 'http://test:8081', now() + interval '1 hour')")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    id
}

#[cfg(test)]
pub(crate) async fn sweep_only(pool: &PgPool, notifier: &SyncNotifier, users: &[Uuid]) -> u64 {
    sweep_users(pool, notifier, Some(users)).await.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_notifier::SyncEvent;
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, member_with_role, seed_team, seed_team_object, seed_user};
    use tokio::sync::broadcast;

    struct Pair {
        user: Uuid,
        mate: Uuid,
        notifier: SyncNotifier,
        rx: broadcast::Receiver<SyncEvent>,
    }

    async fn pair(pool: &PgPool) -> Pair {
        let user = seed_user(pool).await;
        let mate = seed_user(pool).await;
        let team = seed_team(pool, mate).await;
        add_member(pool, team, mate).await;
        add_member(pool, team, user).await;
        let notifier = SyncNotifier::new();
        let rx = notifier.subscribe();
        Pair { user, mate, notifier, rx }
    }

    fn presence_events(rx: &mut broadcast::Receiver<SyncEvent>, subject_of: Uuid) -> Vec<(Uuid, bool)> {
        let mut seen = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let SyncEvent::PresenceChanged { recipient, subject, online } = event {
                if subject == subject_of {
                    seen.push((recipient, online));
                }
            }
        }
        seen
    }

    async fn backdate_closed(pool: &PgPool, stream: Uuid) {
        sqlx::query("UPDATE presence_streams SET closed_at = now() - interval '31 seconds' WHERE id = $1")
            .bind(stream)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn online(pool: &PgPool, user: Uuid) -> bool {
        online_among(pool, &[user]).await.unwrap().contains(&user)
    }

    #[tokio::test]
    async fn opening_a_first_stream_announces_online_once() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, true)]);
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn closing_one_of_two_streams_keeps_the_user_online() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let a = open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        backdate_closed(&pool, a).await;
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        assert!(presence_events(&mut p.rx, p.user).is_empty());
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn the_last_stream_closed_past_the_grace_turns_the_user_offline_and_clears_usage() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let team: Uuid = sqlx::query_scalar("SELECT team_id FROM team_members WHERE user_id = $1")
            .bind(p.user)
            .fetch_one(&pool)
            .await
            .unwrap();
        let connection = format!("conn-{}", Uuid::new_v4());
        seed_team_object(&pool, team, p.mate, &connection, "connection").await;
        let viewer = member_with_role(&pool, team, 0).await;
        let stream = open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        assert!(set_usage(&pool, p.user, &connection, true).await.unwrap());
        backdate_closed(&pool, stream).await;
        presence_events(&mut p.rx, p.user);

        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 1);

        let mut offline_to = Vec::new();
        let mut usage_off_to = Vec::new();
        while let Ok(event) = p.rx.try_recv() {
            match event {
                SyncEvent::PresenceChanged { recipient, subject, online: false } if subject == p.user => offline_to.push(recipient),
                SyncEvent::ConnectionUsageChanged { recipient, subject, connection_id, in_use: false }
                    if subject == p.user && connection_id == connection =>
                {
                    usage_off_to.push(recipient)
                }
                _ => {}
            }
        }
        assert!(offline_to.contains(&p.mate) && offline_to.contains(&viewer));
        assert!(usage_off_to.contains(&viewer));
        assert!(usage_of(&pool, &[p.user]).await.unwrap().is_empty());
        assert!(!online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn a_stream_closed_within_the_grace_keeps_the_user_online() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let stream = open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        sqlx::query("UPDATE presence_streams SET closed_at = now() WHERE id = $1").bind(stream).execute(&pool).await.unwrap();
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        assert!(presence_events(&mut p.rx, p.user).is_empty(), "a reconnect within the grace announces nothing");
        assert!(online(&pool, p.user).await);
    }

    async fn instance_with_lease(pool: &PgPool, seconds_ago: i32) -> Uuid {
        let id = live_instance(pool).await;
        sqlx::query("UPDATE server_instances SET lease_until = now() - make_interval(secs => $2) WHERE id = $1")
            .bind(id)
            .bind(seconds_ago as f64)
            .execute(pool)
            .await
            .unwrap();
        id
    }

    #[tokio::test]
    async fn streams_of_an_instance_dead_past_the_grace_are_closed_at_its_lease() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        open_stream(&pool, &p.notifier, p.user, instance_with_lease(&pool, 31).await).await.unwrap();
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 1);
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, false)]);
    }

    #[tokio::test]
    async fn a_briefly_stale_lease_keeps_its_streams_open() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let stream = open_stream(&pool, &p.notifier, p.user, instance_with_lease(&pool, 5).await).await.unwrap();
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        let closed: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT closed_at FROM presence_streams WHERE id = $1").bind(stream).fetch_one(&pool).await.unwrap();
        assert!(closed.is_none());
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn streams_of_a_deregistered_instance_are_closed_now() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let stream = open_stream(&pool, &p.notifier, p.user, Uuid::new_v4()).await.unwrap();
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        let closed: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT closed_at FROM presence_streams WHERE id = $1").bind(stream).fetch_one(&pool).await.unwrap();
        assert!(closed.is_some());
        assert!(online(&pool, p.user).await, "still within the grace");
        backdate_closed(&pool, stream).await;
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 1);
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, false)]);
    }

    #[tokio::test]
    async fn a_stream_opened_after_the_offline_decision_announces_online_again() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let stream = open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        backdate_closed(&pool, stream).await;
        sweep_only(&pool, &p.notifier, &[p.user]).await;
        presence_events(&mut p.rx, p.user);
        open_stream(&pool, &p.notifier, p.user, live_instance(&pool).await).await.unwrap();
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, true)]);
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn usage_is_refused_without_an_alive_stream() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        assert!(!set_usage(&pool, user, "conn-x", true).await.unwrap());
        assert!(usage_of(&pool, &[user]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn online_teammates_lists_only_online_teammates() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let stranger = seed_user(&pool).await;
        let instance = live_instance(&pool).await;
        open_stream(&pool, &p.notifier, p.mate, instance).await.unwrap();
        open_stream(&pool, &p.notifier, stranger, instance).await.unwrap();
        assert_eq!(online_teammates(&pool, p.user).await.unwrap(), vec![p.mate]);
        assert!(online_teammates(&pool, p.mate).await.unwrap().is_empty());
    }
}
