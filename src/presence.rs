use std::collections::HashSet;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use tracing::{info, warn};
use uuid::Uuid;

use crate::sync_notifier::SyncNotifier;

pub const SWEEP_EVERY: Duration = Duration::from_secs(5);
const GRACE_SECS: u32 = 30;
const USAGE_RESYNC_SECS: u32 = 15;
const LOCK_CLASS: i32 = 0x766F_6C70;

pub const TEAMMATES_SQL: &str = "SELECT DISTINCT tm2.user_id \
     FROM team_members tm1 \
     JOIN team_members tm2 ON tm1.team_id = tm2.team_id \
     WHERE tm1.user_id = $1 AND tm2.user_id != $1";

fn ago(secs: u32) -> String {
    format!("now() - make_interval(secs => {secs})")
}

fn alive() -> String {
    format!("(s.closed_at IS NULL OR s.closed_at > {})", ago(GRACE_SECS))
}

#[derive(Clone, Copy, Debug)]
pub struct Stream {
    pub id: Uuid,
    pub user_id: Uuid,
    pub instance_id: Uuid,
}

impl Stream {
    pub fn new(user_id: Uuid, instance_id: Uuid) -> Self {
        Self { id: Uuid::new_v4(), user_id, instance_id }
    }
}

async fn lock_user(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(LOCK_CLASS)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn teammates_in(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(TEAMMATES_SQL).bind(user_id).fetch_all(&mut **tx).await
}

async fn viewers_of(pool: &PgPool, user_id: Uuid, connections: Vec<String>) -> Vec<(String, Vec<Uuid>)> {
    let mut stopped = Vec::with_capacity(connections.len());
    for connection_id in connections {
        let viewers = crate::object_authz::connection_viewers(pool, &connection_id, user_id).await.unwrap_or_default();
        stopped.push((connection_id, viewers));
    }
    stopped
}

fn announce_presence(notifier: &SyncNotifier, user_id: Uuid, recipients: &[Uuid], online: bool) {
    for recipient in recipients {
        notifier.notify_presence_changed(*recipient, user_id, online);
    }
}

fn announce_usage_stopped(notifier: &SyncNotifier, user_id: Uuid, stopped: Vec<(String, Vec<Uuid>)>) {
    for (connection_id, viewers) in stopped {
        for recipient in viewers {
            notifier.notify_connection_usage_changed(recipient, user_id, connection_id.clone(), false);
        }
    }
}

pub async fn open_stream(pool: &PgPool, notifier: &SyncNotifier, stream: &Stream) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_user(&mut tx, stream.user_id).await?;
    sqlx::query("INSERT INTO presence_streams (id, user_id, instance_id) VALUES ($1, $2, $3)")
        .bind(stream.id)
        .bind(stream.user_id)
        .bind(stream.instance_id)
        .execute(&mut *tx)
        .await?;
    let came_online = sqlx::query_scalar::<_, bool>(
        "INSERT INTO user_presence (user_id, online) VALUES ($1, true) \
         ON CONFLICT (user_id) DO UPDATE SET online = true, changed_at = now() WHERE NOT user_presence.online \
         RETURNING true",
    )
    .bind(stream.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .is_some();
    let recipients = if came_online { teammates_in(&mut tx, stream.user_id).await? } else { Vec::new() };
    tx.commit().await?;
    announce_presence(notifier, stream.user_id, &recipients, true);
    Ok(())
}

// An upsert, so a close that wins the race against its own open still lands.
async fn record_close(pool: &PgPool, stream: &Stream) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO presence_streams (id, user_id, instance_id, closed_at) VALUES ($1, $2, $3, now()) \
         ON CONFLICT (id) DO UPDATE SET closed_at = now() WHERE presence_streams.closed_at IS NULL",
    )
    .bind(stream.id)
    .bind(stream.user_id)
    .bind(stream.instance_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub fn close_stream(pool: PgPool, stream: Stream) {
    tokio::spawn(async move {
        let mut wait = Duration::from_secs(1);
        let mut failed = false;
        loop {
            match record_close(&pool, &stream).await {
                Ok(()) => {
                    if failed {
                        info!(stream_id = %stream.id, "Presence stream marked closed after retries");
                    }
                    return;
                }
                Err(e) if !failed => {
                    warn!(error = %e, stream_id = %stream.id, "Presence stream not marked closed; retrying until it is");
                    failed = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(30));
        }
    });
}

async fn alive_in(executor: impl sqlx::PgExecutor<'_>, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS(SELECT 1 FROM presence_streams s WHERE s.user_id = $1 AND {})",
        alive()
    ))
    .bind(user_id)
    .fetch_one(executor)
    .await
}

pub async fn sweep(pool: &PgPool, notifier: &SyncNotifier, own_instance: Uuid) -> Result<u64, sqlx::Error> {
    sweep_users(pool, notifier, own_instance, None).await
}

async fn sweep_users(
    pool: &PgPool,
    notifier: &SyncNotifier,
    own_instance: Uuid,
    only: Option<&[Uuid]>,
) -> Result<u64, sqlx::Error> {
    sqlx::query(&format!(
        "UPDATE presence_streams s \
         SET closed_at = COALESCE((SELECT i.lease_until FROM server_instances i WHERE i.id = s.instance_id), now()) \
         WHERE s.closed_at IS NULL AND s.instance_id <> $1 AND ($2::uuid[] IS NULL OR s.user_id = ANY($2)) \
           AND NOT EXISTS (SELECT 1 FROM server_instances i WHERE i.id = s.instance_id AND i.lease_until >= {})",
        ago(GRACE_SECS)
    ))
    .bind(own_instance)
    .bind(only)
    .execute(pool)
    .await?;

    let candidates: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT p.user_id FROM user_presence p \
         WHERE p.online AND ($1::uuid[] IS NULL OR p.user_id = ANY($1)) \
           AND NOT EXISTS (SELECT 1 FROM presence_streams s WHERE s.user_id = p.user_id AND {})",
        alive()
    ))
    .bind(only)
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
        let recipients = teammates_in(&mut tx, user_id).await?;
        let stale: Vec<String> =
            sqlx::query_scalar("DELETE FROM connection_usage WHERE user_id = $1 RETURNING connection_id")
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;
        let stopped = viewers_of(pool, user_id, stale).await;
        tx.commit().await?;
        went_offline += 1;
        announce_presence(notifier, user_id, &recipients, false);
        announce_usage_stopped(notifier, user_id, stopped);
    }

    drop_unconfirmed_usage(pool, notifier, only).await?;

    sqlx::query(&format!(
        "DELETE FROM presence_streams WHERE closed_at < {} AND ($1::uuid[] IS NULL OR user_id = ANY($1))",
        ago(GRACE_SECS)
    ))
    .bind(only)
    .execute(pool)
        .await?;
    Ok(went_offline)
}

// Apps re-post their usage on every stream open; a row older than the user's oldest open stream
// that was not re-posted belongs to an app process that is gone.
async fn drop_unconfirmed_usage(pool: &PgPool, notifier: &SyncNotifier, only: Option<&[Uuid]>) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let dropped: Vec<(Uuid, String)> = sqlx::query_as(&format!(
        "WITH oldest AS ( \
             SELECT user_id, min(opened_at) AS opened FROM presence_streams \
             WHERE closed_at IS NULL AND ($1::uuid[] IS NULL OR user_id = ANY($1)) \
             GROUP BY user_id HAVING min(opened_at) < {}) \
         DELETE FROM connection_usage u USING oldest \
         WHERE u.user_id = oldest.user_id AND u.since < oldest.opened \
         RETURNING u.user_id, u.connection_id",
        ago(USAGE_RESYNC_SECS)
    ))
    .bind(only)
    .fetch_all(&mut *tx)
    .await?;
    let mut stopped = Vec::with_capacity(dropped.len());
    for (user_id, connection_id) in dropped {
        stopped.push((user_id, viewers_of(pool, user_id, vec![connection_id]).await));
    }
    tx.commit().await?;
    for (user_id, user_stopped) in stopped {
        announce_usage_stopped(notifier, user_id, user_stopped);
    }
    Ok(())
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
    sqlx::query(
        "INSERT INTO connection_usage (user_id, connection_id) VALUES ($1, $2) \
         ON CONFLICT (user_id, connection_id) DO UPDATE SET since = now()",
    )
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
    sweep_users(pool, notifier, Uuid::nil(), Some(users)).await.unwrap()
}

#[cfg(test)]
pub(crate) async fn opened(pool: &PgPool, notifier: &SyncNotifier, user_id: Uuid, instance_id: Uuid) -> Uuid {
    let stream = Stream::new(user_id, instance_id);
    open_stream(pool, notifier, &stream).await.unwrap();
    stream.id
}

#[cfg(test)]
pub(crate) async fn online_now(pool: &PgPool, user_id: Uuid) -> Uuid {
    opened(pool, &SyncNotifier::new(), user_id, live_instance(pool).await).await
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
        opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, true)]);
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn closing_one_of_two_streams_keeps_the_user_online() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let a = opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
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
        let stream = opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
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
        let stream = opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        sqlx::query("UPDATE presence_streams SET closed_at = now() WHERE id = $1").bind(stream).execute(&pool).await.unwrap();
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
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
        opened(&pool, &p.notifier, p.user, instance_with_lease(&pool, 31).await).await;
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 1);
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, false)]);
    }

    #[tokio::test]
    async fn a_briefly_stale_lease_keeps_its_streams_open() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let stream = opened(&pool, &p.notifier, p.user, instance_with_lease(&pool, 5).await).await;
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        assert!(closed_at(&pool, stream).await.is_none());
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn streams_of_a_deregistered_instance_are_closed_now() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let stream = opened(&pool, &p.notifier, p.user, Uuid::new_v4()).await;
        presence_events(&mut p.rx, p.user);
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 0);
        assert!(closed_at(&pool, stream).await.is_some());
        assert!(online(&pool, p.user).await, "still within the grace");
        backdate_closed(&pool, stream).await;
        assert_eq!(sweep_only(&pool, &p.notifier, &[p.user]).await, 1);
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, false)]);
    }

    #[tokio::test]
    async fn a_stream_opened_after_the_offline_decision_announces_online_again() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let stream = opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        backdate_closed(&pool, stream).await;
        sweep_only(&pool, &p.notifier, &[p.user]).await;
        presence_events(&mut p.rx, p.user);
        opened(&pool, &p.notifier, p.user, live_instance(&pool).await).await;
        assert_eq!(presence_events(&mut p.rx, p.user), vec![(p.mate, true)]);
        assert!(online(&pool, p.user).await);
    }

    async fn closed_at(pool: &PgPool, stream: Uuid) -> Option<chrono::DateTime<chrono::Utc>> {
        sqlx::query_scalar("SELECT closed_at FROM presence_streams WHERE id = $1").bind(stream).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn a_close_that_beats_its_open_keeps_the_stream_closed() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let stream = Stream::new(p.user, live_instance(&pool).await);
        record_close(&pool, &stream).await.unwrap();
        assert!(open_stream(&pool, &p.notifier, &stream).await.is_err());
        assert!(closed_at(&pool, stream.id).await.is_some());
        assert!(!online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn the_sweeping_instance_never_closes_its_own_streams() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let own = instance_with_lease(&pool, 120).await;
        let stream = opened(&pool, &p.notifier, p.user, own).await;
        sweep_users(&pool, &p.notifier, own, Some(&[p.user][..])).await.unwrap();
        assert!(closed_at(&pool, stream).await.is_none());
        assert!(online(&pool, p.user).await);
    }

    async fn relaunched_with_usage(pool: &PgPool, p: &Pair, reposted: bool) -> (String, Uuid) {
        let team: Uuid = sqlx::query_scalar("SELECT team_id FROM team_members WHERE user_id = $1")
            .bind(p.user)
            .fetch_one(pool)
            .await
            .unwrap();
        let connection = format!("conn-{}", Uuid::new_v4());
        seed_team_object(pool, team, p.mate, &connection, "connection").await;
        let viewer = member_with_role(pool, team, 0).await;
        let instance = live_instance(pool).await;
        let first = opened(pool, &p.notifier, p.user, instance).await;
        assert!(set_usage(pool, p.user, &connection, true).await.unwrap());
        sqlx::query("UPDATE presence_streams SET closed_at = now() WHERE id = $1").bind(first).execute(pool).await.unwrap();
        let second = opened(pool, &p.notifier, p.user, instance).await;
        sqlx::query("UPDATE presence_streams SET opened_at = now() - interval '20 seconds' WHERE id = $1")
            .bind(second)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("UPDATE connection_usage SET since = now() - interval '25 seconds' WHERE user_id = $1")
            .bind(p.user)
            .execute(pool)
            .await
            .unwrap();
        if reposted {
            assert!(set_usage(pool, p.user, &connection, true).await.unwrap());
        }
        (connection, viewer)
    }

    #[tokio::test]
    async fn usage_not_reposted_after_a_relaunch_is_dropped() {
        let pool = test_pool_or_skip!();
        let mut p = pair(&pool).await;
        let (connection, viewer) = relaunched_with_usage(&pool, &p, false).await;
        while p.rx.try_recv().is_ok() {}
        sweep_only(&pool, &p.notifier, &[p.user]).await;
        assert!(usage_of(&pool, &[p.user]).await.unwrap().is_empty());
        let mut told = false;
        while let Ok(event) = p.rx.try_recv() {
            if let SyncEvent::ConnectionUsageChanged { recipient, connection_id, in_use: false, .. } = event {
                told |= recipient == viewer && connection_id == connection;
            }
        }
        assert!(told, "the viewer hears the connection is no longer in use");
        assert!(online(&pool, p.user).await);
    }

    #[tokio::test]
    async fn usage_reposted_after_a_relaunch_is_kept() {
        let pool = test_pool_or_skip!();
        let p = pair(&pool).await;
        let (connection, _) = relaunched_with_usage(&pool, &p, true).await;
        sweep_only(&pool, &p.notifier, &[p.user]).await;
        assert_eq!(usage_of(&pool, &[p.user]).await.unwrap(), vec![(p.user, connection)]);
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
        opened(&pool, &p.notifier, p.mate, instance).await;
        opened(&pool, &p.notifier, stranger, instance).await;
        assert_eq!(online_teammates(&pool, p.user).await.unwrap(), vec![p.mate]);
        assert!(online_teammates(&pool, p.mate).await.unwrap().is_empty());
    }
}
