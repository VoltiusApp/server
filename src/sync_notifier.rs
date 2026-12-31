use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgListener, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};
use uuid::Uuid;

const CHANNEL: &str = "voltius_events";
const MAX_PAYLOAD: usize = 8000;
const PUBLISH_FOR: Duration = Duration::from_secs(5);
const HEARTBEAT_EVERY: Duration = Duration::from_secs(30);
const LISTENER_SILENCE: Duration = Duration::from_secs(90);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum SyncEvent {
    /// Another device pushed a blob for this user.
    BlobPushed { user_id: Uuid, device_id: String },
    /// The user's team membership changed (added to or removed from a team).
    MembershipChanged { user_id: Uuid, team_id: Uuid, added: bool },
    /// A vault key was (re)wrapped for a user who was already a member.
    VaultKeyChanged { user_id: Uuid },
    /// The plan a team seat grants this user changed; refresh the token.
    PlanChanged { user_id: Uuid },
    /// A teammate's online/offline status changed. `recipient` is who should receive it.
    PresenceChanged {
        recipient: Uuid,
        subject: Uuid,
        online: bool,
    },
    /// A teammate started or stopped using a connection (terminal session in a team vault).
    ConnectionUsageChanged {
        recipient: Uuid,
        subject: Uuid,
        connection_id: String,
        in_use: bool,
    },
    /// A team session was shared into a vault this recipient belongs to.
    SessionShared {
        recipient: Uuid,
        session_id: Uuid,
        host_user_id: Uuid,
    },
    /// A team session this recipient could see has ended.
    SessionEnded { recipient: Uuid, session_id: Uuid },
    /// Some of this user's login sessions were signed out.
    LoginSessionsEnded { user_id: Uuid, ended: EndedSessions },
    /// Terminal sessions of this team (every session when `None`) must re-run admission.
    AccessChanged { team: Option<Uuid> },
    /// Applied by the instance holding this terminal session in memory; never forwarded.
    SessionCommand { session: Uuid, command: SessionCommand },
    /// An admin saved settings in the dashboard: every instance reloads its copy; never forwarded.
    SettingsChanged,
    /// Keeps a silent listener connection provably alive; never forwarded.
    Heartbeat,
    /// Local only: events may have been missed (listener reconnected or a publish failed).
    #[serde(skip)]
    ListenerLost,
}

impl SyncEvent {
    pub fn is_device_approval_change(&self, user: Uuid) -> bool {
        matches!(self, SyncEvent::BlobPushed { user_id, device_id } if *user_id == user && *device_id == device_approval_changed(user))
    }
}

fn device_approval_changed(user_id: Uuid) -> String {
    format!("device_approval_changed:{user_id}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionCommand {
    KeyReady { user: Uuid },
    Readmit { user: Uuid },
    Recheck,
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndedSessions {
    One(Uuid),
    AllBut(Option<Uuid>),
}

impl EndedSessions {
    /// Connections opened with a token from before login sessions are never matched.
    pub fn covers(&self, session: Option<Uuid>) -> bool {
        match (self, session) {
            (_, None) => false,
            (EndedSessions::One(ended), Some(session)) => *ended == session,
            (EndedSessions::AllBut(kept), Some(session)) => *kept != Some(session),
        }
    }
}

#[derive(Clone)]
pub struct SyncNotifier(Arc<Inner>);

struct Inner {
    tx: broadcast::Sender<SyncEvent>,
    bus: Option<Bus>,
}

struct Bus {
    queue: mpsc::UnboundedSender<SyncEvent>,
    listening: Arc<AtomicBool>,
    #[cfg_attr(not(test), allow(dead_code))]
    listener_name: String,
}

impl SyncNotifier {
    #[cfg(test)]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self(Arc::new(Inner { tx, bus: None }))
    }

    pub async fn start(pool: PgPool, database_url: &str) -> Self {
        Self::start_with(pool, database_url, HEARTBEAT_EVERY, LISTENER_SILENCE).await
    }

    async fn start_with(pool: PgPool, database_url: &str, heartbeat: Duration, silence: Duration) -> Self {
        let (tx, _) = broadcast::channel(512);
        let (queue, pending) = mpsc::unbounded_channel();
        let listening = Arc::new(AtomicBool::new(false));
        let listener_name = format!("voltius-listener-{}", &Uuid::new_v4().simple().to_string()[..8]);
        tokio::spawn(publish(pool, pending, tx.clone()));
        tokio::spawn(listen(database_url.to_string(), listener_name.clone(), tx.clone(), listening.clone(), silence));
        tokio::spawn({
            let queue = queue.clone();
            async move {
                let mut interval = tokio::time::interval(heartbeat);
                loop {
                    interval.tick().await;
                    if queue.send(SyncEvent::Heartbeat).is_err() {
                        return;
                    }
                }
            }
        });
        for _ in 0..200 {
            if listening.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self(Arc::new(Inner { tx, bus: Some(Bus { queue, listening, listener_name }) }))
    }

    pub fn is_listening(&self) -> bool {
        self.0.bus.as_ref().is_none_or(|bus| bus.listening.load(Ordering::SeqCst))
    }

    #[cfg(test)]
    pub(crate) fn listener_name(&self) -> Option<String> {
        self.0.bus.as_ref().map(|bus| bus.listener_name.clone())
    }

    #[cfg(test)]
    pub(crate) fn inject(&self, event: SyncEvent) {
        let _ = self.0.tx.send(event);
    }

    fn send(&self, event: SyncEvent) {
        match &self.0.bus {
            Some(bus) => {
                let _ = bus.queue.send(event);
            }
            None => {
                let _ = self.0.tx.send(event);
            }
        }
    }

    pub fn notify_access_changed(&self, team: Option<Uuid>) {
        self.send(SyncEvent::AccessChanged { team });
    }

    pub fn notify_settings_changed(&self) {
        self.send(SyncEvent::SettingsChanged);
    }

    pub fn session_command(&self, session: Uuid, command: SessionCommand) {
        self.send(SyncEvent::SessionCommand { session, command });
    }

    pub fn notify(&self, user_id: Uuid, pusher_device_id: String) {
        self.send(SyncEvent::BlobPushed {
            user_id,
            device_id: pusher_device_id,
        });
    }

    pub fn notify_membership_changed(&self, user_id: Uuid, team_id: Uuid, added: bool) {
        self.send(SyncEvent::MembershipChanged { user_id, team_id, added });
    }

    /// Not a membership change — see `SyncEvent::VaultKeyChanged`.
    pub fn notify_vault_key_changed(&self, user_id: Uuid) {
        self.send(SyncEvent::VaultKeyChanged { user_id });
    }

    pub fn notify_login_sessions_ended(&self, user_id: Uuid, ended: EndedSessions) {
        self.send(SyncEvent::LoginSessionsEnded { user_id, ended });
    }

    /// After a token-version bump: devices refresh, and streams of every other session close.
    pub fn notify_sessions_reset(&self, user_id: Uuid, kept: Option<Uuid>) {
        self.notify(user_id, "token_invalidated".to_string());
        self.notify_login_sessions_ended(user_id, EndedSessions::AllBut(kept));
    }

    /// Resolves once `session` is signed out; never for a connection without one.
    pub fn signed_out(&self, pool: PgPool, user_id: Uuid, session: Option<Uuid>) -> impl std::future::Future<Output = ()> {
        let mut rx = self.subscribe();
        async move {
            loop {
                match rx.recv().await {
                    Ok(SyncEvent::LoginSessionsEnded { user_id: uid, ended }) if uid == user_id && ended.covers(session) => {
                        return
                    }
                    Ok(SyncEvent::ListenerLost) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        if let Some(session) = session {
                            if let Ok(false) = crate::login_sessions::is_live(&pool, user_id, session).await {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    _ => {}
                }
            }
        }
    }

    pub fn notify_plan_changed(&self, user_id: Uuid) {
        self.send(SyncEvent::PlanChanged { user_id });
    }

    /// Tell this user's own devices to refetch `/my/pending-invitations`, after
    /// an invitation addressed to them was created or declined.
    ///
    /// There is no dedicated `SyncEvent` for this: it rides the BlobPushed
    /// channel with an invitation-scoped payload in the device-id slot, which
    /// the client matches by the `pending_invitations_changed:` prefix. Keep
    /// that string byte-identical or the match silently stops firing.
    pub fn notify_pending_invitations_changed(&self, user_id: Uuid) {
        self.notify(user_id, format!("pending_invitations_changed:{user_id}"));
    }

    pub fn notify_my_join_requests_changed(&self, user_id: Uuid) {
        self.notify(user_id, format!("my_join_requests_changed:{user_id}"));
    }

    pub fn notify_device_approval_changed(&self, user_id: Uuid) {
        self.notify(user_id, device_approval_changed(user_id));
    }

    pub fn notify_presence_changed(&self, recipient: Uuid, subject: Uuid, online: bool) {
        self.send(SyncEvent::PresenceChanged {
            recipient,
            subject,
            online,
        });
    }

    pub fn notify_connection_usage_changed(
        &self,
        recipient: Uuid,
        subject: Uuid,
        connection_id: String,
        in_use: bool,
    ) {
        self.send(SyncEvent::ConnectionUsageChanged {
            recipient,
            subject,
            connection_id,
            in_use,
        });
    }

    pub fn notify_session_shared(&self, recipient: Uuid, session_id: Uuid, host_user_id: Uuid) {
        self.send(SyncEvent::SessionShared {
            recipient,
            session_id,
            host_user_id,
        });
    }

    pub fn notify_session_ended(&self, recipient: Uuid, session_id: Uuid) {
        self.send(SyncEvent::SessionEnded {
            recipient,
            session_id,
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.0.tx.subscribe()
    }
}

fn encode(event: &SyncEvent) -> Option<String> {
    match serde_json::to_string(event) {
        Ok(payload) if payload.len() < MAX_PAYLOAD => Some(payload),
        Ok(payload) => {
            error!(bytes = payload.len(), "Bus event too large for NOTIFY; dropped");
            None
        }
        Err(e) => {
            error!(error = %e, ?event, "Bus event could not be encoded; dropped");
            None
        }
    }
}

fn count_dropped() {
    metrics::counter!("voltius_bus_events_dropped_total").increment(1);
}

async fn publish(pool: PgPool, mut pending: mpsc::UnboundedReceiver<SyncEvent>, local: broadcast::Sender<SyncEvent>) {
    while let Some(event) = pending.recv().await {
        let Some(payload) = encode(&event) else {
            count_dropped();
            continue;
        };
        let deadline = tokio::time::Instant::now() + PUBLISH_FOR;
        let mut wait = Duration::from_millis(100);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let sent = tokio::time::timeout(
                left,
                sqlx::query("SELECT pg_notify($1, $2)").bind(CHANNEL).bind(&payload).execute(&pool),
            )
            .await;
            let (error, retry) = match sent {
                Ok(Ok(_)) => break,
                Ok(Err(e @ sqlx::Error::Database(_))) => (e.to_string(), false),
                Ok(Err(e)) => (e.to_string(), true),
                Err(_) => ("timed out".to_string(), true),
            };
            if !retry || tokio::time::Instant::now() + wait >= deadline {
                error!(%error, ?event, "Bus event not published; dropped, closing streams so clients catch up");
                count_dropped();
                let _ = local.send(SyncEvent::ListenerLost);
                break;
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
        }
    }
}

async fn connect_listener(database_url: &str, name: &str) -> Result<PgListener, sqlx::Error> {
    let options = PgConnectOptions::from_str(database_url)?.application_name(name);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await?;
    let mut listener = PgListener::connect_with(&pool).await?;
    listener.eager_reconnect(false);
    listener.listen(CHANNEL).await?;
    Ok(listener)
}

async fn listen(
    database_url: String,
    name: String,
    tx: broadcast::Sender<SyncEvent>,
    listening: Arc<AtomicBool>,
    silence: Duration,
) {
    let mut backoff = Duration::from_millis(250);
    loop {
        match connect_listener(&database_url, &name).await {
            Ok(mut listener) => {
                listening.store(true, Ordering::SeqCst);
                backoff = Duration::from_millis(250);
                info!("Event listener connected; closing streams so clients catch up");
                let _ = tx.send(SyncEvent::ListenerLost);
                loop {
                    match tokio::time::timeout(silence, listener.try_recv()).await {
                        Ok(Ok(Some(notification))) => match serde_json::from_str::<SyncEvent>(notification.payload()) {
                            Ok(SyncEvent::Heartbeat) => {}
                            Ok(event) => {
                                let _ = tx.send(event);
                            }
                            Err(e) => warn!(error = %e, "Skipped an unreadable bus event"),
                        },
                        Ok(Ok(None)) => {
                            warn!("Event listener connection lost");
                            break;
                        }
                        Ok(Err(e)) => {
                            warn!(error = %e, "Event listener failed");
                            break;
                        }
                        Err(_) => {
                            warn!(silent_secs = silence.as_secs(), "Event listener heard nothing, not even a heartbeat");
                            break;
                        }
                    }
                }
                listening.store(false, Ordering::SeqCst);
                metrics::counter!("voltius_bus_listener_reconnects_total").increment(1);
            }
            Err(e) => warn!(error = %e, "Event listener could not connect"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

pub fn team_vault_notification_payload(team_id: Uuid) -> String {
    format!("team:{}", team_id)
}

/// Runs `make` once per distinct member of the given teams, skipping `except` when set.
pub async fn notify_team_members(
    pool: &PgPool,
    team_ids: &[Uuid],
    except: Option<Uuid>,
    mut make: impl FnMut(Uuid),
) {
    let member_ids: Vec<Uuid> = sqlx::query_scalar::<_, Uuid>(
        "SELECT DISTINCT user_id FROM team_members \
         WHERE team_id = ANY($1) AND ($2::uuid IS NULL OR user_id <> $2)",
    )
    .bind(team_ids)
    .bind(except)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for member_id in member_ids {
        make(member_id);
    }
}

/// Includes the actor: their other devices hold the same stale copy.
pub async fn notify_team_vault_changed(pool: &PgPool, notifier: &SyncNotifier, team_id: Uuid) {
    notify_team(pool, notifier, team_id, team_vault_notification_payload(team_id)).await;
}

/// Bumps `teams.data_version` first, so a client that missed this event still sees the change in its team list.
pub async fn notify_team(pool: &PgPool, notifier: &SyncNotifier, team_id: Uuid, payload: String) {
    if let Err(e) = sqlx::query("UPDATE teams SET data_version = data_version + 1 WHERE id = $1")
        .bind(team_id)
        .execute(pool)
        .await
    {
        tracing::warn!(error = %e, team_id = %team_id, "Failed to bump team data_version");
    }
    notify_team_members(pool, &[team_id], None, |member_id| {
        notifier.notify(member_id, payload.clone());
    })
    .await;
}

pub async fn notify_team_permission_holders(
    pool: &PgPool,
    notifier: &SyncNotifier,
    team_id: Uuid,
    perm: i64,
    payload: String,
) {
    let members = crate::object_authz::member_contexts(pool, team_id, None).await.unwrap_or_default();
    for member in members.iter().filter(|m| m.effective() & perm != 0) {
        notifier.notify(member.user_id, payload.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, seed_team, seed_user};

    #[tokio::test]
    async fn team_member_fanout_skips_only_the_excepted_user_and_dedupes_across_teams() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let member = seed_user(&pool).await;

        let team_a = seed_team(&pool, host).await;
        let team_b = seed_team(&pool, host).await;
        for team in [team_a, team_b] {
            add_member(&pool, team, host).await;
            add_member(&pool, team, member).await;
        }

        let mut recipients: Vec<Uuid> = Vec::new();
        notify_team_members(&pool, &[team_a, team_b], Some(host), |r| recipients.push(r)).await;
        assert_eq!(recipients, vec![member], "host skipped, member not duplicated across two teams");

        let mut everyone: Vec<Uuid> = Vec::new();
        notify_team_members(&pool, &[team_a, team_b], None, |r| everyone.push(r)).await;
        everyone.sort();
        let mut expected = vec![host, member];
        expected.sort();
        assert_eq!(everyone, expected, "no exception reaches every member once");
    }

    #[tokio::test]
    async fn every_team_event_advances_the_listed_data_version_of_that_team_only() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let team = seed_team(&pool, user).await;
        let other = seed_team(&pool, user).await;
        add_member(&pool, team, user).await;
        add_member(&pool, other, user).await;
        let listed = |t| crate::test_support::listed_team(&pool, t, user);
        let before = listed(team).await.data_version;
        let other_before = listed(other).await.data_version;

        let notifier = SyncNotifier::new();
        notify_team_vault_changed(&pool, &notifier, team).await;
        crate::routes::teams::notify_team_members_changed(&pool, &notifier, team).await;

        assert_eq!(listed(team).await.data_version, before + 2);
        assert_eq!(listed(other).await.data_version, other_before);
    }

    #[test]
    fn ended_sessions_match_only_the_streams_they_name() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(EndedSessions::One(a).covers(Some(a)));
        assert!(!EndedSessions::One(a).covers(Some(b)));
        assert!(EndedSessions::AllBut(Some(a)).covers(Some(b)));
        assert!(!EndedSessions::AllBut(Some(a)).covers(Some(a)));
        assert!(EndedSessions::AllBut(None).covers(Some(a)));
        assert!(!EndedSessions::AllBut(None).covers(None));
        assert!(!EndedSessions::One(a).covers(None));
    }

    fn every_published_variant() -> Vec<SyncEvent> {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        vec![
            SyncEvent::BlobPushed { user_id: a, device_id: "device".into() },
            SyncEvent::MembershipChanged { user_id: a, team_id: b, added: true },
            SyncEvent::VaultKeyChanged { user_id: a },
            SyncEvent::PlanChanged { user_id: a },
            SyncEvent::PresenceChanged { recipient: a, subject: b, online: false },
            SyncEvent::ConnectionUsageChanged { recipient: a, subject: b, connection_id: "c".into(), in_use: true },
            SyncEvent::SessionShared { recipient: a, session_id: b, host_user_id: a },
            SyncEvent::SessionEnded { recipient: a, session_id: b },
            SyncEvent::LoginSessionsEnded { user_id: a, ended: EndedSessions::One(b) },
            SyncEvent::LoginSessionsEnded { user_id: a, ended: EndedSessions::AllBut(None) },
            SyncEvent::AccessChanged { team: Some(b) },
            SyncEvent::AccessChanged { team: None },
            SyncEvent::SessionCommand { session: a, command: SessionCommand::KeyReady { user: b } },
            SyncEvent::SessionCommand { session: a, command: SessionCommand::Readmit { user: b } },
            SyncEvent::SessionCommand { session: a, command: SessionCommand::Recheck },
            SyncEvent::SessionCommand { session: a, command: SessionCommand::End },
            SyncEvent::SettingsChanged,
            SyncEvent::Heartbeat,
        ]
    }

    #[test]
    fn every_published_variant_round_trips_through_json() {
        for event in every_published_variant() {
            let payload = encode(&event).expect("encodes");
            assert!(payload.len() < MAX_PAYLOAD);
            let back: SyncEvent = serde_json::from_str(&payload).unwrap();
            assert_eq!(format!("{back:?}"), format!("{event:?}"));
        }
    }

    #[test]
    fn listener_loss_and_oversized_events_are_never_published() {
        assert!(encode(&SyncEvent::ListenerLost).is_none());
        let big = SyncEvent::BlobPushed { user_id: Uuid::new_v4(), device_id: "x".repeat(9000) };
        assert!(encode(&big).is_none());
    }

    #[test]
    fn a_payload_at_the_postgres_limit_is_dropped() {
        let user_id = Uuid::new_v4();
        let overhead = encode(&SyncEvent::BlobPushed { user_id, device_id: String::new() }).unwrap().len();
        let at = |len| SyncEvent::BlobPushed { user_id, device_id: "x".repeat(len - overhead) };
        assert_eq!(encode(&at(MAX_PAYLOAD - 1)).map(|p| p.len()), Some(MAX_PAYLOAD - 1));
        assert!(encode(&at(MAX_PAYLOAD)).is_none());
    }

    #[test]
    fn an_unknown_variant_fails_to_parse_without_panicking() {
        assert!(serde_json::from_str::<SyncEvent>(r#"{"t":"Future","x":1}"#).is_err());
        assert!(serde_json::from_str::<SyncEvent>("not json").is_err());
    }

    use crate::test_support::{started_notifier as started, terminate_listener};

    async fn next_matching(rx: &mut broadcast::Receiver<SyncEvent>, wait: Duration, want: impl Fn(&SyncEvent) -> bool) -> bool {
        tokio::time::timeout(wait, async {
            loop {
                match rx.recv().await {
                    Ok(event) if want(&event) => return,
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    _ => {}
                }
            }
        })
        .await
        .is_ok()
    }

    async fn next_plan_change(rx: &mut broadcast::Receiver<SyncEvent>, user: Uuid) -> bool {
        next_matching(rx, Duration::from_secs(5), |e| matches!(e, SyncEvent::PlanChanged { user_id } if *user_id == user)).await
    }

    async fn next_listener_lost(rx: &mut broadcast::Receiver<SyncEvent>) -> bool {
        next_matching(rx, Duration::from_secs(10), |e| matches!(e, SyncEvent::ListenerLost)).await
    }

    #[tokio::test]
    async fn an_event_reaches_subscribers_of_both_instances_through_postgres() {
        let pool = test_pool_or_skip!();
        let (a, b) = (started(&pool).await, started(&pool).await);
        let (mut on_a, mut on_b) = (a.subscribe(), b.subscribe());
        let user = Uuid::new_v4();
        a.notify_plan_changed(user);
        assert!(next_plan_change(&mut on_a, user).await, "the emitter hears it through LISTEN");
        assert!(next_plan_change(&mut on_b, user).await, "the other instance hears it");
    }

    #[tokio::test]
    async fn listener_loss_is_reported_after_relisten() {
        let pool = test_pool_or_skip!();
        let notifier = started(&pool).await;
        let mut rx = notifier.subscribe();
        terminate_listener(&pool, &notifier).await;
        assert!(next_listener_lost(&mut rx).await, "ListenerLost after the listener came back");
        assert!(notifier.is_listening());
        let user = Uuid::new_v4();
        notifier.notify_plan_changed(user);
        assert!(next_plan_change(&mut rx, user).await);
    }

    #[tokio::test]
    async fn a_foreign_payload_is_skipped() {
        let pool = test_pool_or_skip!();
        let notifier = started(&pool).await;
        let mut rx = notifier.subscribe();
        sqlx::query("SELECT pg_notify('voltius_events', 'not json')")
            .execute(&pool)
            .await
            .unwrap();
        let user = Uuid::new_v4();
        notifier.notify_plan_changed(user);
        assert!(next_plan_change(&mut rx, user).await);
        assert!(notifier.is_listening());
    }

    #[tokio::test]
    async fn a_failed_publish_closes_local_streams() {
        let _pool = test_pool_or_skip!();
        let url = std::env::var("TEST_DATABASE_URL").unwrap();
        let notifier = SyncNotifier::start(crate::test_support::dead_pool().await, &url).await;
        let mut rx = notifier.subscribe();
        notifier.notify_plan_changed(Uuid::new_v4());
        assert!(next_listener_lost(&mut rx).await);
    }

    #[tokio::test]
    async fn a_silent_listener_reconnects() {
        let pool = test_pool_or_skip!();
        let url = std::env::var("TEST_DATABASE_URL").unwrap();
        let notifier =
            SyncNotifier::start_with(pool, &url, Duration::from_secs(3600), Duration::from_millis(500)).await;
        let mut rx = notifier.subscribe();
        assert!(next_listener_lost(&mut rx).await);
    }

    async fn signed_out_after_listener_loss(pool: &PgPool, session: Option<Uuid>, user: Uuid) -> bool {
        let notifier = SyncNotifier::new();
        let waiting = tokio::spawn(notifier.signed_out(pool.clone(), user, session));
        tokio::time::sleep(Duration::from_millis(50)).await;
        notifier.inject(SyncEvent::ListenerLost);
        tokio::time::timeout(Duration::from_secs(2), waiting).await.is_ok()
    }

    #[tokio::test]
    async fn signed_out_resolves_after_listener_loss_when_the_session_ended() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let session = crate::login_sessions::open(&pool, user, &crate::login_sessions::Device::default()).await.unwrap();
        crate::login_sessions::end(&pool, user, session).await.unwrap();
        assert!(signed_out_after_listener_loss(&pool, Some(session), user).await);
    }

    #[tokio::test]
    async fn signed_out_stays_pending_after_listener_loss_for_a_live_session() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        let session = crate::login_sessions::open(&pool, user, &crate::login_sessions::Device::default()).await.unwrap();
        assert!(!signed_out_after_listener_loss(&pool, Some(session), user).await);
    }

    #[tokio::test]
    async fn signed_out_never_resolves_for_a_pre_session_token() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        assert!(!signed_out_after_listener_loss(&pool, None, user).await);
    }
}
