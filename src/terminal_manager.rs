use axum::{extract::Request, middleware::Next, response::Response, Extension};
use std::{collections::{HashMap, HashSet, VecDeque}, sync::Arc, time::Duration};
use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tracing::{info, warn};
use uuid::Uuid;
use serde::Serialize;
use crate::sync_notifier::{SessionCommand, SyncEvent, SyncNotifier};

pub const BROADCAST_CAPACITY: usize = 512;
const KEY_READY_FRAME: &str = r#"{"type":"key_ready"}"#;
const SESSION_ENDED_FRAME: &str = r#"{"type":"session_ended"}"#;
const RECONCILE_EVERY: Duration = Duration::from_secs(15);
const RECONCILE_WITHIN: Duration = Duration::from_secs(10);
const ORPHANED_AFTER: Duration = Duration::from_secs(30);
pub const HOST_GRACE: Duration = Duration::from_secs(45);
/// Maximum number of encrypted output messages kept per session for late-join replay.
pub const OUTPUT_HISTORY_MAX: usize = 500;

/// A live participant in a shared session. The name is resolved server-side
/// from `users.handle` — it is never supplied by the client, which is what
/// stops a participant naming themselves "Voltius Support" and what stops the
/// list carrying anyone's email address.
#[derive(Debug, Clone, Serialize)]
pub struct Participant {
    pub user_id: Uuid,
    pub handle: String,
    /// ALIAS for pre-0.26 clients. Value is the handle; there is no stored
    /// `display_name`. Delete this field in 0.27, and never repopulate it
    /// from anything.
    pub display_name: String,
}

impl Participant {
    pub fn new(user_id: Uuid, handle: String) -> Self {
        Self { user_id, display_name: handle.clone(), handle }
    }
}

/// One participant's socket: `conn` tells it from a stale socket of the same user.
pub struct DirectSocket {
    pub conn: Uuid,
    pub tx: mpsc::UnboundedSender<String>,
}

pub struct SessionState {
    /// Vaults whose members are allowed to join (empty only for invite_link sessions)
    pub vault_ids: Vec<Uuid>,
    /// Role filter — empty means all roles; non-empty means only these roles can join
    pub allowed_roles: Vec<String>,
    /// Cache of `terminal_session_removed` for the relay path.
    pub removed: std::collections::HashSet<Uuid>,
    pub host_user_id: Uuid,
    pub visibility: String,
    /// Owner of the vault for vault-visibility sessions; None for invite_link sessions.
    /// Used to resolve the effective tier for participant cap enforcement.
    pub vault_owner_id: Option<Uuid>,
    pub participants: HashMap<Uuid, Participant>,
    pub control_holder: Uuid,
    pub pending_control_request: Option<Uuid>,
    pub tx: broadcast::Sender<String>,
    /// Ring buffer of recent encrypted output relay messages for late-join replay.
    /// Stored as-is (already encrypted); the server never sees plaintext.
    pub output_history: VecDeque<String>,
    /// Bumped when someone may have lost access; each attached socket re-runs admission.
    pub access_changed: watch::Sender<()>,
    /// Frames for one participant's socket only.
    pub direct: HashMap<Uuid, DirectSocket>,
    /// Whether the host's current, or last, socket sent `resume=1`.
    pub host_resumes: bool,
    pub host_away: Option<HostAway>,
    /// Guests may be missing output: the history was rebuilt empty, or the host was away.
    pub needs_snapshot: bool,
    /// Serialises this session's `host_gone_at` writes.
    pub host_gone_writes: Arc<Mutex<()>>,
}

/// A host the session waits for; `id` tells a stale grace timer from the current one.
pub struct HostAway {
    pub id: Uuid,
    pub announced: bool,
}

impl SessionState {
    pub fn new(
        host_user_id: Uuid,
        visibility: String,
        vault_ids: Vec<Uuid>,
        allowed_roles: Vec<String>,
        vault_owner_id: Option<Uuid>,
        removed: HashSet<Uuid>,
    ) -> Self {
        Self {
            vault_ids,
            allowed_roles,
            removed,
            host_user_id,
            visibility,
            vault_owner_id,
            participants: HashMap::new(),
            control_holder: host_user_id,
            pending_control_request: None,
            tx: broadcast::channel(BROADCAST_CAPACITY).0,
            output_history: VecDeque::new(),
            access_changed: watch::channel(()).0,
            direct: HashMap::new(),
            host_resumes: false,
            host_away: None,
            needs_snapshot: false,
            host_gone_writes: Arc::new(Mutex::new(())),
        }
    }

    pub fn recheck_access(&self) {
        self.access_changed.send_replace(());
    }

    pub fn control_frame(&self) -> String {
        serde_json::json!({
            "type": "control_update",
            "holder": self.control_holder,
            "requester": self.pending_control_request,
        })
        .to_string()
    }

    pub fn broadcast_control(&self) {
        let _ = self.tx.send(self.control_frame());
    }

    /// Hands control back to the host if `user` holds it, and drops their pending request.
    pub fn release_control_of(&mut self, user: Uuid) {
        let held = self.control_holder == user;
        let requested = self.pending_control_request == Some(user);
        if held {
            self.control_holder = self.host_user_id;
        }
        if held || requested {
            self.pending_control_request = None;
            self.broadcast_control();
        }
    }

    pub fn send_to(&self, user_id: Uuid, frame: String) {
        if let Some(socket) = self.direct.get(&user_id) {
            let _ = socket.tx.send(frame);
        }
    }

    pub fn holds_socket(&self, user_id: Uuid, conn: Uuid) -> bool {
        self.direct.get(&user_id).is_some_and(|socket| socket.conn == conn)
    }

    pub fn detach(&mut self, user_id: Uuid) {
        self.participants.remove(&user_id);
        self.direct.remove(&user_id);
    }
}

#[derive(Clone)]
pub struct TerminalManager {
    pub sessions: Arc<Mutex<HashMap<Uuid, SessionState>>>,
    /// Held by a claim from its `UPDATE` until the state is in memory, so the reconcile never takes it for an orphan.
    pub claims: Arc<Mutex<()>>,
    pub host_grace: Duration,
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            claims: Arc::new(Mutex::new(())),
            host_grace: HOST_GRACE,
        }
    }

    /// Installs `state` unless the session is already held; `false` when it was.
    pub async fn adopt(&self, session_id: Uuid, state: SessionState) -> bool {
        match self.sessions.lock().await.entry(session_id) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(state);
                true
            }
        }
    }

    /// `None` rechecks every live session.
    pub async fn recheck_sessions(&self, team: Option<Uuid>) {
        for state in self.sessions.lock().await.values() {
            if team.is_none_or(|t| state.vault_ids.contains(&t)) {
                state.recheck_access();
            }
        }
    }

    /// A no-op unless this instance holds the session.
    pub async fn apply(&self, session_id: Uuid, command: SessionCommand) {
        let mut sessions = self.sessions.lock().await;
        if command == SessionCommand::End {
            if let Some(state) = sessions.remove(&session_id) {
                let _ = state.tx.send(SESSION_ENDED_FRAME.to_string());
            }
            return;
        }
        let Some(state) = sessions.get_mut(&session_id) else { return };
        match command {
            SessionCommand::KeyReady { user } => state.send_to(user, KEY_READY_FRAME.to_string()),
            SessionCommand::Readmit { user } => {
                state.removed.remove(&user);
            }
            SessionCommand::Recheck => state.recheck_access(),
            SessionCommand::End => {}
        }
    }

    /// Ends this instance's sessions whose row and memory disagree, drops the ones another instance claimed,
    /// and drops removals a lost `Readmit` left cached.
    async fn reconcile(&self, pool: &PgPool, notifier: &SyncNotifier, own: Uuid) -> Result<u64, sqlx::Error> {
        let cached: HashMap<Uuid, HashSet<Uuid>> =
            self.sessions.lock().await.iter().map(|(id, state)| (*id, state.removed.clone())).collect();
        let held: Vec<Uuid> = cached.keys().copied().collect();
        let ours: HashSet<Uuid> = sqlx::query_scalar(
            "SELECT id FROM terminal_sessions \
             WHERE id = ANY($1) AND ended_at IS NULL AND (owner_instance IS NULL OR owner_instance = $2)",
        )
        .bind(&held)
        .bind(own)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
        let removed: HashSet<(Uuid, Uuid)> =
            sqlx::query_as("SELECT session_id, user_id FROM terminal_session_removed WHERE session_id = ANY($1)")
                .bind(&held)
                .fetch_all(pool)
                .await?
                .into_iter()
                .collect();
        let claims = self.claims.lock().await;
        let owned: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT id, host_user_id FROM terminal_sessions \
             WHERE owner_instance = $1 AND ended_at IS NULL AND created_at < now() - make_interval(secs => $2)",
        )
        .bind(own)
        .bind(ORPHANED_AFTER.as_secs_f64())
        .fetch_all(pool)
        .await?;

        for &session_id in held.iter().filter(|id| !ours.contains(*id)) {
            self.apply(session_id, SessionCommand::End).await;
        }
        let still_held: HashSet<Uuid> = {
            let mut sessions = self.sessions.lock().await;
            for (session_id, state) in sessions.iter_mut() {
                if let Some(seen) = cached.get(session_id) {
                    state.removed.retain(|user| !seen.contains(user) || removed.contains(&(*session_id, *user)));
                }
            }
            sessions.keys().copied().collect()
        };
        drop(claims);
        let mut ended = 0;
        for (session_id, host_user_id) in owned.into_iter().filter(|(id, _)| !still_held.contains(id)) {
            if let Ok(true) = crate::routes::terminal::end_active_session(pool, notifier, session_id, host_user_id).await {
                ended += 1;
            }
        }
        Ok(ended)
    }

    fn spawn_reconcile(&self, pool: &PgPool, notifier: &SyncNotifier, own: Uuid) {
        let (manager, pool, notifier) = (self.clone(), pool.clone(), notifier.clone());
        tokio::spawn(async move {
            let error = match tokio::time::timeout(RECONCILE_WITHIN, manager.reconcile(&pool, &notifier, own)).await {
                Ok(Ok(0)) => return,
                Ok(Ok(n)) => {
                    info!(sessions = n, "Ended sessions this server no longer holds");
                    return;
                }
                Ok(Err(e)) => e.to_string(),
                Err(_) => "timed out".to_string(),
            };
            warn!(%error, "Terminal sessions not checked against the database");
        });
    }
}

const READ_ONLY_POST_SUFFIXES: &[&str] = &["/permissions/preview"];

/// `Some(None)` rechecks every session: a team write can cost View or Join, an account write the account.
fn recheck_scope(path: &str) -> Option<Option<Uuid>> {
    if READ_ONLY_POST_SUFFIXES.iter().any(|s| path.ends_with(s)) {
        return None;
    }
    if let Some(rest) = path.strip_prefix("/v1/teams/") {
        return rest.split('/').next()?.parse().ok().map(Some);
    }
    (path.starts_with("/v1/admin/users/") || path == "/v1/auth/account").then_some(None)
}

pub async fn recheck_sessions_after_access_write(
    Extension(notifier): Extension<SyncNotifier>,
    req: Request,
    next: Next,
) -> Response {
    let scope = (!req.method().is_safe()).then(|| recheck_scope(req.uri().path())).flatten();
    let res = next.run(req).await;
    if let Some(team) = scope.filter(|_| res.status().is_success()) {
        notifier.notify_access_changed(team);
    }
    res
}

pub fn spawn_session_events(notifier: &SyncNotifier, manager: TerminalManager, pool: PgPool, own: Uuid) {
    let mut events = notifier.subscribe();
    let notifier = notifier.clone();
    tokio::spawn(async move {
        let mut reconcile_every = tokio::time::interval(RECONCILE_EVERY);
        loop {
            let event = tokio::select! {
                _ = reconcile_every.tick() => {
                    manager.spawn_reconcile(&pool, &notifier, own);
                    continue;
                }
                event = events.recv() => event,
            };
            match event {
                Ok(SyncEvent::AccessChanged { team }) => manager.recheck_sessions(team).await,
                Ok(SyncEvent::SessionCommand { session, command }) => manager.apply(session, command).await,
                Ok(SyncEvent::ListenerLost) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    manager.recheck_sessions(None).await;
                    manager.spawn_reconcile(&pool, &notifier, own);
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });
}

#[cfg(test)]
impl TerminalManager {
    /// Registers a minimal live `direct` session so tests can exercise code
    /// that reads or mutates in-memory session state.
    pub async fn insert_test_session(&self, session_id: Uuid, host: Uuid) {
        let state = SessionState::new(host, "direct".to_string(), vec![], vec![], None, HashSet::new());
        self.sessions.lock().await.insert(session_id, state);
    }

    /// Registers a socket for `user` as a join does: its conn, and the frames sent to it.
    pub async fn attach_test_socket(&self, session_id: Uuid, user: Uuid) -> (Uuid, mpsc::UnboundedReceiver<String>) {
        let (tx, frames) = mpsc::unbounded_channel();
        let conn = Uuid::new_v4();
        let mut sessions = self.sessions.lock().await;
        sessions.get_mut(&session_id).expect("a test session").direct.insert(user, DirectSocket { conn, tx });
        (conn, frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
        middleware::from_fn,
        Extension, Router,
    };
    use tower::ServiceExt;

    async fn vault_session(manager: &TerminalManager, team: Uuid) -> watch::Receiver<()> {
        let session_id = Uuid::new_v4();
        manager.insert_test_session(session_id, Uuid::new_v4()).await;
        let mut sessions = manager.sessions.lock().await;
        let state = sessions.get_mut(&session_id).unwrap();
        state.visibility = "vault".to_string();
        state.vault_ids = vec![team];
        state.access_changed.subscribe()
    }

    async fn access_events(method: Method, path: &str, status: StatusCode) -> Vec<Option<Uuid>> {
        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();
        let app = Router::new()
            .fallback(move || async move { status })
            .layer(from_fn(recheck_sessions_after_access_write))
            .layer(Extension(notifier));
        let req = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        app.oneshot(req).await.unwrap();
        let mut teams = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let SyncEvent::AccessChanged { team } = event {
                teams.push(team);
            }
        }
        teams
    }

    #[test]
    fn recheck_scope_skips_read_only_posts_and_keeps_writes() {
        let team = Uuid::new_v4();
        assert_eq!(recheck_scope(&format!("/v1/teams/{team}/permissions/preview")), None);
        assert_eq!(
            recheck_scope(&format!("/v1/teams/{team}/members/{}/permissions", Uuid::new_v4())),
            Some(Some(team))
        );
    }

    #[tokio::test]
    async fn a_successful_team_write_announces_that_team_only() {
        let team = Uuid::new_v4();
        let path = format!("/v1/teams/{team}/roles/{}", Uuid::new_v4());
        assert_eq!(access_events(Method::PATCH, &path, StatusCode::OK).await, vec![Some(team)]);
    }

    #[tokio::test]
    async fn reads_failed_writes_and_teamless_paths_announce_nothing() {
        let team = Uuid::new_v4();
        let role_path = format!("/v1/teams/{team}/roles/{}", Uuid::new_v4());
        for (method, path, status) in [
            (Method::GET, role_path.clone(), StatusCode::OK),
            (Method::PATCH, role_path, StatusCode::FORBIDDEN),
            (Method::PATCH, "/v1/teams".to_string(), StatusCode::OK),
            (Method::GET, format!("/v1/admin/users/{}", Uuid::new_v4()), StatusCode::OK),
            (Method::PUT, "/v1/auth/email".to_string(), StatusCode::OK),
        ] {
            assert!(access_events(method.clone(), &path, status).await.is_empty(), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn account_writes_announce_every_session() {
        let user = Uuid::new_v4();
        for (method, path) in [
            (Method::POST, format!("/v1/admin/users/{user}/ban")),
            (Method::DELETE, format!("/v1/admin/users/{user}")),
            (Method::DELETE, "/v1/auth/account".to_string()),
        ] {
            assert_eq!(access_events(method.clone(), &path, StatusCode::NO_CONTENT).await, vec![None], "{method} {path}");
        }
    }

    async fn changed_within(rx: &mut watch::Receiver<()>) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(2), rx.changed()).await.is_ok()
    }

    #[tokio::test]
    async fn access_changed_events_recheck_the_named_team_only() {
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let (team, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut edited = vault_session(&manager, team).await;
        let untouched = vault_session(&manager, other).await;
        spawn_session_events(&notifier, manager.clone(), crate::test_support::dead_pool().await, Uuid::new_v4());

        notifier.notify_access_changed(Some(team));

        assert!(changed_within(&mut edited).await);
        assert!(!untouched.has_changed().unwrap());
    }

    #[tokio::test]
    async fn listener_loss_rechecks_every_session() {
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let mut a = vault_session(&manager, Uuid::new_v4()).await;
        let mut b = vault_session(&manager, Uuid::new_v4()).await;
        spawn_session_events(&notifier, manager.clone(), crate::test_support::dead_pool().await, Uuid::new_v4());

        notifier.inject(SyncEvent::ListenerLost);

        assert!(changed_within(&mut a).await && changed_within(&mut b).await);
    }

    async fn live_session(pool: &sqlx::PgPool, manager: &TerminalManager) -> Uuid {
        let host = crate::test_support::seed_user(pool).await;
        let session_id = crate::test_support::seed_session(pool, host, "direct").await;
        manager.insert_test_session(session_id, host).await;
        session_id
    }

    #[tokio::test]
    async fn a_session_command_reaches_the_owner_through_the_bus() {
        let pool = crate::test_pool_or_skip!();
        let (edge, owner) = (crate::test_support::started_notifier(&pool).await, crate::test_support::started_notifier(&pool).await);
        let manager = TerminalManager::new();
        let session_id = live_session(&pool, &manager).await;
        let guest = Uuid::new_v4();
        let (_, mut frames) = manager.attach_test_socket(session_id, guest).await;
        spawn_session_events(&owner, manager.clone(), pool.clone(), Uuid::new_v4());

        edge.session_command(session_id, SessionCommand::KeyReady { user: guest });

        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), frames.recv()).await;
        assert_eq!(frame.ok().flatten().as_deref(), Some(KEY_READY_FRAME));
    }

    #[tokio::test]
    async fn an_end_lost_during_a_listener_outage_still_ends_the_session() {
        let pool = crate::test_pool_or_skip!();
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let (ended, running) = (live_session(&pool, &manager).await, live_session(&pool, &manager).await);
        let mut attached = manager.sessions.lock().await[&ended].tx.subscribe();
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(ended)
            .execute(&pool)
            .await
            .unwrap();
        spawn_session_events(&notifier, manager.clone(), pool.clone(), Uuid::new_v4());

        notifier.inject(SyncEvent::ListenerLost);

        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), attached.recv()).await;
        assert_eq!(frame.ok().and_then(Result::ok).as_deref(), Some(SESSION_ENDED_FRAME));
        assert!(!manager.sessions.lock().await.contains_key(&ended));
        assert!(manager.sessions.lock().await.contains_key(&running));
    }

    async fn ended(pool: &sqlx::PgPool, session_id: Uuid) -> bool {
        sqlx::query_scalar("SELECT ended_at IS NOT NULL FROM terminal_sessions WHERE id = $1")
            .bind(session_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn owned_row(pool: &sqlx::PgPool, own: Uuid, age: &str) -> Uuid {
        let session_id = crate::test_support::seed_session(pool, crate::test_support::seed_user(pool).await, "direct").await;
        sqlx::query("UPDATE terminal_sessions SET owner_instance = $2, created_at = now() - $3::interval WHERE id = $1")
            .bind(session_id)
            .bind(own)
            .bind(age)
            .execute(pool)
            .await
            .unwrap();
        session_id
    }

    #[tokio::test]
    async fn a_held_session_is_never_replaced() {
        let (manager, session_id, host) = (TerminalManager::new(), Uuid::new_v4(), Uuid::new_v4());
        manager.insert_test_session(session_id, host).await;

        let other = SessionState::new(Uuid::new_v4(), "direct".into(), vec![], vec![], None, HashSet::new());

        assert!(!manager.adopt(session_id, other).await);
        assert_eq!(manager.sessions.lock().await[&session_id].host_user_id, host);
    }

    #[tokio::test]
    async fn a_session_another_instance_claimed_is_dropped_without_ending_it() {
        let pool = crate::test_pool_or_skip!();
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let session_id = live_session(&pool, &manager).await;
        crate::test_support::set_owner(&pool, session_id, Some(Uuid::new_v4())).await;
        let mut attached = manager.sessions.lock().await[&session_id].tx.subscribe();
        let mut events = notifier.subscribe();

        manager.reconcile(&pool, &notifier, Uuid::new_v4()).await.unwrap();

        assert!(!manager.sessions.lock().await.contains_key(&session_id));
        assert_eq!(attached.try_recv().unwrap(), SESSION_ENDED_FRAME);
        assert!(!crate::test_support::session_row(&pool, session_id).await.ended);
        assert!(events.try_recv().is_err(), "nothing fanned out");
    }

    #[tokio::test]
    async fn rows_this_instance_owns_but_no_longer_holds_are_ended() {
        let pool = crate::test_pool_or_skip!();
        let (notifier, manager, own) = (SyncNotifier::new(), TerminalManager::new(), Uuid::new_v4());
        let orphan = owned_row(&pool, own, "1 minute").await;
        let held = owned_row(&pool, own, "1 minute").await;
        let just_created = owned_row(&pool, own, "0 seconds").await;
        manager.insert_test_session(held, Uuid::new_v4()).await;

        assert_eq!(manager.reconcile(&pool, &notifier, own).await.unwrap(), 1);

        assert!(ended(&pool, orphan).await);
        assert!(!ended(&pool, held).await && !ended(&pool, just_created).await);
    }

    #[tokio::test]
    async fn a_lost_end_is_caught_up_without_a_listener_outage() {
        let pool = crate::test_pool_or_skip!();
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let session_id = live_session(&pool, &manager).await;
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();

        spawn_session_events(&notifier, manager.clone(), pool.clone(), Uuid::new_v4());

        let manager = &manager;
        crate::test_support::eventually("the periodic reconcile ends it", || async move {
            !manager.sessions.lock().await.contains_key(&session_id)
        })
        .await;
    }

    #[tokio::test]
    async fn a_readmit_lost_during_a_listener_outage_is_caught_up() {
        let pool = crate::test_pool_or_skip!();
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let session_id = live_session(&pool, &manager).await;
        let (readmitted, still_removed) = (crate::test_support::seed_user(&pool).await, crate::test_support::seed_user(&pool).await);
        sqlx::query("INSERT INTO terminal_session_removed (session_id, user_id) VALUES ($1, $2)")
            .bind(session_id)
            .bind(still_removed)
            .execute(&pool)
            .await
            .unwrap();
        manager.sessions.lock().await.get_mut(&session_id).unwrap().removed.extend([readmitted, still_removed]);
        spawn_session_events(&notifier, manager.clone(), pool.clone(), Uuid::new_v4());

        notifier.inject(SyncEvent::ListenerLost);

        let manager = &manager;
        crate::test_support::eventually("the lost readmission is applied", || async move {
            manager.sessions.lock().await[&session_id].removed == HashSet::from([still_removed])
        })
        .await;
    }

    #[tokio::test]
    async fn the_sweep_rechecks_every_session() {
        let manager = TerminalManager::new();
        let a = vault_session(&manager, Uuid::new_v4()).await;
        let b = vault_session(&manager, Uuid::new_v4()).await;

        manager.recheck_sessions(None).await;

        assert!(a.has_changed().unwrap() && b.has_changed().unwrap());
    }
}
