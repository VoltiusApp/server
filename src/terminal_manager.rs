use axum::{extract::Request, middleware::Next, response::Response, Extension};
use std::{collections::{HashMap, HashSet, VecDeque}, sync::Arc};
use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tracing::warn;
use uuid::Uuid;
use serde::Serialize;
use crate::sync_notifier::{SessionCommand, SyncEvent, SyncNotifier};

pub const BROADCAST_CAPACITY: usize = 512;
const KEY_READY_FRAME: &str = r#"{"type":"key_ready"}"#;
const SESSION_ENDED_FRAME: &str = r#"{"type":"session_ended"}"#;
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
    pub direct: HashMap<Uuid, mpsc::UnboundedSender<String>>,
}

impl SessionState {
    pub fn recheck_access(&self) {
        self.access_changed.send_replace(());
    }

    pub fn broadcast_control(&self) {
        let update = serde_json::json!({
            "type": "control_update",
            "holder": self.control_holder,
            "requester": self.pending_control_request,
        });
        let _ = self.tx.send(update.to_string());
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
        if let Some(tx) = self.direct.get(&user_id) {
            let _ = tx.send(frame);
        }
    }
}

#[derive(Clone)]
pub struct TerminalManager {
    pub sessions: Arc<Mutex<HashMap<Uuid, SessionState>>>,
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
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

    /// Catches up on commands a listener outage may have lost: an `End`, or a `Readmit`.
    async fn reconcile(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let held: Vec<Uuid> = self.sessions.lock().await.keys().copied().collect();
        if held.is_empty() {
            return Ok(());
        }
        let live: HashSet<Uuid> =
            sqlx::query_scalar("SELECT id FROM terminal_sessions WHERE id = ANY($1) AND ended_at IS NULL")
                .bind(&held)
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
        for &session_id in held.iter().filter(|id| !live.contains(*id)) {
            self.apply(session_id, SessionCommand::End).await;
        }
        for (session_id, state) in self.sessions.lock().await.iter_mut() {
            if held.contains(session_id) {
                state.removed.retain(|user| removed.contains(&(*session_id, *user)));
            }
        }
        Ok(())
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

pub fn spawn_session_events(notifier: &SyncNotifier, manager: TerminalManager, pool: PgPool) {
    let mut events = notifier.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(SyncEvent::AccessChanged { team }) => manager.recheck_sessions(team).await,
                Ok(SyncEvent::SessionCommand { session, command }) => manager.apply(session, command).await,
                Ok(SyncEvent::ListenerLost) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    manager.recheck_sessions(None).await;
                    if let Err(e) = manager.reconcile(&pool).await {
                        warn!(error = %e, "Terminal sessions not checked against the database after missed events");
                    }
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
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        self.sessions.lock().await.insert(
            session_id,
            SessionState {
                vault_ids: vec![],
                allowed_roles: vec![],
                removed: std::collections::HashSet::new(),
                host_user_id: host,
                visibility: "direct".to_string(),
                vault_owner_id: None,
                participants: HashMap::new(),
                control_holder: host,
                pending_control_request: None,
                tx,
                output_history: VecDeque::new(),
                access_changed: watch::channel(()).0,
                direct: HashMap::new(),
            },
        );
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
        spawn_session_events(&notifier, manager.clone(), crate::test_support::dead_pool().await);

        notifier.notify_access_changed(Some(team));

        assert!(changed_within(&mut edited).await);
        assert!(!untouched.has_changed().unwrap());
    }

    #[tokio::test]
    async fn listener_loss_rechecks_every_session() {
        let (notifier, manager) = (SyncNotifier::new(), TerminalManager::new());
        let mut a = vault_session(&manager, Uuid::new_v4()).await;
        let mut b = vault_session(&manager, Uuid::new_v4()).await;
        spawn_session_events(&notifier, manager.clone(), crate::test_support::dead_pool().await);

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
        let (direct, mut frames) = mpsc::unbounded_channel();
        manager.sessions.lock().await.get_mut(&session_id).unwrap().direct.insert(guest, direct);
        spawn_session_events(&owner, manager.clone(), pool.clone());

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
        spawn_session_events(&notifier, manager.clone(), pool.clone());

        notifier.inject(SyncEvent::ListenerLost);

        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), attached.recv()).await;
        assert_eq!(frame.ok().and_then(Result::ok).as_deref(), Some(SESSION_ENDED_FRAME));
        assert!(!manager.sessions.lock().await.contains_key(&ended));
        assert!(manager.sessions.lock().await.contains_key(&running));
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
        spawn_session_events(&notifier, manager.clone(), pool.clone());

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
