//! Shared terminal sessions as the admin dashboard sees them: which ones are
//! running, who hosts them, and a way to end one. Terminal content is end-to-end
//! encrypted and never touched here; neither are the invite token or the key of
//! a public session.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{types::Json as SqlJson, PgPool};
use tracing::{error, info};
use uuid::Uuid;

use crate::auth::AdminEmail;
use crate::sync_notifier::SyncNotifier;
use crate::terminal_manager::TerminalManager;

/// How many sessions one listing returns; `total` says how many there are.
const LIST_LIMIT: i64 = 500;

#[derive(Serialize, Deserialize, Clone)]
pub struct TeamRef {
    id: Uuid,
    name: String,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    teams: SqlJson<Vec<TeamRef>>,
    host_user_id: Uuid,
    host_email: String,
    connection_name: String,
    visibility: String,
    created_at: DateTime<Utc>,
    live: bool,
    participants: i64,
}

#[derive(Serialize)]
pub struct TerminalSessionView {
    id: Uuid,
    /// Teams whose vaults the session is shared with (terminal_session_vaults,
    /// plus the pre-006 single team_id). Empty for an invite-link or direct share.
    teams: Vec<TeamRef>,
    host_user_id: Uuid,
    host_email: String,
    connection_name: String,
    visibility: String,
    created_at: DateTime<Utc>,
    /// Whether the server instance that holds the session's live state is
    /// alive. False for a row the database still shows as running although that
    /// instance is gone (restart, crash): ending it only marks the row.
    live: bool,
    /// People attached right now, the host included.
    participants: i64,
}

#[derive(Serialize)]
pub struct TerminalSessionsResponse {
    sessions: Vec<TerminalSessionView>,
    /// All sessions not yet ended; more than `sessions.len()` past the limit.
    total: i64,
}

/// Sessions not yet ended, newest first.
pub async fn list_terminal_sessions(
    State(pool): State<PgPool>,
) -> Result<Json<TerminalSessionsResponse>, StatusCode> {
    let failed = |e: sqlx::Error| {
        error!(error = %e, "Failed to list terminal sessions");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let rows = sqlx::query_as::<_, SessionRow>(
        "SELECT s.id, s.host_user_id, u.email AS host_email, s.connection_name, s.visibility, s.created_at,
                COALESCE((
                    SELECT json_agg(json_build_object('id', t.id, 'name', t.name) ORDER BY t.name)
                    FROM teams t
                    WHERE t.id = s.team_id
                       OR t.id IN (SELECT v.team_id FROM terminal_session_vaults v WHERE v.session_id = s.id)
                ), '[]'::json) AS teams,
                EXISTS (SELECT 1 FROM server_instances i WHERE i.id = s.owner_instance AND i.lease_until >= now()) AS live,
                (SELECT COUNT(*) FROM terminal_session_participants p WHERE p.session_id = s.id) AS participants
         FROM terminal_sessions s
         JOIN users u ON u.id = s.host_user_id
         WHERE s.ended_at IS NULL
         ORDER BY s.created_at DESC
         LIMIT $1",
    )
    .bind(LIST_LIMIT)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;
    let total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM terminal_sessions WHERE ended_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .map_err(failed)?;

    let sessions = rows
        .into_iter()
        .map(|r| TerminalSessionView {
            live: r.live,
            participants: r.participants,
            id: r.id,
            teams: r.teams.0,
            host_user_id: r.host_user_id,
            host_email: r.host_email,
            connection_name: r.connection_name,
            visibility: r.visibility,
            created_at: r.created_at,
        })
        .collect();
    Ok(Json(TerminalSessionsResponse { sessions, total }))
}

/// Ends a running session the way its host's "end session" does.
pub async fn end_terminal_session(
    State(pool): State<PgPool>,
    Extension(AdminEmail(admin_email)): Extension<AdminEmail>,
    Extension(manager): Extension<TerminalManager>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(session_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let host = sqlx::query_scalar::<_, Uuid>(
        "SELECT host_user_id FROM terminal_sessions WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(session_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to look up terminal session");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    // False when the host ended it (or disconnected) since the lookup: then it
    // is already announced, and there is nothing for the admin to audit.
    if !crate::routes::terminal::end_active_session(&pool, &manager, &notifier, session_id, host)
        .await?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    crate::routes::admin::write_audit(
        &pool,
        &admin_email,
        Some(host),
        "end_terminal_session",
        json!({ "session_id": session_id }),
    )
    .await;
    info!(admin = %admin_email, session = %session_id, "Terminal session ended by an admin");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_team, seed_user};

    fn admin() -> Extension<AdminEmail> {
        Extension(AdminEmail("admin@test.local".to_string()))
    }

    async fn seed_session(pool: &PgPool, host: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO terminal_sessions (host_user_id, connection_name, visibility, invite_token, session_key_bytes)
             VALUES ($1, 'prod-db', 'invite_link', md5(random()::text), 'secret-key')
             RETURNING id",
        )
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn listed(pool: &PgPool) -> Vec<TerminalSessionView> {
        list_terminal_sessions(State(pool.clone()))
            .await
            .unwrap()
            .0
            .sessions
    }

    #[tokio::test]
    async fn lists_running_sessions_with_their_teams_and_live_state() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let (live, stale) = (
            seed_session(&pool, host).await,
            seed_session(&pool, host).await,
        );
        let owner = crate::instances::register(&pool, "http://a:8081".into()).await;
        sqlx::query("UPDATE terminal_sessions SET owner_instance = $2 WHERE id = $1")
            .bind(live)
            .bind(owner.id())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO terminal_session_participants (session_id, user_id, instance_id) VALUES ($1, $2, $3)")
            .bind(live)
            .bind(host)
            .bind(owner.id())
            .execute(&pool)
            .await
            .unwrap();
        // Vault sessions name their teams in terminal_session_vaults, not in team_id.
        let team = seed_team(&pool, host).await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(live)
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();

        let views = listed(&pool).await;
        owner.deregister(&pool).await;
        let view = |id: Uuid| views.iter().find(|v| v.id == id).unwrap();
        assert!(view(live).live && view(live).participants == 1);
        assert_eq!(
            view(live).teams.iter().map(|t| t.id).collect::<Vec<_>>(),
            [team]
        );
        assert!(!view(stale).live && view(stale).participants == 0 && view(stale).teams.is_empty());

        // Regression guard: the secrets of a public session stay out of the listing.
        let json = serde_json::to_string(&views).unwrap();
        assert!(!json.contains("secret-key") && !json.contains("invite_token"));
    }

    #[tokio::test]
    async fn admin_ends_a_running_session_like_its_host_would() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let notifier = SyncNotifier::new();
        let host = seed_user(&pool).await;
        let session = seed_session(&pool, host).await;
        manager.insert_test_session(session, host).await;
        let mut attached = manager
            .sessions
            .lock()
            .await
            .get(&session)
            .unwrap()
            .tx
            .subscribe();

        let status = end_terminal_session(
            State(pool.clone()),
            admin(),
            Extension(manager.clone()),
            Extension(notifier.clone()),
            Path(session),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);

        // The row is ended and its key dropped, the live state is gone and an
        // attached socket heard about it.
        let (ended, key): (Option<DateTime<Utc>>, Option<String>) = sqlx::query_as(
            "SELECT ended_at, session_key_bytes FROM terminal_sessions WHERE id = $1",
        )
        .bind(session)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(ended.is_some() && key.is_none());
        assert!(!manager.sessions.lock().await.contains_key(&session));
        assert!(attached.try_recv().unwrap().contains("session_ended"));
        assert!(!listed(&pool)
            .await
            .iter()
            .any(|v| v.id == session));

        let audits = |pool: PgPool| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT action FROM admin_audit_log WHERE target_id = $1 AND detail->>'session_id' = $2",
            )
            .bind(host)
            .bind(session.to_string())
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        assert_eq!(audits(pool.clone()).await, ["end_terminal_session"]);

        // Ending it again is a 404 and writes no second audit entry.
        assert_eq!(
            end_terminal_session(
                State(pool.clone()),
                admin(),
                Extension(manager),
                Extension(notifier),
                Path(session)
            )
            .await,
            Err(StatusCode::NOT_FOUND)
        );
        assert_eq!(audits(pool.clone()).await.len(), 1);
    }
}
