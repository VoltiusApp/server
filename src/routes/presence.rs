use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::HashMap;
use tracing::error;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::sync_notifier::SyncNotifier;

#[derive(Debug, Deserialize)]
pub struct ConnectionUsageRequest {
    pub connection_id: String,
    pub in_use: bool,
}

#[derive(Debug, Serialize)]
pub struct ConnectionUsageEntry {
    pub connection_id: String,
    pub user_ids: Vec<Uuid>,
}

/// Returns the user IDs of teammates currently broadcasting "in use" for connections
/// the caller has access to.
pub async fn get_connection_usage(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<Vec<ConnectionUsageEntry>>, StatusCode> {
    let accessible = crate::object_authz::visible_connection_ids(&pool, auth.0).await?;

    if accessible.is_empty() {
        return Ok(Json(Vec::new()));
    }

    let accessible_set: std::collections::HashSet<&str> =
        accessible.iter().map(String::as_str).collect();

    // Teammates of the caller (across any shared team).
    let teammates: Vec<Uuid> = sqlx::query_scalar(crate::presence::TEAMMATES_SQL)
    .bind(auth.0)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to list teammates for presence snapshot");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let usage = crate::presence::usage_of(&pool, &teammates).await.map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to read connection usage");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let mut grouped: HashMap<String, Vec<Uuid>> = HashMap::new();
    for (teammate, conn_id) in usage {
        if accessible_set.contains(conn_id.as_str()) {
            grouped.entry(conn_id).or_default().push(teammate);
        }
    }

    let response: Vec<ConnectionUsageEntry> = grouped
        .into_iter()
        .map(|(connection_id, user_ids)| ConnectionUsageEntry {
            connection_id,
            user_ids,
        })
        .collect();

    Ok(Json(response))
}

/// Caller announces they started or stopped using a connection.
/// Server validates the caller has access to the connection, records the usage while
/// the caller has a live sync stream, and fans out a ConnectionUsageChanged event to teammates with access.
pub async fn post_connection_usage(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Json(body): Json<ConnectionUsageRequest>,
) -> Result<StatusCode, StatusCode> {
    // Find all teams that own this connection. If empty, this isn't a team-vault
    // connection (or doesn't exist) — reject. The caller must be a member of at
    // least one of those teams.
    let owning_teams: Vec<Uuid> = sqlx::query_scalar(
        r#"SELECT DISTINCT team_id
           FROM team_vault_objects
           WHERE object_id = $1
             AND object_type = 'connection'
             AND deleted_at IS NULL"#,
    )
    .bind(&body.connection_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %auth.0, connection_id = %body.connection_id, "Failed to look up connection owning teams");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if owning_teams.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }

    // Verify the caller is a member of at least one owning team.
    let caller_is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE user_id = $1 AND team_id = ANY($2))",
    )
    .bind(auth.0)
    .bind(&owning_teams)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to check team membership for usage broadcast");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if !caller_is_member {
        return Err(StatusCode::FORBIDDEN);
    }

    let viewers = crate::object_authz::connection_viewers(&pool, &body.connection_id, Uuid::nil()).await?;
    if !viewers.contains(&auth.0) {
        return Err(StatusCode::NOT_FOUND);
    }

    let recorded = crate::presence::set_usage(&pool, auth.0, &body.connection_id, body.in_use)
        .await
        .map_err(|e| {
            error!(error = %e, user_id = %auth.0, "Failed to record connection usage");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if !recorded {
        return Ok(StatusCode::NO_CONTENT);
    }

    for recipient in viewers.into_iter().filter(|u| *u != auth.0) {
        notifier.notify_connection_usage_changed(recipient, auth.0, body.connection_id.clone(), body.in_use);
    }

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
pub struct OnlineTeammates {
    pub online: Vec<Uuid>,
}

pub async fn get_online_teammates(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<OnlineTeammates>, StatusCode> {
    let online = crate::presence::online_teammates(&pool, auth.0).await.map_err(|e| {
        error!(error = %e, user_id = %auth.0, "Failed to list online teammates");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(OnlineTeammates { online }))
}

#[cfg(test)]
mod authz_tests {
    use super::*;
    use crate::auth::AuthUser;
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::{member_with_role, seed_team, seed_team_object, seed_user};
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::{Extension, Json};

    async fn with_stream(pool: &sqlx::PgPool, user: Uuid) {
        crate::presence::online_now(pool, user).await;
    }

    async fn post(pool: &sqlx::PgPool, notifier: &SyncNotifier, user: Uuid, connection_id: &str, in_use: bool) -> Result<StatusCode, StatusCode> {
        post_connection_usage(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(notifier.clone()),
            Json(ConnectionUsageRequest { connection_id: connection_id.into(), in_use }),
        )
        .await
    }

    async fn usage_of(pool: &sqlx::PgPool, user: Uuid) -> Vec<String> {
        crate::presence::usage_of(pool, &[user]).await.unwrap().into_iter().map(|(_, c)| c).collect()
    }

    #[tokio::test]
    async fn post_usage_not_found_for_unknown_connection() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;

        let res = post(&pool, &SyncNotifier::new(), user, "ghost", true).await;

        assert_eq!(res.unwrap_err(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn post_usage_forbidden_for_non_member() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        seed_team_object(&pool, team, owner, "conn-1", "connection").await;
        let outsider = seed_user(&pool).await; // not a member of `team`

        let res = post(&pool, &SyncNotifier::new(), outsider, "conn-1", true).await;

        assert_eq!(res.unwrap_err(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn post_usage_member_sets_and_clears_usage() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        seed_team_object(&pool, team, owner, "conn-2", "connection").await;
        let member = member_with_role(&pool, team, 0).await;
        with_stream(&pool, member).await;

        assert_eq!(post(&pool, &SyncNotifier::new(), member, "conn-2", true).await.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(usage_of(&pool, member).await, vec!["conn-2".to_string()]);

        post(&pool, &SyncNotifier::new(), member, "conn-2", false).await.unwrap();
        assert!(usage_of(&pool, member).await.is_empty());
    }

    #[tokio::test]
    async fn usage_post_without_a_stream_writes_and_announces_nothing() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let connection = format!("conn-{}", Uuid::new_v4());
        seed_team_object(&pool, team, owner, &connection, "connection").await;
        let member = member_with_role(&pool, team, 0).await;
        let notifier = SyncNotifier::new();
        let mut rx = notifier.subscribe();

        assert_eq!(post(&pool, &notifier, member, &connection, true).await.unwrap(), StatusCode::NO_CONTENT);
        assert!(usage_of(&pool, member).await.is_empty());
        assert!(rx.try_recv().is_err(), "nothing announced");
    }

    #[tokio::test]
    async fn get_online_teammates_lists_only_online_teammates() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let me = member_with_role(&pool, team, 0).await;
        let mate = member_with_role(&pool, team, 0).await;
        member_with_role(&pool, team, 0).await;
        with_stream(&pool, mate).await;
        with_stream(&pool, seed_user(&pool).await).await;

        let Json(body) = get_online_teammates(State(pool.clone()), Extension(AuthUser(me))).await.unwrap();
        assert_eq!(body.online, vec![mate]);
    }

    #[tokio::test]
    async fn get_usage_empty_when_no_accessible_connections() {
        let pool = test_pool_or_skip!();
        let lonely = seed_user(&pool).await; // in no team

        let res = get_connection_usage(State(pool.clone()), Extension(AuthUser(lonely))).await.unwrap().0;

        assert!(res.is_empty());
    }

    async fn announce(pool: &sqlx::PgPool, user: Uuid, connection_id: &str) -> Result<StatusCode, StatusCode> {
        with_stream(pool, user).await;
        post(pool, &SyncNotifier::new(), user, connection_id, true).await
    }

    #[tokio::test]
    async fn post_usage_on_a_hidden_connection_answers_404() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", crate::permissions::PERM_CONNECT).await;
        assert_eq!(announce(&pool, f.blocked, &f.object_id).await.unwrap_err(), StatusCode::NOT_FOUND);
        assert_eq!(announce(&pool, f.viewer, &f.object_id).await.unwrap(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn usage_snapshot_omits_a_hidden_connection() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", crate::permissions::PERM_CONNECT).await;
        announce(&pool, f.viewer, &f.object_id).await.unwrap();
        let snapshot = |user: Uuid| {
            let pool = pool.clone();
            async move { get_connection_usage(State(pool), Extension(AuthUser(user))).await.unwrap().0 }
        };

        assert!(snapshot(f.blocked).await.iter().all(|e| e.connection_id != f.object_id));
        let for_admin = snapshot(f.admin).await;
        let entry = for_admin.iter().find(|e| e.connection_id == f.object_id).expect("admin sees it");
        assert_eq!(entry.user_ids, vec![f.viewer]);
    }

    #[tokio::test]
    async fn get_usage_reports_teammate_on_accessible_connection() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        seed_team_object(&pool, team, owner, "conn-3", "connection").await;
        let me = member_with_role(&pool, team, 0).await;
        let mate = member_with_role(&pool, team, 0).await;

        with_stream(&pool, mate).await;
        with_stream(&pool, me).await;
        crate::presence::set_usage(&pool, mate, "conn-3", true).await.unwrap();
        crate::presence::set_usage(&pool, me, "conn-3", true).await.unwrap();
        crate::presence::set_usage(&pool, mate, "conn-not-mine", true).await.unwrap();

        let res = get_connection_usage(State(pool.clone()), Extension(AuthUser(me))).await.unwrap().0;

        assert_eq!(res.len(), 1, "only conn-3 is accessible");
        assert_eq!(res[0].connection_id, "conn-3");
        assert_eq!(res[0].user_ids, vec![mate], "self excluded, only teammate listed");
    }
}
