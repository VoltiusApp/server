use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::net::SocketAddr;
use tracing::{error, warn};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::object_authz::{hidden_object_ids, live_rule_set_ids, object_row, ObjectAuthz};
use crate::permissions::{has_team_permission, PERM_CONNECT, PERM_VIEW, PERM_VIEW_AUDIT_LOG};
use crate::rate_limit::RateLimiter;

// ─── Rate limiter newtype ─────────────────────────────────────────────────────

// Keyed per member: one device replaying its backlog must not spend teammates' budget.
#[derive(Clone)]
pub struct AuditClientRateLimiter(pub RateLimiter<String>);

// ─── Write helper (called from other route modules) ───────────────────────────

// Positional args mirror the audit_logs columns; a params struct is deferred
// to avoid churning the ~10 spawn call sites in this low-risk pass.
#[allow(clippy::too_many_arguments)]
pub async fn write_audit_event(
    pool: PgPool,
    team_id: Uuid,
    actor_id: Uuid,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<String>,
    target_name: Option<String>,
    metadata: Option<Value>,
) {
    let result = sqlx::query(
        r#"INSERT INTO audit_logs
           (team_id, actor_id, action, source, target_type, target_id, target_name, metadata)
           VALUES ($1, $2, $3, 'server', $4, $5, $6, $7)"#,
    )
    .bind(team_id)
    .bind(actor_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(target_name)
    .bind(metadata)
    .execute(&pool)
    .await;

    if let Err(e) = result {
        warn!(error = %e, team_id = %team_id, action = %action, "Failed to write audit event");
    }
}

// LEFT JOIN: `actor_id` is NULL once the actor deleted their account, and that
// row is still part of the team's history.
pub(crate) const AUDIT_ACTOR_JOINS: &str = "LEFT JOIN users u ON u.id = al.actor_id \
     LEFT JOIN team_member_names mn ON mn.team_id = al.team_id AND mn.user_id = al.actor_id";

const AUDIT_ROW_COLUMNS: &str = "al.id, al.team_id, al.vault_id, al.actor_id, \
     COALESCE(u.handle, CASE al.source WHEN 'system' THEN 'Voltius' ELSE '[deleted user]' END) AS actor_name, mn.name AS actor_member_name, \
     al.action, al.source, al.target_type, al.target_id, al.target_name, \
     al.metadata, al.ip_address::text AS ip_address, al.created_at";

// ─── Response types ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AuditLogRow {
    pub id: i64,
    pub team_id: Uuid,
    pub vault_id: Option<Uuid>,
    /// `None` once the actor deleted their account.
    pub actor_id: Option<Uuid>,
    pub actor_name: String,
    pub actor_member_name: Option<String>,
    pub action: String,
    pub source: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
    pub metadata: Option<Value>,
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct AuditLogsResponse {
    pub logs: Vec<AuditLogRow>,
    pub total: i64,
}

// ─── Query parameters ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AuditQuery {
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub vault_id: Option<Uuid>,
    pub action: Option<String>,
    pub actor_id: Option<Uuid>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
    pub vault_id: Option<Uuid>,
    pub action: Option<String>,
    pub actor_id: Option<Uuid>,
    pub from: Option<String>,
    pub to: Option<String>,
}

// ─── GET /v1/teams/:team_id/audit-logs ────────────────────────────────────────

pub async fn list_audit_logs(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Path(team_id): Path<Uuid>,
    Query(params): Query<AuditQuery>,
) -> Result<Json<AuditLogsResponse>, StatusCode> {
    let can_view = has_team_permission(&pool, team_id, auth.0, PERM_VIEW_AUDIT_LOG).await?;
    if !can_view {
        warn!(team_id = %team_id, user_id = %auth.0, "Insufficient permission to view audit logs");
        return Err(StatusCode::FORBIDDEN);
    }
    let hidden = hidden_object_ids(&pool, team_id, auth.0).await?;

    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(50).clamp(1, 100);
    let offset = (page - 1) * per_page;

    let from_dt = params
        .from
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let to_dt = params
        .to
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let total: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
           FROM audit_logs al
           WHERE al.team_id = $1
              AND ($2::text IS NULL OR al.action = $2)
              AND ($3::uuid IS NULL OR al.actor_id = $3::uuid)
              AND ($4::timestamptz IS NULL OR al.created_at >= $4::timestamptz)
              AND ($5::timestamptz IS NULL OR al.created_at <= $5::timestamptz)
              AND ($6::uuid IS NULL OR al.vault_id = $6::uuid)
              AND (al.target_id IS NULL OR NOT (al.target_id = ANY($7::text[])))"#,
    )
    .bind(team_id)
    .bind(&params.action)
    .bind(params.actor_id)
    .bind(from_dt)
    .bind(to_dt)
    .bind(params.vault_id)
    .bind(&hidden)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to count audit logs");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let sql = format!(
        "SELECT {AUDIT_ROW_COLUMNS} FROM audit_logs al {AUDIT_ACTOR_JOINS} \
         WHERE al.team_id = $1 \
            AND ($2::text IS NULL OR al.action = $2) \
            AND ($3::uuid IS NULL OR al.actor_id = $3::uuid) \
            AND ($4::timestamptz IS NULL OR al.created_at >= $4::timestamptz) \
            AND ($5::timestamptz IS NULL OR al.created_at <= $5::timestamptz) \
            AND ($6::uuid IS NULL OR al.vault_id = $6::uuid) \
            AND (al.target_id IS NULL OR NOT (al.target_id = ANY($9::text[]))) \
          ORDER BY al.created_at DESC \
          LIMIT $7 OFFSET $8"
    );
    let logs = sqlx::query_as::<_, AuditLogRow>(&sql)
    .bind(team_id)
    .bind(&params.action)
    .bind(params.actor_id)
    .bind(from_dt)
    .bind(to_dt)
    .bind(params.vault_id)
    .bind(per_page)
    .bind(offset)
    .bind(&hidden)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to fetch audit logs");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(AuditLogsResponse { logs, total }))
}

// ─── GET /v1/teams/:team_id/audit-logs/export ─────────────────────────────────

pub async fn export_audit_logs(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Path(team_id): Path<Uuid>,
    Query(params): Query<ExportQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    let can_view = has_team_permission(&pool, team_id, auth.0, PERM_VIEW_AUDIT_LOG).await?;
    if !can_view {
        warn!(team_id = %team_id, user_id = %auth.0, "Insufficient permission to export audit logs");
        return Err(StatusCode::FORBIDDEN);
    }
    let hidden = hidden_object_ids(&pool, team_id, auth.0).await?;

    let from_dt = params
        .from
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let to_dt = params
        .to
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let sql = format!(
        "SELECT {AUDIT_ROW_COLUMNS} FROM audit_logs al {AUDIT_ACTOR_JOINS} \
         WHERE al.team_id = $1 \
            AND ($2::text IS NULL OR al.action = $2) \
            AND ($3::uuid IS NULL OR al.actor_id = $3::uuid) \
            AND ($4::timestamptz IS NULL OR al.created_at >= $4::timestamptz) \
            AND ($5::timestamptz IS NULL OR al.created_at <= $5::timestamptz) \
            AND ($6::uuid IS NULL OR al.vault_id = $6::uuid) \
            AND (al.target_id IS NULL OR NOT (al.target_id = ANY($7::text[]))) \
          ORDER BY al.created_at DESC"
    );
    let logs = sqlx::query_as::<_, AuditLogRow>(&sql)
    .bind(team_id)
    .bind(&params.action)
    .bind(params.actor_id)
    .bind(from_dt)
    .bind(to_dt)
    .bind(params.vault_id)
    .bind(&hidden)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to export audit logs");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let format = params.format.as_deref().unwrap_or("json");

    match format {
        "csv" => {
            let mut csv = String::from(
                "id,team_id,vault_id,actor_id,actor_name,action,source,target_type,target_id,target_name,ip_address,created_at,metadata,actor_member_name\n",
            );
            for log in &logs {
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    log.id,
                    log.team_id,
                    log.vault_id.map(|v| v.to_string()).unwrap_or_default(),
                    log.actor_id.map(|v| v.to_string()).unwrap_or_default(),
                    csv_escape(&log.actor_name),
                    log.action,
                    log.source,
                    log.target_type.as_deref().unwrap_or(""),
                    log.target_id.as_deref().unwrap_or(""),
                    csv_escape(log.target_name.as_deref().unwrap_or("")),
                    log.ip_address.as_deref().unwrap_or(""),
                    log.created_at.to_rfc3339(),
                    csv_escape(
                        &log.metadata
                            .as_ref()
                            .map(|m| m.to_string())
                            .unwrap_or_default()
                    ),
                    csv_escape(log.actor_member_name.as_deref().unwrap_or("")),
                ));
            }
            Ok((
                [
                    (header::CONTENT_TYPE, "text/csv"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit-logs.csv\"",
                    ),
                ],
                csv,
            )
                .into_response())
        }
        _ => {
            let body = serde_json::to_string(&logs).map_err(|e| {
                error!(error = %e, "Failed to serialize audit logs");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
            Ok((
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit-logs.json\"",
                    ),
                ],
                body,
            )
                .into_response())
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

// ─── POST /v1/teams/:team_id/audit-logs/client ───────────────────────────────

const CLIENT_WHITELIST: &[&str] = &[
    "connection.started",
    "connection.ended",
    "secret.viewed",
    "connection.created",
    "connection.updated",
    "connection.deleted",
    "identity.created",
    "identity.updated",
    "identity.deleted",
    "key.created",
    "key.updated",
    "key.deleted",
    "snippet.created",
    "snippet.updated",
    "snippet.deleted",
    "folder.created",
    "folder.updated",
    "folder.deleted",
    "port_forward.created",
    "port_forward.updated",
    "port_forward.deleted",
    // AI agent (#56). Command text is deliberately NOT part of any payload the
    // client sends for these — see reportAgentAuditEvent on the client side.
    "agent.grant_created",
    "agent.grant_revoked",
    "agent.mode_changed",
    "agent.session_opened",
    "agent.session_closed",
    "agent.command_run",
    // Real keystrokes sent to a session (send_keys). Distinct from
    // agent.command_run so a trail can separate a TUI interaction from a shell
    // command. The key tokens themselves are on-device only and never sent here.
    "agent.keys_sent",
    "agent.action_denied",
    // Agent file operations (#57 phase 2). Until these existed every file
    // operation rode agent.command_run with the real tool in metadata.tool,
    // so a team trail could not be filtered by what the agent actually did.
    // Paths are carried on-device only, never in the payload sent here.
    "agent.file_created",
    "agent.file_written",
    "agent.file_renamed",
    "agent.file_deleted",
    "agent.file_transferred",
    // Generic object lifecycle actions (#57 phase 3+). Object kind rides in
    // metadata.objectType so keys, identities, connections, vaults, folders and
    // snippets share these instead of costing a whitelist entry each.
    "agent.object_created",
    "agent.object_updated",
    "agent.object_deleted",
    // A tool a plugin contributed through api.mcp, called by an external MCP
    // client (MCP phase 2). Distinct from agent.command_run so the trail stays
    // filterable by what actually reached the host; the plugin id and tool name
    // ride in metadata.
    "agent.plugin_tool_run",
    // Team membership and terminal sharing driven through MCP (P7).
    "agent.member_invited",
    "agent.member_removed",
    "agent.member_role_changed",
    "agent.session_shared",
    "agent.session_unshared",
    "agent.control_granted",
];

#[derive(Deserialize)]
pub struct ClientEventRequest {
    pub action: String,
    pub vault_id: Option<Uuid>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
    pub metadata: Option<Value>,
    pub occurred_at: String,
    pub event_id: Option<Uuid>,
}

pub async fn report_client_event(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(limiter): Extension<AuditClientRateLimiter>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<ClientEventRequest>,
) -> Result<StatusCode, StatusCode> {
    if !CLIENT_WHITELIST.contains(&body.action.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    if !limiter.0.check(format!("{team_id}:{}", auth.0)).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    let authz = ObjectAuthz::load(&pool, team_id, auth.0).await?.ok_or(StatusCode::FORBIDDEN)?;
    let live = live_rule_set_ids(&pool, team_id).await?;
    if !authz.grants_anywhere(&live, PERM_CONNECT) {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(target_id) = &body.target_id {
        if let Some(row) = object_row(&pool, team_id, target_id).await? {
            if !authz.can(row.rule_set_id, PERM_VIEW) {
                return Err(StatusCode::NOT_FOUND);
            }
        }
    }

    let occurred_at = DateTime::parse_from_rfc3339(&body.occurred_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());

    let ip_str = addr.ip().to_string();

    sqlx::query(
        r#"INSERT INTO audit_logs
           (team_id, vault_id, actor_id, action, source, target_type, target_id, target_name,
            metadata, ip_address, created_at, client_event_id)
           VALUES ($1, $2, $3, $4, 'client', $5, $6, $7, $8, $9::inet, $10, $11)
           ON CONFLICT (team_id, actor_id, client_event_id) WHERE client_event_id IS NOT NULL
           DO NOTHING"#,
    )
    .bind(team_id)
    .bind(body.vault_id)
    .bind(auth.0)
    .bind(&body.action)
    .bind(&body.target_type)
    .bind(&body.target_id)
    .bind(&body.target_name)
    .bind(&body.metadata)
    .bind(&ip_str)
    .bind(occurred_at)
    .bind(body.event_id)
    .execute(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to insert client audit event");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod authz_tests {
    use super::*;
    use crate::auth::AuthUser;
    use crate::permissions::{PERM_CONNECT, PERM_VIEW_AUDIT_LOG};
    use crate::test_pool_or_skip;
    use crate::test_support::{member_with_role, point_object, seed_rule_set, seed_team, seed_team_object, seed_user};
    use axum::extract::{Path, Query, State};
    use axum::response::IntoResponse;
    use axum::Extension;

    #[test]
    fn accepts_agent_actions() {
        for action in [
            "agent.grant_created",
            "agent.grant_revoked",
            "agent.mode_changed",
            "agent.session_opened",
            "agent.session_closed",
            "agent.command_run",
            "agent.keys_sent",
            "agent.action_denied",
            "agent.file_created",
            "agent.file_written",
            "agent.file_renamed",
            "agent.file_deleted",
            "agent.file_transferred",
            "agent.object_created",
            "agent.object_updated",
            "agent.object_deleted",
            "agent.plugin_tool_run",
        ] {
            assert!(
                CLIENT_WHITELIST.contains(&action),
                "{action} must be accepted or the client's team audit trail is silently empty"
            );
        }
    }

    #[test]
    fn still_rejects_an_unlisted_action() {
        assert!(!CLIENT_WHITELIST.contains(&"agent.exfiltrate"));
    }

    fn empty_audit_query() -> AuditQuery {
        AuditQuery {
            page: None,
            per_page: None,
            vault_id: None,
            action: None,
            actor_id: None,
            from: None,
            to: None,
        }
    }

    #[tokio::test]
    async fn list_audit_logs_forbidden_without_view_audit_log() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_CONNECT).await; // no VIEW_AUDIT_LOG

        let res = list_audit_logs(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Path(team),
            Query(empty_audit_query()),
        )
        .await;

        assert!(matches!(res, Err(axum::http::StatusCode::FORBIDDEN)));
    }

    #[tokio::test]
    async fn list_audit_logs_ok_with_view_audit_log() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_VIEW_AUDIT_LOG).await;

        let res = list_audit_logs(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Path(team),
            Query(empty_audit_query()),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    #[tokio::test]
    async fn export_audit_logs_forbidden_without_view_audit_log() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_CONNECT).await;

        let res = export_audit_logs(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Path(team),
            Query(ExportQuery {
                format: None,
                vault_id: None,
                action: None,
                actor_id: None,
                from: None,
                to: None,
            }),
        )
        .await;

        // export returns `Result<impl IntoResponse, StatusCode>`; the Err arm is the gate.
        assert_eq!(res.err(), Some(axum::http::StatusCode::FORBIDDEN));
    }

    async fn seed_audit_rows(pool: &sqlx::PgPool, team: Uuid, actor: Uuid, hidden_id: &str) {
        for (target_id, name) in [(Some(hidden_id), Some("secret-host")), (Some("other"), Some("plain-host")), (None, None)] {
            sqlx::query(
                "INSERT INTO audit_logs (team_id, actor_id, action, source, target_type, target_id, target_name) \
                 VALUES ($1, $2, 'connection.started', 'client', 'connection', $3, $4)",
            )
            .bind(team).bind(actor).bind(target_id).bind(name)
            .execute(pool).await.unwrap();
        }
    }

    async fn names_seen(pool: &sqlx::PgPool, team: Uuid, reader: Uuid) -> (Vec<Option<String>>, i64) {
        let res = list_audit_logs(State(pool.clone()), Extension(AuthUser(reader)), Path(team), Query(empty_audit_query()))
            .await
            .expect("list audit logs")
            .0;
        (res.logs.into_iter().map(|l| l.target_name).collect(), res.total)
    }

    #[tokio::test]
    async fn audit_rows_about_a_hidden_object_are_dropped_for_a_blocked_reader() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", PERM_VIEW_AUDIT_LOG).await;
        seed_audit_rows(&pool, f.team, f.owner, &f.object_id).await;

        let (names, total) = names_seen(&pool, f.team, f.blocked).await;
        assert!(!names.contains(&Some("secret-host".into())));
        assert!(names.contains(&Some("plain-host".into())) && names.contains(&None), "unrelated and untargeted rows stay");
        assert_eq!(total, names.len() as i64);

        sqlx::query("UPDATE team_vault_objects SET deleted_at = now() WHERE team_id = $1 AND object_id = $2")
            .bind(f.team).bind(&f.object_id).execute(&pool).await.unwrap();
        assert!(!names_seen(&pool, f.team, f.blocked).await.0.contains(&Some("secret-host".into())));
    }

    #[tokio::test]
    async fn the_viewer_and_the_admin_still_see_the_row() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", PERM_VIEW_AUDIT_LOG).await;
        seed_audit_rows(&pool, f.team, f.owner, &f.object_id).await;
        let admin = member_with_role(&pool, f.team, PERM_VIEW_AUDIT_LOG | crate::permissions::PERM_ADMINISTRATOR).await;
        assert!(names_seen(&pool, f.team, f.viewer).await.0.contains(&Some("secret-host".into())));
        assert!(names_seen(&pool, f.team, admin).await.0.contains(&Some("secret-host".into())));
    }

    #[tokio::test]
    async fn export_drops_the_row_for_a_blocked_reader() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", PERM_VIEW_AUDIT_LOG).await;
        seed_audit_rows(&pool, f.team, f.owner, &f.object_id).await;
        let query = ExportQuery { format: Some("json".into()), vault_id: None, action: None, actor_id: None, from: None, to: None };

        let res = export_audit_logs(State(pool.clone()), Extension(AuthUser(f.blocked)), Path(f.team), Query(query))
            .await
            .expect("export")
            .into_response();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();

        assert!(!text.contains("secret-host"));
        assert!(text.contains("plain-host"));
    }

    fn no_rate_limit() -> AuditClientRateLimiter {
        AuditClientRateLimiter(RateLimiter::new(1000, std::time::Duration::from_secs(60)))
    }

    fn client_event(target_id: Option<&str>) -> ClientEventRequest {
        ClientEventRequest {
            action: "agent.session_opened".to_string(),
            vault_id: None,
            target_type: target_id.map(|_| "connection".to_string()),
            target_id: target_id.map(str::to_string),
            target_name: None,
            metadata: None,
            occurred_at: Utc::now().to_rfc3339(),
            event_id: None,
        }
    }

    async fn report_event_as(pool: &PgPool, team: Uuid, user: Uuid, target_id: Option<&str>) -> Result<StatusCode, StatusCode> {
        submit_event(pool, team, user, client_event(target_id)).await
    }

    async fn submit_event(pool: &PgPool, team: Uuid, user: Uuid, event: ClientEventRequest) -> Result<StatusCode, StatusCode> {
        submit_with(pool, no_rate_limit(), team, user, event).await
    }

    async fn submit_with(
        pool: &PgPool,
        limiter: AuditClientRateLimiter,
        team: Uuid,
        user: Uuid,
        event: ClientEventRequest,
    ) -> Result<StatusCode, StatusCode> {
        report_client_event(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(limiter),
            ConnectInfo("127.0.0.1:0".parse().unwrap()),
            Path(team),
            Json(event),
        )
        .await
    }

    async fn client_rows(pool: &PgPool, team: Uuid, event_id: Option<Uuid>) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE team_id = $1 AND source = 'client' \
             AND ($2::uuid IS NULL OR client_event_id = $2)",
        )
        .bind(team)
        .bind(event_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn team_with_reporter(pool: &PgPool) -> (Uuid, Uuid) {
        let owner = seed_user(pool).await;
        let team = seed_team(pool, owner).await;
        (team, member_with_role(pool, team, PERM_CONNECT).await)
    }

    #[tokio::test]
    async fn a_retried_event_is_acknowledged_and_stored_once() {
        let pool = test_pool_or_skip!();
        let (team, reporter) = team_with_reporter(&pool).await;
        let event_id = Uuid::new_v4();
        let occurred_at = "2026-01-02T03:04:05Z";
        let event = || ClientEventRequest { event_id: Some(event_id), occurred_at: occurred_at.into(), ..client_event(None) };

        assert_eq!(submit_event(&pool, team, reporter, event()).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(submit_event(&pool, team, reporter, event()).await, Ok(StatusCode::NO_CONTENT));

        assert_eq!(client_rows(&pool, team, Some(event_id)).await, 1);
        let stored: DateTime<Utc> = sqlx::query_scalar("SELECT created_at FROM audit_logs WHERE client_event_id = $1")
            .bind(event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored.to_rfc3339(), "2026-01-02T03:04:05+00:00");
    }

    #[tokio::test]
    async fn the_same_event_id_from_another_member_is_its_own_row() {
        let pool = test_pool_or_skip!();
        let (team, reporter) = team_with_reporter(&pool).await;
        let other = member_with_role(&pool, team, PERM_CONNECT).await;
        let event_id = Uuid::new_v4();
        let event = || ClientEventRequest { event_id: Some(event_id), ..client_event(None) };

        assert_eq!(submit_event(&pool, team, reporter, event()).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(submit_event(&pool, team, other, event()).await, Ok(StatusCode::NO_CONTENT));

        assert_eq!(client_rows(&pool, team, Some(event_id)).await, 2);
    }

    #[tokio::test]
    async fn one_member_spending_the_budget_leaves_a_teammate_theirs() {
        let pool = test_pool_or_skip!();
        let (team, reporter) = team_with_reporter(&pool).await;
        let other = member_with_role(&pool, team, PERM_CONNECT).await;
        let limiter = AuditClientRateLimiter(RateLimiter::new(1, std::time::Duration::from_secs(60)));

        assert_eq!(submit_with(&pool, limiter.clone(), team, reporter, client_event(None)).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(submit_with(&pool, limiter.clone(), team, reporter, client_event(None)).await, Err(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(submit_with(&pool, limiter, team, other, client_event(None)).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn events_without_an_id_are_never_deduplicated() {
        let pool = test_pool_or_skip!();
        let (team, reporter) = team_with_reporter(&pool).await;

        assert_eq!(report_event_as(&pool, team, reporter, None).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(report_event_as(&pool, team, reporter, None).await, Ok(StatusCode::NO_CONTENT));

        assert_eq!(client_rows(&pool, team, None).await, 2);
    }

    #[tokio::test]
    async fn a_junior_with_object_scoped_connect_may_report_client_events() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let junior = member_with_role(&pool, team, 0).await;
        seed_team_object(&pool, team, owner, "obj-1", "connection").await;
        let set = seed_rule_set(&pool, team, owner, &[("member", Some(junior), PERM_CONNECT, 0)]).await;
        point_object(&pool, team, "obj-1", Some(set)).await;

        assert_eq!(report_event_as(&pool, team, junior, None).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn a_blocked_member_reporting_an_event_about_a_hidden_object_gets_not_found() {
        let pool = test_pool_or_skip!();
        let f = crate::test_support::hidden_object_fixture(&pool, "connection", PERM_CONNECT).await;

        assert_eq!(report_event_as(&pool, f.team, f.blocked, Some(&f.object_id)).await, Err(StatusCode::NOT_FOUND));
    }
}
