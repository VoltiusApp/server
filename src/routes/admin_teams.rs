//! Read-only team views for the admin dashboard. Team data is end-to-end
//! encrypted except for the plain rows read here; nothing in this module
//! returns secrets, and invitation tokens are never selected.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::error;
use uuid::Uuid;

fn failed(e: sqlx::Error) -> StatusCode {
    error!(error = %e, "Admin team query failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

#[derive(Deserialize)]
pub struct TeamsQuery {
    page: Option<i64>,
    limit: Option<i64>,
    /// Part of the team name or of an Owner's email, case-insensitive.
    search: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct TeamRow {
    id: Uuid,
    name: String,
    /// `teams.owner_id`: the Owner who pays. A team can have more Owners
    /// (members holding the builtin `owner` role).
    billing_owner_id: Uuid,
    billing_owner_email: String,
    /// The stored seat plan, which `team_plan::reconcile_all_teams` keeps in
    /// step with the billing owner. Self-hosted servers skip that and keep the
    /// default, so clients should not read it there.
    seat_plan: String,
    member_count: i64,
    pending_invitations: i64,
    pending_join_requests: i64,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct TeamsResponse {
    teams: Vec<TeamRow>,
    total: i64,
    page: i64,
    limit: i64,
}

const TEAM_COLUMNS: &str = r#"
    t.id, t.name, t.owner_id AS billing_owner_id, o.email AS billing_owner_email, t.seat_plan, t.created_at,
    (SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id) AS member_count,
    (SELECT COUNT(*) FROM pending_invitations i
      WHERE i.team_id = t.id AND i.accepted_at IS NULL AND i.expires_at > now()) AS pending_invitations,
    (SELECT COUNT(*) FROM team_join_requests r
      WHERE r.team_id = t.id AND r.status = 'pending') AS pending_join_requests
"#;

/// Matches the team name, or the email of any member holding the builtin
/// `owner` role (builtin names are reserved per team, so a custom role can't be
/// called `owner`). $1 is a LIKE pattern or NULL.
const TEAM_SEARCH: &str = r#"(
    $1::text IS NULL
    OR t.name ILIKE $1
    OR EXISTS (
        SELECT 1 FROM team_member_roles tmr
        JOIN team_roles r ON r.id = tmr.role_id AND r.is_builtin AND r.name = 'owner'
        JOIN users u ON u.id = tmr.user_id
        WHERE tmr.team_id = t.id AND u.email ILIKE $1
    )
)"#;

/// `%text%` with LIKE's own wildcards escaped, or None for an empty search.
fn like_pattern(search: Option<&str>) -> Option<String> {
    let s = search.map(str::trim).filter(|s| !s.is_empty())?;
    Some(format!(
        "%{}%",
        s.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    ))
}

/// Teams, newest first, with member and open request counts.
pub async fn list_teams(
    State(pool): State<PgPool>,
    Query(params): Query<TeamsQuery>,
) -> Result<Json<TeamsResponse>, StatusCode> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let search = like_pattern(params.search.as_deref());

    let teams = sqlx::query_as::<_, TeamRow>(&format!(
        "SELECT {TEAM_COLUMNS} FROM teams t JOIN users o ON o.id = t.owner_id
         WHERE {TEAM_SEARCH} ORDER BY t.created_at DESC, t.id LIMIT $2 OFFSET $3"
    ))
    .bind(&search)
    .bind(limit)
    .bind((page - 1) * limit)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;

    let total =
        sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM teams t WHERE {TEAM_SEARCH}"))
            .bind(&search)
            .fetch_one(&pool)
            .await
            .map_err(failed)?;

    Ok(Json(TeamsResponse {
        teams,
        total,
        page,
        limit,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct MemberRow {
    user_id: Uuid,
    email: String,
    handle: String,
    /// Role names from team_roles, in the team's role order. A member can hold several.
    roles: Vec<String>,
    is_billing_owner: bool,
    joined_at: DateTime<Utc>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct InvitationRow {
    id: Uuid,
    email: String,
    /// The roles acceptance grants: `role_ids` resolved to names when any of
    /// them still exist (invitations.rs grants those), else the legacy `role`.
    roles: Vec<String>,
    /// `open` or `expired`; accepted invitations are left out.
    status: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct JoinRequestRow {
    id: Uuid,
    user_id: Uuid,
    email: String,
    reason: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct TeamDetail {
    #[serde(flatten)]
    team: TeamRow,
    members: Vec<MemberRow>,
    invitations: Vec<InvitationRow>,
    join_requests: Vec<JoinRequestRow>,
}

/// One team with its members, unaccepted invitations and pending join requests.
pub async fn get_team(
    State(pool): State<PgPool>,
    Path(team_id): Path<Uuid>,
) -> Result<Json<TeamDetail>, StatusCode> {
    let team = sqlx::query_as::<_, TeamRow>(&format!(
        "SELECT {TEAM_COLUMNS} FROM teams t JOIN users o ON o.id = t.owner_id WHERE t.id = $1"
    ))
    .bind(team_id)
    .fetch_optional(&pool)
    .await
    .map_err(failed)?
    .ok_or(StatusCode::NOT_FOUND)?;

    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT m.user_id, u.email, u.handle, m.joined_at, t.owner_id = m.user_id AS is_billing_owner,
                COALESCE(array_agg(r.name ORDER BY r.position, r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
         FROM team_members m
         JOIN users u ON u.id = m.user_id
         JOIN teams t ON t.id = m.team_id
         LEFT JOIN team_member_roles tmr ON tmr.team_id = m.team_id AND tmr.user_id = m.user_id
         LEFT JOIN team_roles r ON r.id = tmr.role_id
         WHERE m.team_id = $1
         GROUP BY m.user_id, u.email, u.handle, m.joined_at, t.owner_id
         ORDER BY m.joined_at, u.email",
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;

    // The token column is the invitation's secret; it is deliberately not selected.
    let invitations = sqlx::query_as::<_, InvitationRow>(
        "SELECT i.id, i.email, i.created_at, i.expires_at,
                CASE WHEN i.expires_at > now() THEN 'open' ELSE 'expired' END AS status,
                COALESCE(
                    NULLIF(ARRAY(SELECT r.name FROM team_roles r
                                 WHERE r.team_id = i.team_id AND r.id = ANY(i.role_ids)
                                 ORDER BY r.position, r.name), '{}'),
                    ARRAY[i.role]
                ) AS roles
         FROM pending_invitations i
         WHERE i.team_id = $1 AND i.accepted_at IS NULL
         ORDER BY i.created_at DESC",
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;

    let join_requests = sqlx::query_as::<_, JoinRequestRow>(
        "SELECT r.id, r.user_id, u.email, r.reason, r.created_at
         FROM team_join_requests r JOIN users u ON u.id = r.user_id
         WHERE r.team_id = $1 AND r.status = 'pending' ORDER BY r.created_at DESC",
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;

    Ok(Json(TeamDetail {
        team,
        members,
        invitations,
        join_requests,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct UserTeamRow {
    team_id: Uuid,
    name: String,
    roles: Vec<String>,
    /// Holds the builtin `owner` role.
    is_owner: bool,
    /// Is the team's `owner_id`, the Owner who pays.
    is_billing_owner: bool,
    seat_plan: String,
    joined_at: DateTime<Utc>,
}

/// The teams one user belongs to, for the user page.
pub async fn list_user_teams(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Vec<UserTeamRow>>, StatusCode> {
    let rows = sqlx::query_as::<_, UserTeamRow>(
        "SELECT t.id AS team_id, t.name, t.seat_plan, m.joined_at,
                t.owner_id = m.user_id AS is_billing_owner,
                COALESCE(bool_or(r.is_builtin AND r.name = 'owner'), false) AS is_owner,
                COALESCE(array_agg(r.name ORDER BY r.position, r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
         FROM team_members m
         JOIN teams t ON t.id = m.team_id
         LEFT JOIN team_member_roles tmr ON tmr.team_id = m.team_id AND tmr.user_id = m.user_id
         LEFT JOIN team_roles r ON r.id = tmr.role_id
         WHERE m.user_id = $1
         GROUP BY t.id, t.name, t.owner_id, t.seat_plan, m.user_id, m.joined_at
         ORDER BY m.joined_at",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .map_err(failed)?;
    Ok(Json(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, grant_builtin_role, seed_team, seed_user};

    async fn search_ids(pool: &PgPool, search: &str) -> Vec<Uuid> {
        let query = TeamsQuery {
            page: None,
            limit: Some(200),
            search: Some(search.to_string()),
        };
        list_teams(State(pool.clone()), Query(query))
            .await
            .unwrap()
            .0
            .teams
            .into_iter()
            .map(|t| t.id)
            .collect()
    }

    async fn email_of(pool: &PgPool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// A team whose billing owner and a co-owner both hold the owner role, plus one member.
    async fn seed_owned_team(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
        let (owner, co_owner, member) = (
            seed_user(pool).await,
            seed_user(pool).await,
            seed_user(pool).await,
        );
        let team = seed_team(pool, owner).await;
        for (user, role) in [(owner, "owner"), (co_owner, "owner"), (member, "member")] {
            add_member(pool, team, user).await;
            grant_builtin_role(pool, team, user, role).await;
        }
        (team, owner, co_owner, member)
    }

    #[tokio::test]
    async fn team_detail_counts_members_and_open_requests_without_tokens() {
        let pool = test_pool_or_skip!();
        let (team, owner, co_owner, _) = seed_owned_team(&pool).await;
        let joiner = seed_user(&pool).await;
        // One open, one expired and one accepted invitation: only the open one
        // counts, the expired one is listed with its status.
        for (email, expires, accepted) in [
            ("open@test.local", "now() + interval '1 day'", "NULL"),
            ("expired@test.local", "now() - interval '1 day'", "NULL"),
            ("accepted@test.local", "now() + interval '1 day'", "now()"),
        ] {
            sqlx::query(&format!(
                "INSERT INTO pending_invitations (team_id, email, expires_at, accepted_at) VALUES ($1, $2, {expires}, {accepted})"
            ))
            .bind(team)
            .bind(email)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO team_join_requests (team_id, user_id, status, reason) VALUES ($1, $2, 'pending', 'approval')",
        )
        .bind(team)
        .bind(joiner)
        .execute(&pool)
        .await
        .unwrap();

        let detail = get_team(State(pool.clone()), Path(team)).await.unwrap().0;
        assert_eq!(detail.team.member_count, 3);
        assert_eq!(detail.team.pending_invitations, 1);
        assert_eq!(detail.team.pending_join_requests, 1);
        assert_eq!(detail.team.billing_owner_id, owner);

        let billing = detail.members.iter().find(|m| m.user_id == owner).unwrap();
        assert!(billing.is_billing_owner && billing.roles == ["owner"]);
        let co = detail
            .members
            .iter()
            .find(|m| m.user_id == co_owner)
            .unwrap();
        assert!(!co.is_billing_owner && co.roles == ["owner"]);

        let statuses: Vec<_> = detail
            .invitations
            .iter()
            .map(|i| (i.email.as_str(), i.status.as_str()))
            .collect();
        assert_eq!(
            statuses.len(),
            2,
            "the accepted invitation must be left out"
        );
        assert!(statuses.contains(&("open@test.local", "open")));
        assert!(statuses.contains(&("expired@test.local", "expired")));
        assert_eq!(detail.join_requests[0].user_id, joiner);

        let json = serde_json::to_string(&detail).unwrap();
        assert!(
            !json.contains("token"),
            "an invitation token reached the response"
        );
    }

    #[tokio::test]
    async fn invitation_roles_follow_role_ids_like_acceptance_does() {
        let pool = test_pool_or_skip!();
        let (team, ..) = seed_owned_team(&pool).await;
        let editor: Uuid = sqlx::query_scalar(
            "SELECT id FROM team_roles WHERE team_id = $1 AND name = 'editor' AND is_builtin",
        )
        .bind(team)
        .fetch_one(&pool)
        .await
        .unwrap();
        // role_ids wins over the legacy role column; a role_ids entry that no
        // longer exists falls back to the legacy column.
        for (email, ids) in [
            ("granted@test.local", vec![editor]),
            ("stale@test.local", vec![Uuid::new_v4()]),
        ] {
            sqlx::query(
                "INSERT INTO pending_invitations (team_id, email, role, role_ids) VALUES ($1, $2, 'member', $3)",
            )
            .bind(team)
            .bind(email)
            .bind(&ids)
            .execute(&pool)
            .await
            .unwrap();
        }
        let detail = get_team(State(pool.clone()), Path(team)).await.unwrap().0;
        let roles = |email: &str| {
            detail
                .invitations
                .iter()
                .find(|i| i.email == email)
                .unwrap()
                .roles
                .clone()
        };
        assert_eq!(roles("granted@test.local"), ["editor"]);
        assert_eq!(roles("stale@test.local"), ["member"]);
    }

    #[tokio::test]
    async fn teams_search_matches_name_or_any_owner_and_treats_wildcards_literally() {
        let pool = test_pool_or_skip!();
        let (team, owner, co_owner, member) = seed_owned_team(&pool).await;
        let tag = Uuid::new_v4().simple().to_string();
        // "_" and "%" in a search must be literal: "Acme_<tag>" may not match "AcmeX<tag>".
        sqlx::query("UPDATE teams SET name = $2 WHERE id = $1")
            .bind(team)
            .bind(format!("AcmeX{tag}"))
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(search_ids(&pool, &format!("acmex{tag}")).await, [team]);
        assert!(search_ids(&pool, &format!("Acme_{tag}")).await.is_empty());
        assert!(search_ids(&pool, &format!("Acme%{tag}")).await.is_empty());
        assert!(search_ids(&pool, &email_of(&pool, owner).await)
            .await
            .contains(&team));
        assert!(search_ids(&pool, &email_of(&pool, co_owner).await)
            .await
            .contains(&team));
        assert!(!search_ids(&pool, &email_of(&pool, member).await)
            .await
            .contains(&team));
    }

    #[tokio::test]
    async fn user_teams_tell_owners_from_the_billing_owner() {
        let pool = test_pool_or_skip!();
        let (team, owner, co_owner, member) = seed_owned_team(&pool).await;
        let row = |rows: Vec<UserTeamRow>| rows.into_iter().find(|t| t.team_id == team).unwrap();

        let billing = row(list_user_teams(State(pool.clone()), Path(owner))
            .await
            .unwrap()
            .0);
        assert!(billing.is_owner && billing.is_billing_owner);
        let co = row(list_user_teams(State(pool.clone()), Path(co_owner))
            .await
            .unwrap()
            .0);
        assert!(co.is_owner && !co.is_billing_owner);
        let plain = row(list_user_teams(State(pool.clone()), Path(member))
            .await
            .unwrap()
            .0);
        assert!(!plain.is_owner && !plain.is_billing_owner && plain.roles == ["member"]);

        assert_eq!(
            get_team(State(pool.clone()), Path(Uuid::new_v4()))
                .await
                .err(),
            Some(StatusCode::NOT_FOUND)
        );
    }
}
