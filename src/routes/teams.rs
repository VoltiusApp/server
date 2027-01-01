use axum::{extract::{Path, Query, State}, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::models::team::{Team, TeamMember, TeamRole};
use crate::routes::audit::write_audit_event;
use crate::sync_notifier::SyncNotifier;
use crate::team_authority::{
    holds_owner_role, lock_billing_owner, require_covers, require_may_confer_builtin, role_authority, Authority,
};

pub(crate) async fn notify_team_members_changed(pool: &PgPool, notifier: &SyncNotifier, team_id: Uuid) {
    crate::sync_notifier::notify_team(pool, notifier, team_id, format!("team_members:{team_id}")).await;
}

// ─── Team owner and seat helpers ──────────────────────────────────────────────

pub(crate) async fn team_owner(pool: &PgPool, team_id: Uuid) -> Result<Uuid, StatusCode> {
    sqlx::query_scalar::<_, Uuid>("SELECT owner_id FROM teams WHERE id = $1")
        .bind(team_id)
        .fetch_one(pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to fetch team owner"); StatusCode::INTERNAL_SERVER_ERROR })
}

/// The owner's effective seat cap, or `None` when uncapped. A trial clamps it to 10;
/// Paid-provider trials clear `trial_ends_at` and show only as `trialing` status.
/// While a downgrade to fewer seats is scheduled, its lower number applies already,
/// except on a plan set by an admin.
pub(crate) async fn owner_seat_cap(pool: &PgPool, owner_id: Uuid) -> Result<Option<i64>, StatusCode> {
    let (seat_count, on_trial) = sqlx::query_as::<_, (Option<i32>, bool)>(
        "SELECT LEAST(seat_count, CASE WHEN NOT admin_override THEN billing_scheduled_seats END),
                trial_ends_at IS NOT NULL OR billing_subscription_status IS NOT DISTINCT FROM 'trialing'
         FROM users WHERE id = $1",
    )
    .bind(owner_id)
    .fetch_one(pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to fetch seat count"); StatusCode::INTERNAL_SERVER_ERROR })?;

    Ok(effective_seat_cap(seat_count, on_trial))
}

fn effective_seat_cap(seat_count: Option<i32>, on_trial: bool) -> Option<i64> {
    seat_count.map(|seats| {
        let effective = if on_trial { seats.min(10) } else { seats };
        effective as i64
    })
}

/// Seat usage and cap per owner in one query, for listing many teams at once.
/// Matches `owner_seats_used` and `owner_seat_cap`; self-hosted is uncapped.
async fn owner_seats_for(pool: &PgPool, owners: &[Uuid]) -> Result<std::collections::HashMap<Uuid, OwnerSeats>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (Uuid, Option<i32>, bool, i64)>(
        "SELECT u.id, LEAST(u.seat_count, CASE WHEN NOT u.admin_override THEN u.billing_scheduled_seats END),
                u.trial_ends_at IS NOT NULL OR u.billing_subscription_status IS NOT DISTINCT FROM 'trialing',
                (SELECT COUNT(DISTINCT tm.user_id) FROM team_members tm JOIN teams t ON tm.team_id = t.id
                 WHERE t.owner_id = u.id)
         FROM users u WHERE u.id = ANY($1)",
    )
    .bind(owners)
    .fetch_all(pool)
    .await?;
    let self_hosted = crate::self_host::is_self_hosted();
    Ok(rows
        .into_iter()
        .map(|(id, seat_count, on_trial, used)| {
            let total = if self_hosted { None } else { effective_seat_cap(seat_count, on_trial) };
            (id, OwnerSeats { used, total })
        })
        .collect())
}

/// Distinct users occupying a seat across every team this owner owns.
pub(crate) async fn owner_seats_used(pool: &PgPool, owner_id: Uuid) -> Result<i64, StatusCode> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(DISTINCT tm.user_id)
         FROM team_members tm
         JOIN teams t ON tm.team_id = t.id
         WHERE t.owner_id = $1",
    )
    .bind(owner_id)
    .fetch_one(pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to count used seats"); StatusCode::INTERNAL_SERVER_ERROR })
}

/// Reject with 402 when the owner has no seat left. The single enforcement
/// point for every path that adds a member; `/subscription-info` reports the
/// same cap as `effective_seats` so the client pre-check matches this one.
/// An `invitee` already in any of this owner's teams holds a seat and passes.
pub(crate) async fn ensure_seat_available(pool: &PgPool, owner_id: Uuid, invitee: Option<Uuid>) -> Result<(), StatusCode> {
    let Some(effective_cap) = owner_seat_cap(pool, owner_id).await? else {
        return Ok(());
    };
    if let Some(user_id) = invitee {
        let holds_a_seat = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM team_members tm JOIN teams t ON t.id = tm.team_id \
             WHERE t.owner_id = $1 AND tm.user_id = $2)",
        )
        .bind(owner_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to check seat occupancy"); StatusCode::INTERNAL_SERVER_ERROR })?;
        if holds_a_seat {
            return Ok(());
        }
    }
    let used = owner_seats_used(pool, owner_id).await?;
    if used >= effective_cap {
        warn!(owner_id = %owner_id, effective_cap, used, "Seat limit reached");
        return Err(StatusCode::PAYMENT_REQUIRED);
    }
    Ok(())
}

// ─── Create team ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateTeamRequest {
    pub name: String,
}

pub async fn create_team(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    Json(body): Json<CreateTeamRequest>,
) -> Result<(StatusCode, Json<TeamWithRole>), StatusCode> {
    let name = team_name(&body.name)?;
    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to begin transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let team = sqlx::query_as::<_, Team>(
        "INSERT INTO teams (name, owner_id) VALUES ($1, $2) RETURNING id, name, owner_id, created_at",
    )
    .bind(name)
    .bind(auth.0)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to create team");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
        .bind(team.id)
        .bind(auth.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to add owner as team member");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Seed builtin roles for the new team
    for (name, permissions, position) in crate::permissions::BUILTIN_ROLES {
        sqlx::query(
            "INSERT INTO team_roles (team_id, name, permissions, is_builtin, position) VALUES ($1, $2, $3, TRUE, $4)",
        )
        .bind(team.id)
        .bind(*name)
        .bind(*permissions)
        .bind(*position)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            error!(error = %e, name = %name, "Failed to seed builtin role");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }

    // Assign owner role to creator
    sqlx::query(
        r#"INSERT INTO team_member_roles (team_id, user_id, role_id)
           SELECT $1, $2, id FROM team_roles
           WHERE team_id = $1 AND name = 'owner' AND is_builtin = TRUE"#,
    )
    .bind(team.id)
    .bind(auth.0)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to assign owner role");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit team creation transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    info!(team_id = %team.id, owner_id = %auth.0, "Team created");
    let created = teams_for_user(&pool, auth.0, Some(team.id))
        .await
        .map_err(|e| {
            error!(error = %e, team_id = %team.id, "Failed to read back created team");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .pop()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((StatusCode::CREATED, Json(created)))
}

// ─── List my teams ────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct TeamWithRole {
    pub id: Uuid,
    pub name: String,
    pub owner_id: Uuid,
    pub owner_tier: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub role_ids: Vec<Uuid>,
    pub permission_allow: i64,
    pub permission_deny: i64,
    pub lock_policy: Option<crate::team_policy::LockPolicy>,
    pub policy: Option<serde_json::Value>,
    pub policy_revision: i64,
    pub data_version: i64,
    pub joined_at: chrono::DateTime<chrono::Utc>,
    pub owner_seats: OwnerSeats,
    /// Null when the team has no provider of its own.
    pub company_sign_in: Option<crate::team_sso::Standing>,
}

/// Seats across every team of the owner; `total: None` means unlimited.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerSeats {
    pub used: i64,
    pub total: Option<i64>,
}

pub async fn list_teams(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
) -> Result<Json<Vec<TeamWithRole>>, StatusCode> {
    teams_for_user(&pool, auth.0, None)
        .await
        .map(Json)
        .map_err(|e| {
            error!(error = %e, "Failed to list teams");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

/// `only` narrows the result to one team; `None` lists every team the user is in.
async fn teams_for_user(
    pool: &PgPool,
    user_id: Uuid,
    only: Option<Uuid>,
) -> Result<Vec<TeamWithRole>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        name: String,
        owner_id: Uuid,
        created_at: chrono::DateTime<chrono::Utc>,
        role_id: Option<Uuid>,
        permission_allow: i64,
        permission_deny: i64,
        lock_max_minutes: Option<i32>,
        lock_force_vault: bool,
        policy: Option<serde_json::Value>,
        policy_revision: i64,
        data_version: i64,
        joined_at: chrono::DateTime<chrono::Utc>,
        subscription_tier: String,
        trial_ends_at: Option<chrono::DateTime<chrono::Utc>>,
        admin_override: bool,
        billing_subscription_id: Option<String>,
    }
    // One row per (team, role), aggregated below.
    let rows = sqlx::query_as::<_, Row>(&format!(
        r#"
        SELECT t.id, t.name, t.owner_id, t.created_at, tmr.role_id,
               COALESCE(o.allow_mask, 0) AS permission_allow, COALESCE(o.deny_mask, 0) AS permission_deny,
               t.lock_max_minutes, t.lock_force_vault, t.policy, t.policy_revision, t.data_version, tm.joined_at,
               {}
        FROM teams t
        JOIN team_members tm ON tm.team_id = t.id AND tm.user_id = $1
        JOIN users u ON u.id = t.owner_id
        LEFT JOIN team_member_roles tmr ON tmr.team_id = t.id AND tmr.user_id = $1
        LEFT JOIN team_member_permission_overrides o ON o.team_id = t.id AND o.user_id = $1
        WHERE $2::uuid IS NULL OR t.id = $2
        ORDER BY t.created_at ASC, tmr.role_id ASC NULLS LAST
        "#,
        crate::entitlement::OWNER_PLAN_COLUMNS,
    ))
    .bind(user_id)
    .bind(only)
    .fetch_all(pool)
    .await?;

    let mut teams: Vec<TeamWithRole> = Vec::new();
    for row in rows {
        match teams.last_mut() {
            Some(last) if last.id == row.id => {
                if let Some(rid) = row.role_id {
                    last.role_ids.push(rid);
                }
            }
            _ => {
                let owner_tier = crate::team_plan::plan_from_row(&(
                    row.subscription_tier,
                    row.trial_ends_at,
                    row.admin_override,
                    row.billing_subscription_id,
                ));
                teams.push(TeamWithRole {
                    id: row.id,
                    name: row.name,
                    owner_id: row.owner_id,
                    owner_tier,
                    created_at: row.created_at,
                    role_ids: row.role_id.into_iter().collect(),
                    permission_allow: row.permission_allow,
                    permission_deny: row.permission_deny,
                    lock_policy: match &row.policy {
                        Some(doc) => crate::team_policy::lock_policy_of(Some(doc)),
                        None => crate::team_policy::LockPolicy::from_columns(row.lock_max_minutes, row.lock_force_vault),
                    },
                    policy: row.policy,
                    policy_revision: row.policy_revision,
                    data_version: row.data_version,
                    joined_at: row.joined_at,
                    owner_seats: OwnerSeats { used: 0, total: None },
                    company_sign_in: None,
                });
            }
        }
    }

    let mut owners: Vec<Uuid> = teams.iter().map(|t| t.owner_id).collect();
    owners.sort_unstable();
    owners.dedup();
    if !owners.is_empty() {
        let seats = owner_seats_for(pool, &owners).await?;
        for team in &mut teams {
            if let Some(s) = seats.get(&team.owner_id) {
                team.owner_seats = *s;
            }
        }
        let ids: Vec<Uuid> = teams.iter().map(|t| t.id).collect();
        for standing in crate::team_sso::standings(pool, user_id, &ids).await? {
            if let Some(team) = teams.iter_mut().find(|t| t.id == standing.team_id) {
                team.company_sign_in = Some(standing);
            }
        }
    }

    Ok(teams)
}

// ─── Get team members ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub(crate) struct TeamMemberResponse {
    #[serde(flatten)]
    member: TeamMember,
    is_online: bool,
}

fn member_public_key_for_response(public_key: Option<String>) -> String {
    public_key.unwrap_or_default()
}

#[cfg(test)]
mod team_member_tests {
    use super::*;

    #[test]
    fn nullable_member_public_key_serializes_as_empty_string() {
        assert_eq!(member_public_key_for_response(None), "");
        assert_eq!(
            member_public_key_for_response(Some("public-key".to_string())),
            "public-key",
        );
    }
}

pub async fn list_members(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
) -> Result<Json<Vec<TeamMemberResponse>>, StatusCode> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to check team membership");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if !is_member {
        warn!(team_id = %team_id, user_id = %auth.0, "Non-member tried to list team members");
        return Err(StatusCode::FORBIDDEN);
    }

    // Returns one row per (member, role) — aggregated in Rust
    let rows = sqlx::query_as::<
        _,
        (
            Uuid, Uuid, Option<String>, chrono::DateTime<chrono::Utc>,
            String, String, Option<String>, Option<Uuid>, i64, i64,
            Option<String>,
        ),
    >(
        r#"
        SELECT tm.team_id, tm.user_id, inv.handle AS invited_by_display_name, tm.joined_at,
               u.handle AS display_name, u.handle, u.public_key, tmr.role_id,
               COALESCE(o.allow_mask, 0), COALESCE(o.deny_mask, 0),
               mn.name
        FROM team_members tm
        JOIN users u ON u.id = tm.user_id
        LEFT JOIN users inv ON inv.id = tm.invited_by
        LEFT JOIN team_member_names mn ON mn.team_id = tm.team_id AND mn.user_id = tm.user_id
        LEFT JOIN team_member_roles tmr ON tmr.team_id = tm.team_id AND tmr.user_id = tm.user_id
        LEFT JOIN team_member_permission_overrides o
               ON o.team_id = tm.team_id AND o.user_id = tm.user_id
        WHERE tm.team_id = $1
        ORDER BY tm.joined_at ASC, tmr.role_id ASC NULLS LAST
        "#,
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list team members");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let user_ids: Vec<Uuid> = rows.iter().map(|r| r.1).collect();
    let online = crate::presence::online_among(&pool, &user_ids).await.map_err(|e| {
        error!(error = %e, "Failed to read team presence");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let mut members: Vec<TeamMemberResponse> = Vec::new();
    for (t_id, user_id, invited_by_display_name, joined_at, display_name, handle, public_key,
         role_id, permission_allow, permission_deny, member_name) in rows
    {
        match members.last_mut() {
            Some(last) if last.member.user_id == user_id => {
                if let Some(rid) = role_id {
                    last.member.role_ids.push(rid);
                }
            }
            _ => {
                members.push(TeamMemberResponse {
                    is_online: online.contains(&user_id),
                    member: TeamMember {
                        team_id: t_id,
                        user_id,
                        display_name,
                        handle,
                        member_name,
                        public_key: member_public_key_for_response(public_key),
                        invited_by_display_name,
                        joined_at,
                        role_ids: role_id.into_iter().collect(),
                        permission_allow,
                        permission_deny,
                    },
                });
            }
        }
    }

    Ok(Json(members))
}

// ─── Add member (by email or user_id) ────────────────────────────────────────

#[derive(Deserialize)]
pub struct AddMemberRequest {
    pub email: Option<String>,
    pub user_id: Option<Uuid>,
    pub role: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub role_ids: Option<Vec<Uuid>>,
}

pub async fn add_member(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
    Json(body): Json<AddMemberRequest>,
) -> Result<(StatusCode, Json<InviteMemberResponse>), StatusCode> {
    require_can_invite(&pool, team_id, auth.0).await?;

    let member_name = crate::routes::member_names::invite_member_name(&pool, team_id, auth.0, body.name.as_deref()).await?;

    let invitee_id: Uuid = if let Some(uid) = body.user_id {
        let exists = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .map_err(|e| { error!(error = %e, "Failed to verify user"); StatusCode::INTERNAL_SERVER_ERROR })?;
        if !exists { return Err(StatusCode::NOT_FOUND); }
        uid
    } else if let Some(email) = &body.email {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
            .bind(crate::email::normalize(email))
            .fetch_optional(&pool)
            .await
            .map_err(|e| { error!(error = %e, "Failed to find user by email"); StatusCode::INTERNAL_SERVER_ERROR })?
            .ok_or_else(|| { warn!("Invite target not found"); StatusCode::NOT_FOUND })?
    } else {
        return Err(StatusCode::BAD_REQUEST);
    };

    if invitee_id == auth.0 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let owner_id = team_owner(&pool, team_id).await?;
    ensure_seat_available(&pool, owner_id, Some(invitee_id)).await?;

    let roles = invited_roles(&pool, team_id, auth.0, body.role.as_deref(), body.role_ids.as_deref()).await?;

    // Already a member — no-op
    let already_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(invitee_id)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check existing membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if already_member {
        return Ok((StatusCode::OK, Json(InviteMemberResponse::status("already_member"))));
    }

    let (invitee_email, invitee_display_name) = sqlx::query_as::<_, (String, String)>(
        "SELECT email, handle FROM users WHERE id = $1",
    )
    .bind(invitee_id)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to fetch invitee"); StatusCode::INTERNAL_SERVER_ERROR })?;

    upsert_pending_invitation(&pool, PendingInvite {
        team_id,
        user_id: Some(invitee_id),
        email: &invitee_email,
        roles: &roles,
        invited_by: auth.0,
        member_name: member_name.as_deref(),
    })
    .await?;

    info!(team_id = %team_id, invitee_id = %invitee_id, role = %roles.name, "Pending invitation created for existing user");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.invited",
        Some("user"),
        Some(invitee_id.to_string()),
        Some(invitee_display_name),
        Some(roles.audit(member_name.as_deref())),
    ));
    // Notify the invitee so their client refreshes pending invitations
    notifier.notify_pending_invitations_changed(invitee_id);
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok((StatusCode::CREATED, Json(InviteMemberResponse::status("pending"))))
}

pub(crate) async fn request_team_rotation(
    conn: &mut sqlx::PgConnection,
    team_id: Uuid,
) -> Result<(), StatusCode> {
    let epoch: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(key_version), 1) FROM team_key_epochs WHERE team_id = $1",
    )
    .bind(team_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| { error!(error = %e, "Failed to read current epoch for rotation request"); StatusCode::INTERNAL_SERVER_ERROR })?;

    sqlx::query(
        "INSERT INTO team_rotation_requests (team_id, requested_at_epoch) VALUES ($1, $2) \
         ON CONFLICT (team_id, requested_at_epoch) DO NOTHING",
    )
    .bind(team_id)
    .bind(epoch)
    .execute(&mut *conn)
    .await
    .map_err(|e| { error!(error = %e, "Failed to record rotation request"); StatusCode::INTERNAL_SERVER_ERROR })?;

    Ok(())
}

pub(crate) async fn delete_subject_rule_entries(
    tx: &mut sqlx::PgConnection,
    team_id: Uuid,
    subject_type: &str,
    subject_id: Uuid,
) -> Result<(), StatusCode> {
    sqlx::query(
        "DELETE FROM team_rule_set_entries e USING team_rule_sets s \
         WHERE e.rule_set_id = s.id AND s.team_id = $1 AND e.subject_type = $2 AND e.subject_id = $3",
    )
    .bind(team_id)
    .bind(subject_type)
    .bind(subject_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| { error!(error = %e, subject_type, "Failed to remove subject rule entries"); StatusCode::INTERNAL_SERVER_ERROR })?;
    Ok(())
}

// ─── Remove member ────────────────────────────────────────────────────────────

pub async fn remove_member(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path((team_id, user_id)): axum::extract::Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    if auth.0 != user_id {
        let can_manage = crate::permissions::has_team_permission(
            &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_MEMBERS,
        )
        .await?;
        if !can_manage {
            warn!(team_id = %team_id, user_id = %auth.0, "Insufficient permission to remove members");
            return Err(StatusCode::FORBIDDEN);
        }
        if holds_owner_role(&pool, team_id, user_id).await? {
            require_covers(&pool, team_id, auth.0, Authority::OWNER).await?;
        }
    }

    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to begin remove_member transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if lock_billing_owner(&mut tx, team_id).await? == user_id {
        warn!(team_id = %team_id, "Billing owner cannot leave or be removed");
        return Err(StatusCode::FORBIDDEN);
    }

    let result = sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| { error!(error = %e, "Failed to remove team member"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    sqlx::query("DELETE FROM team_vault_keys WHERE team_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| { error!(error = %e, "Failed to remove team vault key"); StatusCode::INTERNAL_SERVER_ERROR })?;

    sqlx::query("DELETE FROM team_member_roles WHERE team_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| { error!(error = %e, "Failed to remove team member roles"); StatusCode::INTERNAL_SERVER_ERROR })?;

    delete_subject_rule_entries(&mut tx, team_id, "member", user_id).await?;

    request_team_rotation(&mut tx, team_id).await?;

    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit remove_member transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Best effort, after commit: the membership row is already gone, so a
    // failure here must not fail the request.
    if let Err(e) =
        crate::routes::terminal::revoke_grants_for_departed_members(&pool, &notifier, &[user_id]).await
    {
        error!(error = %e, team_id = %team_id, user_id = %user_id, "Failed to revoke session invitee grants");
    }

    let removed_display_name = sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&pool)
        .await
        .unwrap_or(None);

    info!(team_id = %team_id, removed_user_id = %user_id, "Member removed");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.removed",
        Some("user"),
        Some(user_id.to_string()),
        removed_display_name,
        None,
    ));
    notifier.notify_membership_changed(user_id, team_id, false);
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Rename team ──────────────────────────────────────────────────────────────

const MAX_TEAM_NAME_CHARS: usize = 100;

fn team_name(raw: &str) -> Result<&str, StatusCode> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > MAX_TEAM_NAME_CHARS {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(name)
}

#[derive(Deserialize)]
pub struct RenameTeamRequest {
    pub name: String,
}

pub(crate) async fn require_vault_manager(pool: &PgPool, team_id: Uuid, user: Uuid) -> Result<(), StatusCode> {
    let effective = crate::permissions::effective_permissions(pool, team_id, user).await?;
    if effective & (crate::permissions::PERM_MANAGE_VAULT | crate::permissions::PERM_ADMINISTRATOR) == 0 {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

pub async fn rename_team(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<RenameTeamRequest>,
) -> Result<StatusCode, StatusCode> {
    require_vault_manager(&pool, team_id, auth.0).await?;
    let name = team_name(&body.name)?;

    sqlx::query("UPDATE teams SET name = $2 WHERE id = $1")
        .bind(team_id)
        .bind(name)
        .execute(&pool)
        .await
        .map_err(|e| { error!(error = %e, team_id = %team_id, "Failed to rename team"); StatusCode::INTERNAL_SERVER_ERROR })?;

    info!(team_id = %team_id, renamed_by = %auth.0, "Team renamed");
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Delete team ──────────────────────────────────────────────────────────────

pub async fn delete_team(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    Path(team_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let is_owner = sqlx::query_scalar::<_, bool>(
        "SELECT owner_id = $2 FROM teams WHERE id = $1",
    )
    .bind(team_id)
    .bind(auth.0)
    .fetch_optional(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check team ownership"); StatusCode::INTERNAL_SERVER_ERROR })?
    .ok_or(StatusCode::NOT_FOUND)?;

    if !is_owner {
        warn!(team_id = %team_id, user_id = %auth.0, "Non-owner tried to delete team");
        return Err(StatusCode::FORBIDDEN);
    }

    let member_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM team_members WHERE team_id = $1")
            .bind(team_id)
            .fetch_all(&pool)
            .await
            .map_err(|e| {
                error!(error = %e, team_id = %team_id, "Failed to fetch team members before delete");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

    let requester_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM team_join_requests WHERE team_id = $1 AND status = 'pending'")
            .bind(team_id)
            .fetch_all(&pool)
            .await
            .map_err(|e| {
                error!(error = %e, team_id = %team_id, "Failed to fetch pending join requests before delete");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

    sqlx::query("DELETE FROM teams WHERE id = $1")
        .bind(team_id)
        .execute(&pool)
        .await
        .map_err(|e| { error!(error = %e, team_id = %team_id, "Failed to delete team"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if let Err(e) =
        crate::routes::terminal::revoke_grants_for_departed_members(&pool, &notifier, &member_ids).await
    {
        error!(error = %e, team_id = %team_id, "Failed to revoke session invitee grants");
    }

    info!(team_id = %team_id, deleted_by = %auth.0, "Team deleted by owner");
    for member_id in member_ids {
        notifier.notify_membership_changed(member_id, team_id, false);
    }
    for requester_id in requester_ids {
        notifier.notify_my_join_requests_changed(requester_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ─── Search users ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SearchUsersQuery {
    pub q: String,
}

/// The teammate pair test. Four copies exist; if you change the predicate,
/// change all four:
///   - This constant, spliced via `format!` into `search_users_inner` (below,
///     in this file) and into `shares_a_team` (routes::terminal), which share
///     its `$2`/`u.id` parameter shape.
///   - The `NOT EXISTS` in `revoke_grants_for_departed_members`
///     (routes::terminal) — inlined because it binds only `$1` and needs
///     `tsi.invited_by`/`tsi.user_id`, not `$2`/`u.id`.
///   - The `connection_name` redaction `CASE` in `listed_sessions`
///     (routes::terminal) — inlined because that query already uses `$2` for
///     `PERM_VIEW_TERMINAL_SESSIONS` (an int, not a uuid), so splicing this
///     constant's hardcoded `$2` in would silently bind the wrong value.
pub(crate) const TEAMMATE_PAIR_SQL: &str = "EXISTS (SELECT 1 FROM team_members a \
     JOIN team_members b ON a.team_id = b.team_id \
     WHERE a.user_id = $2 AND b.user_id = u.id)";

#[derive(Serialize, sqlx::FromRow)]
pub struct UserSearchResult {
    pub user_id: Uuid,
    /// ALIAS for pre-0.26 clients. Value is the handle. Delete in 0.27.
    pub display_name: String,
    pub handle: String,
    pub is_teammate: bool,
}

/// Resolution rules (D2): teammates fuzzy on email; anyone with a
/// *custom* handle fuzzy on that handle; everyone else on a full email address
/// or an exact handle. Email substring matching is gone — it was an enumeration
/// oracle, and rate-limiting it would only have slowed the harvest down.
pub(crate) async fn search_users_inner(
    pool: &PgPool,
    me: Uuid,
    q: &str,
) -> Result<Vec<UserSearchResult>, StatusCode> {
    if q.trim().chars().count() < 2 {
        return Ok(vec![]);
    }
    let q = q.trim().to_lowercase();
    let fuzzy = format!("%{q}%");
    let exact_email = if q.contains('@') && q.contains('.') { q.clone() } else { String::new() };
    // Handle matching runs on the normalized form so a typed "@alice" reaches
    // the partial and prefix branches too, not only the exact one.
    let exact_handle = crate::handles::normalize_handle(&q);
    let handle_fuzzy = format!("%{exact_handle}%");
    let prefix = format!("{exact_handle}%");

    let sql = format!(
        r#"
        SELECT u.id AS user_id, u.handle AS display_name, u.handle, {pair} AS is_teammate
        FROM users u
        WHERE u.id <> $2
          AND u.deleted_at IS NULL
          AND (
               ({pair} AND LOWER(u.email) LIKE $1)
            OR (u.handle_is_custom AND LOWER(u.handle) LIKE $6)
            OR LOWER(u.email) = $3
            OR LOWER(u.handle) = $4
          )
        ORDER BY is_teammate DESC,
                 CASE WHEN LOWER(u.handle) LIKE $5 THEN 0 ELSE 1 END,
                 u.handle
        LIMIT 8
        "#,
        pair = TEAMMATE_PAIR_SQL,
    );

    sqlx::query_as::<_, UserSearchResult>(&sql)
        .bind(&fuzzy)
        .bind(me)
        .bind(&exact_email)
        .bind(&exact_handle)
        .bind(&prefix)
        .bind(&handle_fuzzy)
        .fetch_all(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to search users");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

pub async fn search_users(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(limiter): axum::Extension<crate::rate_limit::SearchRateLimiter>,
    Query(params): Query<SearchUsersQuery>,
) -> Result<Json<Vec<UserSearchResult>>, StatusCode> {
    if !limiter.0.check(auth.0).await {
        warn!(user_id = %auth.0, "User search rate limit exceeded");
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(Json(search_users_inner(&pool, auth.0, &params.q).await?))
}

// ─── Update public key ────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct UpdatePublicKeyRequest {
    pub public_key: String,
}

pub async fn update_public_key(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    Json(body): Json<UpdatePublicKeyRequest>,
) -> Result<StatusCode, StatusCode> {
    sqlx::query("UPDATE users SET public_key = $1, updated_at = now() WHERE id = $2")
        .bind(&body.public_key)
        .bind(auth.0)
        .execute(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to update public key");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(StatusCode::NO_CONTENT)
}

// ─── List roles ───────────────────────────────────────────────────────────────

pub async fn list_roles(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
) -> Result<Json<Vec<TeamRole>>, StatusCode> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check team membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if !is_member {
        return Err(StatusCode::FORBIDDEN);
    }

    let roles = sqlx::query_as::<_, TeamRole>(
        "SELECT id, team_id, name, color, permissions, is_builtin, position, created_at
         FROM team_roles WHERE team_id = $1
         ORDER BY position ASC, created_at ASC",
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to list roles"); StatusCode::INTERNAL_SERVER_ERROR })?;

    Ok(Json(roles))
}

// ─── Create role ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub color: Option<String>,
    pub permissions: i64,
}

pub async fn create_role(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
    Json(body): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<TeamRole>), StatusCode> {
    crate::team_plan::require_granular(&pool, team_id, false).await?;

    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_ROLES,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    if body.name.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let permissions = body.permissions & crate::permissions::ALL_PERMISSIONS;
    let permissions = if crate::routes::client_version::client_supports_rule_sets(&headers) {
        permissions
    } else {
        permissions | crate::permissions::PERM_VIEW
    };
    require_covers(&pool, team_id, auth.0, Authority::role(permissions)).await?;

    let role = sqlx::query_as::<_, TeamRole>(
        r#"INSERT INTO team_roles (team_id, name, color, permissions, is_builtin, position)
           VALUES ($1, $2, $3, $4, FALSE, 10)
           RETURNING id, team_id, name, color, permissions, is_builtin, position, created_at"#,
    )
    .bind(team_id)
    .bind(body.name.trim())
    .bind(&body.color)
    .bind(permissions)
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to create role");
        if let sqlx::Error::Database(ref db_err) = e {
            if db_err.code().as_deref() == Some("23505") {
                return StatusCode::CONFLICT;
            }
        }
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    info!(team_id = %team_id, role_id = %role.id, name = %role.name, "Custom role created");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "role.created",
        Some("role"),
        Some(role.id.to_string()),
        Some(role.name.clone()),
        Some(json!({ "permissions": role.permissions })),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok((StatusCode::CREATED, Json(role)))
}

// ─── Update role ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct UpdateRoleBody {
    pub name: Option<String>,
    pub color: Option<String>,
    pub permissions: Option<i64>,
    pub position: Option<i32>,
}

pub async fn update_role(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    headers: axum::http::HeaderMap,
    axum::extract::Path((team_id, role_id)): axum::extract::Path<(Uuid, Uuid)>,
    Json(body): Json<UpdateRoleBody>,
) -> Result<StatusCode, StatusCode> {
    crate::team_plan::require_granular(&pool, team_id, false).await?;

    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_ROLES,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    let role_info = sqlx::query_as::<_, (bool, i64)>(
        "SELECT is_builtin, permissions FROM team_roles WHERE id = $1 AND team_id = $2",
    )
    .bind(role_id)
    .bind(team_id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to fetch role info"); StatusCode::INTERNAL_SERVER_ERROR })?
    .ok_or(StatusCode::NOT_FOUND)?;

    if role_info.0 {
        warn!(role_id = %role_id, "Cannot modify builtin role");
        return Err(StatusCode::FORBIDDEN);
    }

    if let Some(ref name) = body.name {
        if name.trim().is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let legacy = !crate::routes::client_version::client_supports_rule_sets(&headers);
    let permissions = body.permissions.map(|p| {
        let p = p & crate::permissions::ALL_PERMISSIONS;
        if legacy { crate::permissions::keep_era_bits(p, role_info.1) } else { p }
    });
    require_covers(&pool, team_id, auth.0, Authority::role(role_info.1 | permissions.unwrap_or(0))).await?;

    sqlx::query(
        r#"UPDATE team_roles
           SET name        = COALESCE($1, name),
               color       = CASE WHEN $2::text IS NOT NULL THEN $2 ELSE color END,
               permissions = COALESCE($3, permissions),
               position    = COALESCE($4, position)
           WHERE id = $5 AND team_id = $6"#,
    )
    .bind(body.name.as_deref().map(str::trim))
    .bind(&body.color)
    .bind(permissions)
    .bind(body.position)
    .bind(role_id)
    .bind(team_id)
    .execute(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to update role"); StatusCode::INTERNAL_SERVER_ERROR })?;

    info!(team_id = %team_id, role_id = %role_id, "Role updated");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "role.updated",
        Some("role"),
        Some(role_id.to_string()),
        body.name.clone(),
        body.permissions.map(|p| json!({ "permissions": p })),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Delete role ──────────────────────────────────────────────────────────────

pub async fn delete_role(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path((team_id, role_id)): axum::extract::Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_ROLES,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    let role = role_authority(&pool, team_id, role_id).await?;
    if role.is_builtin {
        warn!(role_id = %role_id, "Cannot delete builtin role");
        return Err(StatusCode::FORBIDDEN);
    }
    require_covers(&pool, team_id, auth.0, role.authority).await?;

    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to begin delete_role transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    delete_subject_rule_entries(&mut tx, team_id, "role", role_id).await?;

    // CASCADE on team_member_roles handles removal from members automatically
    let result = sqlx::query("DELETE FROM team_roles WHERE id = $1 AND team_id = $2")
        .bind(role_id)
        .bind(team_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| { error!(error = %e, "Failed to delete role"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit delete_role transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    info!(team_id = %team_id, role_id = %role_id, "Custom role deleted");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "role.deleted",
        Some("role"),
        Some(role_id.to_string()),
        None,
        None,
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── List member roles ────────────────────────────────────────────────────────

pub async fn list_member_roles(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Path((team_id, target_user_id)): axum::extract::Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<TeamRole>>, StatusCode> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if !is_member {
        return Err(StatusCode::FORBIDDEN);
    }

    let roles = sqlx::query_as::<_, TeamRole>(
        r#"SELECT tr.id, tr.team_id, tr.name, tr.color, tr.permissions, tr.is_builtin, tr.position, tr.created_at
           FROM team_member_roles tmr
           JOIN team_roles tr ON tr.id = tmr.role_id
           WHERE tmr.team_id = $1 AND tmr.user_id = $2
           ORDER BY tr.position ASC"#,
    )
    .bind(team_id)
    .bind(target_user_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to list member roles"); StatusCode::INTERNAL_SERVER_ERROR })?;

    Ok(Json(roles))
}

// ─── Assign role to member ────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AssignRoleRequest {
    pub role_id: Uuid,
}

pub async fn assign_member_role(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path((team_id, target_user_id)): axum::extract::Path<(Uuid, Uuid)>,
    Json(body): Json<AssignRoleRequest>,
) -> Result<StatusCode, StatusCode> {
    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_MEMBERS,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    // Verify target is a member
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(target_user_id)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check target membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if !is_member {
        return Err(StatusCode::NOT_FOUND);
    }

    require_may_assign_role(&pool, team_id, auth.0, body.role_id).await?;

    let target_display_name = sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
        .bind(target_user_id)
        .fetch_optional(&pool)
        .await
        .unwrap_or(None);

    sqlx::query(
        "INSERT INTO team_member_roles (team_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(team_id)
    .bind(target_user_id)
    .bind(body.role_id)
    .execute(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to assign role"); StatusCode::INTERNAL_SERVER_ERROR })?;

    info!(team_id = %team_id, target_user_id = %target_user_id, role_id = %body.role_id, "Role assigned to member");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.role_changed",
        Some("user"),
        Some(target_user_id.to_string()),
        target_display_name,
        Some(json!({ "role_id": body.role_id, "change": "assigned" })),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Remove role from member ──────────────────────────────────────────────────

pub async fn remove_member_role(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path((team_id, target_user_id, role_id)): axum::extract::Path<(Uuid, Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_MEMBERS,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    let role = role_authority(&pool, team_id, role_id).await?;
    require_covers(&pool, team_id, auth.0, role.authority).await?;

    let db = |e: sqlx::Error| {
        error!(error = %e, "Failed to remove member role");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    let mut tx = pool.begin().await.map_err(db)?;
    if role.authority.owner && lock_billing_owner(&mut tx, team_id).await? == target_user_id {
        warn!(team_id = %team_id, "Cannot remove owner role from the billing owner");
        return Err(StatusCode::FORBIDDEN);
    }

    let result = sqlx::query(
        "DELETE FROM team_member_roles WHERE team_id = $1 AND user_id = $2 AND role_id = $3",
    )
    .bind(team_id)
    .bind(target_user_id)
    .bind(role_id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    tx.commit().await.map_err(db)?;

    let target_display_name = sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
        .bind(target_user_id)
        .fetch_optional(&pool)
        .await
        .unwrap_or(None);

    info!(team_id = %team_id, target_user_id = %target_user_id, role_id = %role_id, "Role removed from member");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.role_changed",
        Some("user"),
        Some(target_user_id.to_string()),
        target_display_name,
        Some(json!({ "role_id": role_id, "change": "removed" })),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

// ─── Set per-member permission overrides ──────────────────────────────────────

#[derive(Deserialize)]
pub struct SetMemberPermissionsRequest {
    pub allow: i64,
    pub deny: i64,
}

fn validate_override_masks(allow: i64, deny: i64) -> Result<(), StatusCode> {
    let known = crate::permissions::ALL_PERMISSIONS;
    if allow < 0 || deny < 0 || (allow & !known) != 0 || (deny & !known) != 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    if (allow & deny) != 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[cfg(test)]
async fn put_member_overrides(
    pool: &PgPool,
    team: Uuid,
    actor: Uuid,
    target: Uuid,
    allow: i64,
    deny: i64,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, StatusCode> {
    set_member_permissions(
        State(pool.clone()),
        axum::Extension(AuthUser(actor)),
        axum::Extension(SyncNotifier::new()),
        headers,
        Path((team, target)),
        Json(SetMemberPermissionsRequest { allow, deny }),
    )
    .await
}

async fn override_masks<'e, E>(executor: E, team_id: Uuid, user_id: Uuid) -> Result<(i64, i64), StatusCode>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_as::<_, (i64, i64)>(
        "SELECT allow_mask, deny_mask FROM team_member_permission_overrides WHERE team_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(team_id)
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(|e| { error!(error = %e, "Failed to read member overrides"); StatusCode::INTERNAL_SERVER_ERROR })?
    .unwrap_or((0, 0)))
}

async fn role_position(pool: &PgPool, team_id: Uuid, user_id: Uuid, locked: bool) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar::<_, Option<i32>>(
        "SELECT MIN(tr.position) FROM team_member_roles tmr \
         JOIN team_roles tr ON tr.id = tmr.role_id \
         WHERE tmr.team_id = $1 AND tmr.user_id = $2 AND (tr.is_builtin OR NOT $3)",
    )
    .bind(team_id)
    .bind(user_id)
    .bind(locked)
    .fetch_one(pool)
    .await
}

async fn override_guardrails(
    pool: &PgPool,
    team_id: Uuid,
    actor_id: Uuid,
    target_user_id: Uuid,
    allow: i64,
) -> Result<(), StatusCode> {
    if actor_id == target_user_id {
        return Err(StatusCode::FORBIDDEN);
    }

    if holds_owner_role(pool, team_id, target_user_id).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let (previous_allow, _) = override_masks(pool, team_id, target_user_id).await?;

    let actor_effective = crate::permissions::effective_permissions(pool, team_id, actor_id).await?;
    // A target's authority can come entirely from an allow override, so the actor
    // must hold every bit they revoke, not only every bit they grant.
    let removing = previous_allow & !allow;
    if ((allow | removing) & !actor_effective) != 0 {
        return Err(StatusCode::FORBIDDEN);
    }

    let locked = crate::team_plan::team_locked(pool, team_id).await?;
    let actor_position = role_position(pool, team_id, actor_id, locked)
        .await
        .map_err(|e| { error!(error = %e, "Failed to read actor role position"); StatusCode::INTERNAL_SERVER_ERROR })?;
    let target_position = role_position(pool, team_id, target_user_id, locked)
        .await
        .map_err(|e| { error!(error = %e, "Failed to read target role position"); StatusCode::INTERNAL_SERVER_ERROR })?;

    // Position ascends as authority falls; owner is 0. `MIN()` over zero role rows is
    // NULL, so a roleless actor has no position and outranks nobody.
    match (actor_position, target_position) {
        (Some(actor_pos), Some(target_pos)) if actor_pos < target_pos => Ok(()),
        (Some(_), None) => Ok(()),
        _ => Err(StatusCode::FORBIDDEN),
    }
}

pub async fn set_member_permissions(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    headers: axum::http::HeaderMap,
    axum::extract::Path((team_id, target_user_id)): axum::extract::Path<(Uuid, Uuid)>,
    Json(body): Json<SetMemberPermissionsRequest>,
) -> Result<StatusCode, StatusCode> {
    let (allow, deny) = if crate::routes::client_version::client_supports_rule_sets(&headers) {
        (body.allow, body.deny)
    } else {
        let (pa, pd) = override_masks(&pool, team_id, target_user_id).await?;
        (crate::permissions::keep_era_bits(body.allow, pa), crate::permissions::keep_era_bits(body.deny, pd))
    };

    validate_override_masks(allow, deny)?;

    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_MEMBERS,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(target_user_id)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check target membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if !is_member {
        return Err(StatusCode::NOT_FOUND);
    }

    crate::team_plan::reconcile_team_plan(&pool, &notifier, team_id).await?;
    override_guardrails(&pool, team_id, auth.0, target_user_id, allow).await?;

    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to begin set_member_permissions transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let previous = override_masks(&mut *tx, team_id, target_user_id).await?;
    crate::team_plan::require_granular(&pool, team_id, crate::team_plan::narrows_masks(previous, (allow, deny))).await?;

    if allow == 0 && deny == 0 {
        sqlx::query("DELETE FROM team_member_permission_overrides WHERE team_id = $1 AND user_id = $2")
            .bind(team_id)
            .bind(target_user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| { error!(error = %e, "Failed to clear member overrides"); StatusCode::INTERNAL_SERVER_ERROR })?;
    } else {
        sqlx::query(
            "INSERT INTO team_member_permission_overrides \
                 (team_id, user_id, allow_mask, deny_mask, updated_at, updated_by) \
             VALUES ($1, $2, $3, $4, now(), $5) \
             ON CONFLICT (team_id, user_id) DO UPDATE \
             SET allow_mask = $3, deny_mask = $4, updated_at = now(), updated_by = $5",
        )
        .bind(team_id)
        .bind(target_user_id)
        .bind(allow)
        .bind(deny)
        .bind(auth.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| { error!(error = %e, "Failed to write member overrides"); StatusCode::INTERNAL_SERVER_ERROR })?;
    }

    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit set_member_permissions transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    crate::vault_key_exposure::queue_exposed_key_rotations(&pool, &notifier, Some(team_id)).await;

    let target_display_name = sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
        .bind(target_user_id)
        .fetch_optional(&pool)
        .await
        .unwrap_or(None);

    info!(team_id = %team_id, target_user_id = %target_user_id, allow, deny, "Member permission overrides set");
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.permissions_changed",
        Some("user"),
        Some(target_user_id.to_string()),
        target_display_name,
        Some(json!({
            "previous_allow": previous.0,
            "previous_deny": previous.1,
            "allow": allow,
            "deny": deny,
        })),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) struct PendingInvite<'a> {
    pub team_id: Uuid,
    pub user_id: Option<Uuid>,
    pub email: &'a str,
    pub roles: &'a InvitedRoles,
    pub invited_by: Uuid,
    pub member_name: Option<&'a str>,
}

const MAX_INVITED_ROLES: usize = 32;

async fn require_may_assign_role(pool: &PgPool, team_id: Uuid, actor: Uuid, role_id: Uuid) -> Result<(), StatusCode> {
    let role = role_authority(pool, team_id, role_id).await?;
    crate::team_plan::require_granular(pool, team_id, role.is_builtin).await?;
    require_covers(pool, team_id, actor, role.authority).await
}

/// `ids` empty means an older client named one builtin role; `name` is what invitees see either way.
pub(crate) struct InvitedRoles {
    pub name: String,
    pub ids: Vec<Uuid>,
}

impl InvitedRoles {
    fn audit(&self, member_name: Option<&str>) -> serde_json::Value {
        json!({ "role": self.name, "role_ids": self.ids, "status": "pending", "name": member_name })
    }
}

async fn require_can_invite(pool: &PgPool, team_id: Uuid, actor: Uuid) -> Result<(), StatusCode> {
    if crate::permissions::has_team_permission(pool, team_id, actor, crate::permissions::PERM_INVITE_MEMBERS).await? {
        return Ok(());
    }
    warn!(team_id = %team_id, user_id = %actor, "Insufficient permission to invite members");
    Err(StatusCode::FORBIDDEN)
}

/// The send-time checks, run again at acceptance against whoever sent the invitation.
/// Roles deleted since are left out, as `admit_member` skips them.
pub(crate) async fn require_inviter_still_entitled(
    pool: &PgPool,
    team_id: Uuid,
    inviter: Uuid,
    role: &str,
    role_ids: &[Uuid],
) -> Result<(), StatusCode> {
    require_can_invite(pool, team_id, inviter).await?;
    let live = sqlx::query_scalar::<_, Uuid>("SELECT id FROM team_roles WHERE team_id = $1 AND id = ANY($2)")
        .bind(team_id)
        .bind(role_ids)
        .fetch_all(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to read invited roles");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    invited_roles(pool, team_id, inviter, Some(role), Some(&live)).await.map(drop)
}

async fn invited_roles(
    pool: &PgPool,
    team_id: Uuid,
    actor: Uuid,
    role: Option<&str>,
    role_ids: Option<&[Uuid]>,
) -> Result<InvitedRoles, StatusCode> {
    let mut ids = role_ids.unwrap_or_default().to_vec();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        let name = role.unwrap_or("member").to_string();
        require_may_confer_builtin(pool, team_id, actor, &name).await?;
        return Ok(InvitedRoles { name, ids });
    }
    if ids.len() > MAX_INVITED_ROLES {
        return Err(StatusCode::BAD_REQUEST);
    }
    for &id in &ids {
        require_may_assign_role(pool, team_id, actor, id).await.map_err(|status| match status {
            StatusCode::NOT_FOUND => StatusCode::BAD_REQUEST,
            other => other,
        })?;
    }
    let name = sqlx::query_scalar::<_, String>("SELECT name FROM team_roles WHERE team_id = $1 AND id = ANY($2) ORDER BY position, name LIMIT 1")
        .bind(team_id)
        .bind(&ids)
        .fetch_one(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to name invited roles");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(InvitedRoles { name, ids })
}

// A name survives a re-send only while the invite is still pending; an accepted row must not revive it.
pub(crate) async fn upsert_pending_invitation(pool: &PgPool, invite: PendingInvite<'_>) -> Result<String, StatusCode> {
    sqlx::query_scalar(
        "INSERT INTO pending_invitations (team_id, user_id, email, role, invited_by, member_name, role_ids)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (team_id, email) DO UPDATE
           SET user_id = COALESCE(EXCLUDED.user_id, pending_invitations.user_id),
               role = EXCLUDED.role,
               role_ids = EXCLUDED.role_ids,
               invited_by = EXCLUDED.invited_by,
               member_name = CASE WHEN pending_invitations.accepted_at IS NULL
                                  THEN COALESCE(EXCLUDED.member_name, pending_invitations.member_name)
                                  ELSE EXCLUDED.member_name END,
               expires_at = now() + INTERVAL '7 days',
               accepted_at = NULL
         RETURNING token",
    )
    .bind(invite.team_id)
    .bind(invite.user_id)
    .bind(invite.email)
    .bind(&invite.roles.name)
    .bind(invite.invited_by)
    .bind(invite.member_name)
    .bind(&invite.roles.ids)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to upsert pending invitation");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

// ─── Invite member (email-based) ──────────────────────────────────────────────

#[derive(Deserialize)]
pub struct InviteMemberRequest {
    pub email: String,
    pub role: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub role_ids: Option<Vec<Uuid>>,
}

#[derive(Serialize)]
pub struct InviteMemberResponse {
    pub status: String,
    /// Set only when the invite depends on an email reaching someone with no account yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_sent: Option<bool>,
}

impl InviteMemberResponse {
    fn status(status: &str) -> Self {
        Self { status: status.to_string(), email_sent: None }
    }
}

pub async fn invite_member(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
    Json(body): Json<InviteMemberRequest>,
) -> Result<Json<InviteMemberResponse>, StatusCode> {
    require_can_invite(&pool, team_id, auth.0).await?;

    let member_name = crate::routes::member_names::invite_member_name(&pool, team_id, auth.0, body.name.as_deref()).await?;

    let email = crate::email::normalize(&body.email);
    if email.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let roles = invited_roles(&pool, team_id, auth.0, body.role.as_deref(), body.role_ids.as_deref()).await?;

    let owner_id = team_owner(&pool, team_id).await?;

    let existing_user = sqlx::query_as::<_, (Uuid,)>("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to look up user by email"); StatusCode::INTERNAL_SERVER_ERROR })?;

    ensure_seat_available(&pool, owner_id, existing_user.map(|(id,)| id)).await?;

    if let Some((user_id,)) = existing_user {
        if user_id == auth.0 {
            return Err(StatusCode::BAD_REQUEST);
        }

        let already_member = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
        )
        .bind(team_id)
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to check existing membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

        if already_member {
            return Ok(Json(InviteMemberResponse::status("already_member")));
        }

        upsert_pending_invitation(&pool, PendingInvite {
            team_id,
            user_id: Some(user_id),
            email: &email,
            roles: &roles,
            invited_by: auth.0,
            member_name: member_name.as_deref(),
        })
        .await?;

        info!(team_id = %team_id, user_id = %user_id, role = %roles.name, "Pending invitation created for existing user via invite endpoint");
        let invite_display_name = sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&pool)
            .await
            .unwrap_or(None);
        tokio::spawn(write_audit_event(
            pool.clone(),
            team_id,
            auth.0,
            "member.invited",
            Some("user"),
            Some(user_id.to_string()),
            invite_display_name,
            Some(roles.audit(member_name.as_deref())),
        ));
        notifier.notify_pending_invitations_changed(user_id);
        notify_team_members_changed(&pool, &notifier, team_id).await;
        return Ok(Json(InviteMemberResponse::status("invited")));
    }

    // User doesn't exist — create pending invitation and send email
    let inviter_email = sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id = $1")
        .bind(auth.0)
        .fetch_one(&pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to fetch inviter email"); StatusCode::INTERNAL_SERVER_ERROR })?;

    let team_name = sqlx::query_scalar::<_, String>("SELECT name FROM teams WHERE id = $1")
        .bind(team_id)
        .fetch_one(&pool)
        .await
        .map_err(|e| { error!(error = %e, "Failed to fetch team name"); StatusCode::INTERNAL_SERVER_ERROR })?;

    let token = upsert_pending_invitation(&pool, PendingInvite {
        team_id,
        user_id: None,
        email: &email,
        roles: &roles,
        invited_by: auth.0,
        member_name: member_name.as_deref(),
    })
    .await?;

    let email_sent = crate::email::delivery_configured()
        && match crate::email::send_team_invitation(&email, &team_name, &inviter_email, &token).await {
            Ok(()) => true,
            Err(e) => {
                error!(error = %e, "Failed to send invitation email");
                false
            }
        };

    info!(team_id = %team_id, email = %email, "Pending invitation created");
    let invite_display_name = email.split('@').next().unwrap_or(&email).to_string();
    tokio::spawn(write_audit_event(
        pool.clone(),
        team_id,
        auth.0,
        "member.invited",
        Some("user"),
        None,
        Some(invite_display_name),
        Some(roles.audit(member_name.as_deref())),
    ));
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(Json(InviteMemberResponse { status: "invited".to_string(), email_sent: Some(email_sent) }))
}

// ─── List pending invitations ─────────────────────────────────────────────────

#[derive(Serialize)]
pub struct PendingInvitation {
    pub id: Uuid,
    /// NOT an alias — the deliberate exception. Populated by
    /// `COALESCE(invitee.handle, pi.email)`: an invitee with no account yet has
    /// no handle, so the server has nothing else to send here.
    pub display_name: String,
    pub role: String,
    /// Empty for an invite from an older client, which carries only `role`.
    pub role_ids: Vec<Uuid>,
    pub invited_by_display_name: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub member_name: Option<String>,
    /// "pending" or "expired", derived here rather than on the client: the
    /// client's clock is not the one the accept path checks against.
    pub status: String,
}

pub async fn list_pending_invitations(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::extract::Path(team_id): axum::extract::Path<Uuid>,
) -> Result<Json<Vec<PendingInvitation>>, StatusCode> {
    let is_member = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2)",
    )
    .bind(team_id)
    .bind(auth.0)
    .fetch_one(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to check membership"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if !is_member {
        return Err(StatusCode::FORBIDDEN);
    }

    let rows = sqlx::query_as::<_, (Uuid, String, String, Option<String>, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>, Option<String>, Vec<Uuid>)>(
        r#"SELECT pi.id, COALESCE(invitee.handle, pi.email), pi.role, inv.handle, pi.created_at, pi.expires_at, pi.member_name, pi.role_ids
           FROM pending_invitations pi
           LEFT JOIN users inv ON inv.id = pi.invited_by
           LEFT JOIN users invitee ON invitee.id = pi.user_id
           WHERE pi.team_id = $1
             AND pi.accepted_at IS NULL
           ORDER BY pi.created_at DESC"#,
    )
    .bind(team_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to list pending invitations"); StatusCode::INTERNAL_SERVER_ERROR })?;

    // Expired invitations stay in this list. Filtering them out left the admin
    // unable to tell an invitation never sent from one that quietly lapsed;
    // the accept path in invitations.rs still rejects them on its own.
    let now = chrono::Utc::now();
    Ok(Json(
        rows.into_iter()
            .map(|(id, display_name, role, invited_by_display_name, created_at, expires_at, member_name, role_ids)| PendingInvitation {
                id, display_name, role, invited_by_display_name, created_at, expires_at, member_name, role_ids,
                status: if expires_at > now { "pending" } else { "expired" }.to_string(),
            })
            .collect(),
    ))
}

// ─── Revoke pending invitation ────────────────────────────────────────────────

pub async fn revoke_pending_invitation(
    State(pool): State<PgPool>,
    axum::Extension(auth): axum::Extension<AuthUser>,
    axum::Extension(notifier): axum::Extension<SyncNotifier>,
    axum::extract::Path((team_id, invitation_id)): axum::extract::Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    let can_manage = crate::permissions::has_team_permission(
        &pool, team_id, auth.0, crate::permissions::PERM_MANAGE_MEMBERS,
    )
    .await?;
    if !can_manage {
        return Err(StatusCode::FORBIDDEN);
    }

    let result = sqlx::query(
        "DELETE FROM pending_invitations WHERE id = $1 AND team_id = $2",
    )
    .bind(invitation_id)
    .bind(team_id)
    .execute(&pool)
    .await
    .map_err(|e| { error!(error = %e, "Failed to revoke invitation"); StatusCode::INTERNAL_SERVER_ERROR })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    info!(team_id = %team_id, invitation_id = %invitation_id, "Pending invitation revoked");
    notify_team_members_changed(&pool, &notifier, team_id).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod authz_tests {
    //! Handler-level enforcement locks: each test seeds a member WITHOUT the
    //! required permission bit and asserts the handler rejects with FORBIDDEN,
    //! plus a positive case with the bit granted. Requires TEST_DATABASE_URL.
    use super::*;
    use crate::auth::AuthUser;
    use crate::permissions::{
        PERM_INVITE_MEMBERS, PERM_MANAGE_MEMBERS, PERM_MANAGE_ROLES, PERM_VIEW_SECRETS,
    };
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        add_member as add_team_member, env_lock, inviter_with, member_with_role, seed_role, seed_team,
        seed_team_with_roles, seed_user, set_user_billing_status, set_user_seats, set_user_tier, set_user_trial,
        unique_handle, BillingMode, EnvLockGuard,
    };
    use axum::extract::{Path, State};
    use axum::{Extension, Json};

    /// Insert a bare `terminal_sessions` row — the invitee-revoke tests only
    /// need it to satisfy `terminal_session_invitees`'s FK, not a full session.
    async fn seed_direct_session(pool: &PgPool, host: Uuid) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO terminal_sessions (host_user_id, connection_name, visibility) \
             VALUES ($1, 'web-prod', 'direct') RETURNING id",
        )
        .bind(host)
        .fetch_one(pool)
        .await
        .expect("insert session")
    }

    async fn seed_invitee_grant(pool: &PgPool, session_id: Uuid, user_id: Uuid, invited_by: Uuid) {
        sqlx::query(
            "INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) \
             VALUES ($1, $2, $3)",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(invited_by)
        .execute(pool)
        .await
        .expect("insert invitee grant");
    }

    /// WebSocket admission for the live session, computed the way the socket handler computes it.
    async fn admits_over_ws(pool: &PgPool, session_id: Uuid, host: Uuid, user: Uuid) -> bool {
        crate::routes::terminal::is_authorized_participant(pool, session_id, user, host, "direct", &[], &[], None).await
    }

    /// Seeds a live session plus a real grant through `grant_invitee`.
    async fn seed_live_session_with_grant(pool: &PgPool, host: Uuid, invitee: Uuid) -> Uuid {
        let session_id = seed_direct_session(pool, host).await;
        crate::routes::terminal::grant_invitee(
            pool,
            &SyncNotifier::new(),
            &crate::test_support::default_knock_limiter(),
            session_id,
            host,
            invitee,
            "wrapped",
        )
        .await
        .expect("grant");
        session_id
    }

    async fn key_count(pool: &PgPool, session_id: Uuid, user_id: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn grant_count(pool: &PgPool, session_id: Uuid, user_id: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn create_team_rejects_empty_and_overlong_names() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        for name in [String::new(), "   ".to_string(), "x".repeat(MAX_TEAM_NAME_CHARS + 1)] {
            let res = create_team(
                State(pool.clone()),
                Extension(AuthUser(owner)),
                Json(CreateTeamRequest { name }),
            )
            .await;
            assert_eq!(res.err(), Some(StatusCode::BAD_REQUEST));
        }
    }

    #[tokio::test]
    async fn create_team_returns_the_row_list_teams_would() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;

        let (status, Json(created)) = create_team(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Json(CreateTeamRequest { name: "Ops".into() }),
        )
        .await
        .expect("create team");

        assert_eq!(status, StatusCode::CREATED);
        let Json(listed) = list_teams(State(pool.clone()), Extension(AuthUser(owner)))
            .await
            .expect("list teams");
        let listed = listed.into_iter().find(|t| t.id == created.id).expect("created team listed");
        assert_eq!(created.owner_tier, "business");
        assert_eq!(created.role_ids.len(), 1);
        assert_eq!(serde_json::to_value(&created).unwrap(), serde_json::to_value(&listed).unwrap());
    }

    #[tokio::test]
    async fn list_teams_reports_a_lapsed_business_trial_as_free() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        sqlx::query("UPDATE users SET trial_ends_at = now() - interval '1 day' WHERE id = $1")
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        let team = seed_team_with_roles(&pool, owner).await;

        let Json(listed) = list_teams(State(pool.clone()), Extension(AuthUser(owner))).await.unwrap();
        assert_eq!(listed.iter().find(|t| t.id == team).unwrap().owner_tier, "free");
    }

    #[tokio::test]
    async fn list_teams_reports_owner_seats() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let capped = seed_user(&pool).await;
        set_user_tier(&pool, capped, "teams").await;
        set_user_seats(&pool, capped, 5).await;
        let capped_team = seed_team_with_roles(&pool, capped).await;
        let unlimited = seed_user(&pool).await;
        set_user_tier(&pool, unlimited, "business").await;
        sqlx::query("UPDATE users SET seat_count = NULL WHERE id = $1").bind(unlimited).execute(&pool).await.unwrap();
        let unlimited_team = seed_team_with_roles(&pool, unlimited).await;
        let other_unlimited_team = seed_team_with_roles(&pool, unlimited).await;

        let member = seed_user(&pool).await;
        let colleague = seed_user(&pool).await;
        add_team_member(&pool, capped_team, member).await;
        add_team_member(&pool, unlimited_team, member).await;
        add_team_member(&pool, other_unlimited_team, colleague).await;

        let Json(listed) = list_teams(State(pool.clone()), Extension(AuthUser(member))).await.unwrap();
        let seats_of = |team: Uuid| listed.iter().find(|t| t.id == team).unwrap().owner_seats;
        assert_eq!(seats_of(capped_team), OwnerSeats { used: 2, total: Some(5) });
        assert_eq!(seats_of(unlimited_team), OwnerSeats { used: 3, total: None });

        let body = serde_json::to_value(&listed).unwrap();
        let team = body.as_array().unwrap().iter().find(|t| t["id"] == json!(unlimited_team)).unwrap();
        assert_eq!(team["owner_seats"], json!({ "used": 3, "total": null }));
    }

    #[tokio::test]
    async fn list_teams_reports_business_when_self_hosted() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 5).await;
        let team = seed_team_with_roles(&pool, owner).await;

        let Json(listed) = list_teams(State(pool.clone()), Extension(AuthUser(owner))).await.unwrap();
        assert_eq!(listed.iter().find(|t| t.id == team).unwrap().owner_tier, "business");
        assert_eq!(listed.iter().find(|t| t.id == team).unwrap().owner_seats, OwnerSeats { used: 1, total: None });
    }

    async fn rename(pool: &PgPool, team: Uuid, user: Uuid, name: &str) -> Result<StatusCode, StatusCode> {
        rename_team(
            State(pool.clone()),
            Extension(AuthUser(user)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(RenameTeamRequest { name: name.into() }),
        )
        .await
    }

    async fn team_name(pool: &PgPool, team: Uuid) -> String {
        sqlx::query_scalar("SELECT name FROM teams WHERE id = $1").bind(team).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn rename_team_by_the_owner_is_what_every_member_lists() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;

        assert_eq!(rename(&pool, team, owner, "  Ops  ").await, Ok(StatusCode::NO_CONTENT));

        assert_eq!(team_name(&pool, team).await, "Ops");
    }

    #[tokio::test]
    async fn rename_team_needs_manage_vault() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let member = member_with_role(&pool, team, PERM_MANAGE_MEMBERS).await;
        let manager = member_with_role(&pool, team, crate::permissions::PERM_MANAGE_VAULT).await;
        let outsider = seed_user(&pool).await;

        assert_eq!(rename(&pool, team, member, "Nope").await, Err(StatusCode::FORBIDDEN));
        assert_eq!(rename(&pool, team, outsider, "Nope").await, Err(StatusCode::FORBIDDEN));
        assert_eq!(rename(&pool, team, manager, "Infra").await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(team_name(&pool, team).await, "Infra");
    }

    #[tokio::test]
    async fn rename_team_rejects_a_blank_or_overlong_name() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let before = team_name(&pool, team).await;

        assert_eq!(rename(&pool, team, owner, "   ").await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(rename(&pool, team, owner, &"x".repeat(101)).await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(team_name(&pool, team).await, before);
    }

    #[tokio::test]
    async fn add_member_forbidden_without_invite_permission() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        // Caller is a member but has only VIEW_SECRETS, not INVITE_MEMBERS.
        let caller = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        // `InviteMemberResponse` (the Ok payload) has no `Debug` impl, so
        // `unwrap_err()` doesn't typecheck here — match instead.
        match res {
            Err(status) => assert_eq!(status, axum::http::StatusCode::FORBIDDEN),
            Ok(_) => panic!("expected FORBIDDEN, got Ok"),
        }
    }

    #[tokio::test]
    async fn add_member_allowed_with_invite_permission() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = inviter_with(&pool, team, PERM_INVITE_MEMBERS).await;
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    #[tokio::test]
    async fn list_members_returns_each_members_own_handle() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = seed_user(&pool).await;
        let other = seed_user(&pool).await;
        add_team_member(&pool, team, caller).await;
        add_team_member(&pool, team, other).await;

        let caller_handle: String = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1")
            .bind(caller)
            .fetch_one(&pool)
            .await
            .unwrap();
        let other_handle: String = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1")
            .bind(other)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_ne!(caller_handle, other_handle);

        let members = list_members(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Path(team),
        )
        .await
        .expect("list members")
        .0;

        let handle_of = |id: Uuid| {
            members
                .iter()
                .find(|m| m.member.user_id == id)
                .expect("member present")
                .member
                .handle
                .clone()
        };
        assert_eq!(handle_of(caller), caller_handle);
        assert_eq!(handle_of(other), other_handle);
    }

    #[tokio::test]
    async fn a_roster_row_carries_the_handle_in_both_fields() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        add_team_member(&pool, team, owner).await;

        let handle = unique_handle("merry-quartz");
        sqlx::query("UPDATE users SET handle = $1 WHERE id = $2")
            .bind(&handle)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();

        let members = list_members(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Path(team),
        )
        .await
        .expect("list members")
        .0;

        let me = members.iter().find(|m| m.member.user_id == owner).unwrap();
        assert_eq!(me.member.handle, handle);
        // ALIAS for pre-0.26 clients.
        assert_eq!(me.member.display_name, handle);
    }

    #[tokio::test]
    async fn members_are_online_only_while_they_have_a_stream() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        add_team_member(&pool, team, owner).await;
        let mate = seed_user(&pool).await;
        add_team_member(&pool, team, mate).await;
        crate::presence::online_now(&pool, mate).await;

        let members = list_members(State(pool.clone()), Extension(AuthUser(owner)), Path(team)).await.unwrap().0;
        let online = |id: Uuid| members.iter().find(|m| m.member.user_id == id).unwrap().is_online;
        assert!(online(mate));
        assert!(!online(owner));
    }

    #[tokio::test]
    async fn a_pending_invitation_to_an_unregistered_email_still_shows_the_email() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        add_team_member(&pool, team, owner).await;

        sqlx::query(
            "INSERT INTO pending_invitations (team_id, email, role, invited_by, expires_at)
             VALUES ($1, $2, 'member', $3, now() + interval '7 days')",
        )
        .bind(team)
        .bind("nobody@example.com")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();

        let pending = list_pending_invitations(State(pool.clone()), Extension(AuthUser(owner)), Path(team))
            .await
            .expect("list pending invitations")
            .0;

        // No account means no handle, so the admin sees the address they typed.
        // This is what keeps a handle-only roster mappable back to a person.
        assert_eq!(pending[0].display_name, "nobody@example.com");
    }

    #[tokio::test]
    async fn list_pending_invitations_includes_expired_ones() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        add_team_member(&pool, team, owner).await;

        sqlx::query(
            "INSERT INTO pending_invitations (team_id, email, role, invited_by, expires_at)
             VALUES ($1, 'ana@example.com', 'member', $2, now() + interval '3 days'),
                    ($1, 'bo@example.com',  'member', $2, now() - interval '1 day')",
        )
        .bind(team)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();

        let pending = list_pending_invitations(State(pool.clone()), Extension(AuthUser(owner)), Path(team))
            .await
            .expect("list pending invitations")
            .0;

        // An invitation nobody accepted used to vanish from this list, so the
        // admin could not tell "never sent" from "sent and quietly expired".
        assert_eq!(pending.len(), 2);
        let ana = pending.iter().find(|p| p.display_name == "ana@example.com").unwrap();
        let bo = pending.iter().find(|p| p.display_name == "bo@example.com").unwrap();
        assert_eq!(ana.status, "pending");
        assert_eq!(bo.status, "expired");
    }

    #[tokio::test]
    async fn remove_member_forbidden_without_manage_permission() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;
        let victim = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path((team, victim)),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn remove_member_allows_self_removal_without_permission() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        // Caller has NO management perm but removes themselves — allowed.
        let caller = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path((team, caller)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
    }

    #[tokio::test]
    async fn remove_member_leaves_a_rotation_request_at_the_current_epoch() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let victim = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Extension(SyncNotifier::new()),
            Path((team, victim)),
        )
        .await;

        assert!(res.is_ok(), "remove_member failed: {:?}", res.err());
        let requested_epoch: i32 = sqlx::query_scalar(
            "SELECT requested_at_epoch FROM team_rotation_requests WHERE team_id = $1",
        )
        .bind(team)
        .fetch_one(&pool)
        .await
        .expect("remove_member must record a rotation request");
        assert_eq!(requested_epoch, 1, "team never rotated before, so the current epoch defaults to 1");
    }

    #[tokio::test]
    async fn remove_member_deletes_their_role_rows_so_re_invite_cannot_restore_them() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let victim = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Extension(SyncNotifier::new()),
            Path((team, victim)),
        )
        .await;
        assert!(res.is_ok(), "remove_member failed: {:?}", res.err());

        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM team_member_roles WHERE team_id = $1 AND user_id = $2",
        )
        .bind(team)
        .bind(victim)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(remaining, 0, "role rows must not survive removal, or re-invite restores them");
    }

    #[tokio::test]
    async fn removing_a_member_revokes_grants_from_a_host_they_no_longer_share_a_team_with() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_team_member(&pool, team, host).await;
        add_team_member(&pool, team, mate).await;
        let session_id = seed_direct_session(&pool, host).await;
        seed_invitee_grant(&pool, session_id, mate, host).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(mate)),
            Extension(SyncNotifier::new()),
            Path((team, mate)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
        assert_eq!(
            grant_count(&pool, session_id, mate).await,
            0,
            "leaving the only shared team must revoke the grant"
        );
    }

    #[tokio::test]
    async fn removing_a_member_from_one_of_two_shared_teams_leaves_the_grant_intact() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team_a = seed_team(&pool, host).await;
        let team_b = seed_team(&pool, host).await;
        add_team_member(&pool, team_a, host).await;
        add_team_member(&pool, team_a, mate).await;
        add_team_member(&pool, team_b, host).await;
        add_team_member(&pool, team_b, mate).await;
        let session_id = seed_direct_session(&pool, host).await;
        seed_invitee_grant(&pool, session_id, mate, host).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(mate)),
            Extension(SyncNotifier::new()),
            Path((team_a, mate)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
        assert_eq!(
            grant_count(&pool, session_id, mate).await,
            1,
            "host and invitee still share team_b, so the grant must survive"
        );
    }

    #[tokio::test]
    async fn removing_a_member_does_not_touch_an_unrelated_users_grant() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let stranger = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_team_member(&pool, team, host).await;
        add_team_member(&pool, team, mate).await;
        add_team_member(&pool, team, stranger).await;
        let session_id = seed_direct_session(&pool, host).await;
        seed_invitee_grant(&pool, session_id, mate, host).await;
        seed_invitee_grant(&pool, session_id, stranger, host).await;

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(mate)),
            Extension(SyncNotifier::new()),
            Path((team, mate)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
        assert_eq!(
            grant_count(&pool, session_id, stranger).await,
            1,
            "removing mate must not touch a grant belonging to a different invitee"
        );
    }

    #[tokio::test]
    async fn removing_a_member_closes_ws_admission_and_deletes_their_wrapped_key() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_team_member(&pool, team, host).await;
        add_team_member(&pool, team, mate).await;
        let session_id = seed_live_session_with_grant(&pool, host, mate).await;
        assert!(admits_over_ws(&pool, session_id, host, mate).await);

        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(mate)),
            Extension(SyncNotifier::new()),
            Path((team, mate)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
        assert!(
            !admits_over_ws(&pool, session_id, host, mate).await,
            "a removed teammate must no longer be admitted to the still-live session"
        );
        assert_eq!(
            key_count(&pool, session_id, mate).await,
            0,
            "the wrapped key GET .../key serves must go with the grant"
        );
    }

    #[tokio::test]
    async fn removing_the_inviter_revokes_the_grants_they_issued() {
        let pool = test_pool_or_skip!();
        // Owned by a third party: the owner cannot be removed from their team.
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        add_team_member(&pool, team, host).await;
        add_team_member(&pool, team, guest).await;
        let session_id = seed_live_session_with_grant(&pool, host, guest).await;

        // The *inviter* leaves the only team they share with their guest —
        // `grant_invitee` would now refuse the invite, so the grant must go too.
        let res = remove_member(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(SyncNotifier::new()),
            Path((team, host)),
        )
        .await;

        assert!(res.is_ok(), "self-removal should succeed, got {:?}", res.err());
        assert_eq!(
            grant_count(&pool, session_id, guest).await,
            0,
            "a grant dies when its inviter stops being a teammate, not only its holder"
        );
        assert!(
            !admits_over_ws(&pool, session_id, host, guest).await,
            "the guest must lose admission to the session too"
        );
    }

    async fn member_below_owner(pool: &PgPool, team: Uuid, perms: i64) -> Uuid {
        let user = member_with_role(pool, team, perms).await;
        sqlx::query(
            "UPDATE team_roles SET position = 100 WHERE id IN \
             (SELECT role_id FROM team_member_roles WHERE team_id = $1 AND user_id = $2)",
        )
        .bind(team)
        .bind(user)
        .execute(pool)
        .await
        .expect("lower role position");
        user
    }

    #[tokio::test]
    async fn a_teams_team_can_clear_overrides_but_not_add_them() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = member_below_owner(&pool, team, PERM_VIEW_SECRETS).await;
        crate::test_support::set_member_overrides(&pool, team, target, 0, PERM_VIEW_SECRETS).await;

        assert_eq!(put_member_overrides(&pool, team, owner, target, PERM_VIEW_SECRETS, 0, crate::test_support::rule_set_client_headers()).await, Err(StatusCode::PAYMENT_REQUIRED));
        assert_eq!(put_member_overrides(&pool, team, owner, target, 0, 0, crate::test_support::rule_set_client_headers()).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn a_business_team_can_add_overrides() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = member_below_owner(&pool, team, PERM_VIEW_SECRETS).await;

        assert_eq!(put_member_overrides(&pool, team, owner, target, 0, PERM_VIEW_SECRETS, crate::test_support::rule_set_client_headers()).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn a_stale_resubmit_after_a_concurrent_clear_is_refused() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = member_below_owner(&pool, team, PERM_VIEW_SECRETS).await;
        crate::test_support::set_member_overrides(&pool, team, target, 0, PERM_VIEW_SECRETS).await;

        assert_eq!(put_member_overrides(&pool, team, owner, target, 0, 0, crate::test_support::rule_set_client_headers()).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(put_member_overrides(&pool, team, owner, target, 0, PERM_VIEW_SECRETS, crate::test_support::rule_set_client_headers()).await, Err(StatusCode::PAYMENT_REQUIRED));
    }

    async fn rotations_after_removing_an_allow(pool: &PgPool, tier: &str) -> i64 {
        let owner = seed_user(pool).await;
        set_user_tier(pool, owner, tier).await;
        let team = seed_team_with_roles(pool, owner).await;
        sqlx::query("UPDATE teams SET granular_locked = $2 WHERE id = $1")
            .bind(team)
            .bind(tier != "business")
            .execute(pool)
            .await
            .unwrap();
        let member = seed_user(pool).await;
        crate::test_support::add_member(pool, team, member).await;
        crate::test_support::set_member_overrides(pool, team, member, crate::permissions::PERM_VIEW | crate::permissions::PERM_CONNECT, 0).await;
        crate::test_support::seed_vault_key(pool, team, member, owner, 1, true).await;
        assert_eq!(put_member_overrides(pool, team, owner, member, 0, 0, crate::test_support::rule_set_client_headers()).await, Ok(StatusCode::NO_CONTENT));
        crate::test_support::rotation_request_count(pool, team).await
    }

    #[tokio::test]
    async fn business_team_removing_an_allow_queues_one_rotation() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        assert_eq!(rotations_after_removing_an_allow(&pool, "business").await, 1);
    }

    #[tokio::test]
    async fn an_unreconciled_lapse_still_rotates_out_a_member_whose_gate_came_from_a_custom_role() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = crate::test_support::member_with_role(&pool, team, crate::permissions::PERM_CONNECT).await;
        let locked_flag = || async {
            sqlx::query_scalar::<_, bool>("SELECT granular_locked FROM teams WHERE id = $1")
                .bind(team)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        crate::test_support::set_member_overrides(&pool, team, target, 0, PERM_VIEW_SECRETS).await;
        crate::test_support::seed_vault_key(&pool, team, target, owner, 1, true).await;
        assert!(!locked_flag().await);

        assert_eq!(put_member_overrides(&pool, team, owner, target, 0, 0, crate::test_support::rule_set_client_headers()).await, Ok(StatusCode::NO_CONTENT));

        assert!(locked_flag().await);
        assert_eq!(crate::test_support::rotation_request_count(&pool, team).await, 1);
    }

    #[tokio::test]
    async fn on_a_locked_team_only_builtin_roles_rank_an_actor_above_a_peer() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let actor = crate::test_support::member_with_role(&pool, team, PERM_MANAGE_MEMBERS).await;
        let target = seed_user(&pool).await;
        crate::test_support::add_member(&pool, team, target).await;
        crate::test_support::grant_builtin_role(&pool, team, target, "member").await;
        sqlx::query("UPDATE team_roles SET position = 0 WHERE team_id = $1 AND name LIKE 'authz-test-role-%'")
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(override_guardrails(&pool, team, actor, target, 0).await, Err(StatusCode::FORBIDDEN));

        set_user_tier(&pool, owner, "business").await;
        assert_eq!(override_guardrails(&pool, team, actor, target, 0).await, Ok(()));
    }

    async fn call_delete_role(pool: &PgPool, team: Uuid, user: Uuid, role: Uuid) -> Result<StatusCode, StatusCode> {
        delete_role(State(pool.clone()), Extension(AuthUser(user)), Extension(SyncNotifier::new()), Path((team, role))).await
    }

    async fn call_assign(pool: &PgPool, team: Uuid, actor: Uuid, target: Uuid, role: Uuid) -> Result<StatusCode, StatusCode> {
        assign_member_role(
            State(pool.clone()),
            Extension(AuthUser(actor)),
            Extension(SyncNotifier::new()),
            Path((team, target)),
            Json(AssignRoleRequest { role_id: role }),
        )
        .await
    }

    #[tokio::test]
    async fn a_teams_team_can_still_delete_a_custom_role_and_its_rules() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team(&pool, owner).await;
        let manager = member_with_role(&pool, team, PERM_MANAGE_ROLES).await;
        crate::test_support::grant_builtin_role(&pool, team, manager, "manager").await;
        let role = seed_role(&pool, team, "legacy", PERM_VIEW_SECRETS).await;
        crate::test_support::seed_rule_set(&pool, team, owner, &[("role", Some(role), 0, crate::permissions::PERM_VIEW)]).await;

        assert_eq!(call_delete_role(&pool, team, manager, role).await, Ok(StatusCode::NO_CONTENT));
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM team_rule_set_entries WHERE subject_id = $1")
            .bind(role).fetch_one(&pool).await.unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn a_teams_team_may_assign_builtin_roles_but_not_custom_ones() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = seed_user(&pool).await;
        add_team_member(&pool, team, target).await;
        let editor: Uuid = sqlx::query_scalar("SELECT id FROM team_roles WHERE team_id = $1 AND name = 'editor' AND is_builtin")
            .bind(team).fetch_one(&pool).await.unwrap();
        let custom = seed_role(&pool, team, "deploy", PERM_VIEW_SECRETS).await;

        assert_eq!(call_assign(&pool, team, owner, target, editor).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(call_assign(&pool, team, owner, target, custom).await, Err(StatusCode::PAYMENT_REQUIRED));
    }

    #[tokio::test]
    async fn a_business_team_may_assign_custom_roles() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = seed_user(&pool).await;
        add_team_member(&pool, team, target).await;
        let custom = seed_role(&pool, team, "deploy", PERM_VIEW_SECRETS).await;

        assert_eq!(call_assign(&pool, team, owner, target, custom).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn assign_member_role_forbidden_without_manage_permission() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;
        let target = member_with_role(&pool, team, PERM_VIEW_SECRETS).await;
        let new_role = seed_role(&pool, team, "assignable", PERM_VIEW_SECRETS).await;

        let res = assign_member_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path((team, target)),
            Json(AssignRoleRequest { role_id: new_role }),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn create_role_forbidden_without_manage_roles() {
        // No STRIPE_SECRET_KEY in test env → business gate is bypassed, so the
        // PERM_MANAGE_ROLES check is what rejects here. Hold the env lock (without
        // mutating anything) so this can't race against a concurrently-running
        // BillingMode-holding test that sets STRIPE_SECRET_KEY out from under us.
        let _env = EnvLockGuard(env_lock());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_MANAGE_MEMBERS).await; // has members, not roles

        let res = create_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path(team),
            Json(CreateRoleRequest {
                name: "custom".to_string(),
                color: None,
                permissions: PERM_VIEW_SECRETS,
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn create_role_payment_required_when_owner_not_business() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await; // default tier 'free'
        let team = seed_team(&pool, owner).await;
        // Caller HAS manage-roles, so only the business gate can reject.
        let caller = member_with_role(&pool, team, PERM_MANAGE_ROLES).await;
        crate::test_support::grant_builtin_role(&pool, team, caller, "manager").await;

        let res = create_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path(team),
            Json(CreateRoleRequest {
                name: "custom".to_string(),
                color: None,
                permissions: PERM_VIEW_SECRETS,
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::PAYMENT_REQUIRED);
    }

    const ROLE_EDITOR_BITS: i64 = crate::permissions::PERM_CONNECT | crate::permissions::PERM_VIEW | PERM_VIEW_SECRETS;

    #[tokio::test]
    async fn create_role_ok_when_business_and_manage_roles() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_MANAGE_ROLES | ROLE_EDITOR_BITS).await;

        let res = create_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path(team),
            Json(CreateRoleRequest {
                name: "custom".to_string(),
                color: None,
                permissions: PERM_VIEW_SECRETS,
            }),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    #[tokio::test]
    async fn update_role_forbidden_without_manage_roles() {
        // Same shape as create_role: no STRIPE_SECRET_KEY → business gate
        // bypassed, so PERM_MANAGE_ROLES is what rejects. Both gates fire
        // before the role lookup, so a random role_id is fine. Hold the env
        // lock (without mutating anything) so this can't race a concurrently
        // running BillingMode-holding test that sets STRIPE_SECRET_KEY.
        let _env = EnvLockGuard(env_lock());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_MANAGE_MEMBERS).await;

        let res = update_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path((team, Uuid::new_v4())),
            Json(UpdateRoleBody {
                name: Some("renamed".to_string()),
                color: None,
                permissions: None,
                position: None,
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn update_role_payment_required_when_owner_not_business() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await; // default tier 'free'
        let team = seed_team(&pool, owner).await;
        // Caller HAS manage-roles, so only the business gate can reject.
        let caller = member_with_role(&pool, team, PERM_MANAGE_ROLES).await;
        crate::test_support::grant_builtin_role(&pool, team, caller, "manager").await;

        let res = update_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path((team, Uuid::new_v4())),
            Json(UpdateRoleBody {
                name: Some("renamed".to_string()),
                color: None,
                permissions: None,
                position: None,
            }),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn update_role_ok_when_business_and_manage_roles() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "business").await;
        let team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, team, PERM_MANAGE_ROLES | ROLE_EDITOR_BITS).await;
        let role = seed_role(&pool, team, "editable", PERM_VIEW_SECRETS).await; // non-builtin

        let res = update_role(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path((team, role)),
            Json(UpdateRoleBody {
                name: Some("renamed".to_string()),
                color: None,
                permissions: None,
                position: None,
            }),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    #[tokio::test]
    async fn add_member_payment_required_when_seats_exhausted() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        // No trial_ends_at (default NULL) → effective cap == seat_count.
        set_user_seats(&pool, owner, 1).await;
        let team = seed_team(&pool, owner).await;

        // A caller that CAN invite, so only the seat cap can reject.
        let inviter = inviter_with(&pool, team, PERM_INVITE_MEMBERS).await;
        // `member_with_role` adds `inviter` to `team_members`; `seed_team` does
        // NOT add the owner, so `inviter` alone already fills the single seat.
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(inviter)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        // `InviteMemberResponse` (the Ok payload) has no `Debug` impl, so
        // `unwrap_err()` doesn't typecheck here — match instead.
        match res {
            Err(status) => assert_eq!(status, axum::http::StatusCode::PAYMENT_REQUIRED),
            Ok(_) => panic!("expected PAYMENT_REQUIRED, got Ok"),
        }
    }

    #[tokio::test]
    async fn add_member_ok_when_seats_available() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 50).await;
        let team = seed_team(&pool, owner).await;
        let inviter = inviter_with(&pool, team, PERM_INVITE_MEMBERS).await;
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(inviter)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    /// Fill `team` with `n` distinct members (one holding INVITE_MEMBERS). Returns
    /// the inviter. Owner is not a member (seed_team doesn't add them), so the used
    /// seat count equals `n`.
    async fn fill_seats(pool: &sqlx::PgPool, team: Uuid, n: usize) -> Uuid {
        let inviter = inviter_with(pool, team, PERM_INVITE_MEMBERS).await;
        for _ in 1..n {
            member_with_role(pool, team, 0).await;
        }
        inviter
    }

    #[tokio::test]
    async fn add_member_trial_clamps_effective_seats_to_ten() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        // Big nominal cap, but an active trial clamps the effective cap to 10.
        set_user_seats(&pool, owner, 50).await;
        set_user_trial(&pool, owner, 7).await;
        let team = seed_team(&pool, owner).await;

        // 10 members already fill the clamped cap.
        let inviter = fill_seats(&pool, team, 10).await;
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(inviter)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        match res {
            Err(status) => assert_eq!(status, axum::http::StatusCode::PAYMENT_REQUIRED),
            Ok(_) => panic!("expected PAYMENT_REQUIRED (trial clamp), got Ok"),
        }
    }

    #[tokio::test]
    async fn provider_trial_clamps_seat_cap_without_trial_ends_at() {
        let pool = test_pool_or_skip!();
        for (status, expected) in [("trialing", 10), ("active", 50)] {
            let owner = seed_user(&pool).await;
            set_user_seats(&pool, owner, 50).await;
            set_user_billing_status(&pool, owner, status).await;
            assert_eq!(owner_seat_cap(&pool, owner).await.unwrap(), Some(expected), "{status}");
        }
    }

    #[tokio::test]
    async fn a_scheduled_downgrade_lowers_the_seat_cap_for_invites() {
        let pool = test_pool_or_skip!();
        let _billing = crate::test_support::BillingMode::hosted();
        // seats, scheduled tier and seats, expected cap
        for (scheduled_tier, scheduled_seats, expected) in
            [("teams", Some(3), 3), ("teams", Some(60), 50), ("pro", None, 50)]
        {
            let owner = seed_user(&pool).await;
            set_user_seats(&pool, owner, 50).await;
            sqlx::query(
                "UPDATE users SET billing_scheduled_tier = $1, billing_scheduled_seats = $2,
                    billing_scheduled_at = now() + interval '10 days' WHERE id = $3",
            )
            .bind(scheduled_tier)
            .bind(scheduled_seats)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(owner_seat_cap(&pool, owner).await.unwrap(), Some(expected));
            let listed = owner_seats_for(&pool, &[owner]).await.unwrap();
            assert_eq!(listed[&owner].total, Some(expected));

            let team = seed_team(&pool, owner).await;
            for _ in 0..3 {
                let member = seed_user(&pool).await;
                sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                    .bind(team)
                    .bind(member)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            let invite = ensure_seat_available(&pool, owner, None).await;
            let refused = Err(axum::http::StatusCode::PAYMENT_REQUIRED);
            assert_eq!(invite, if expected == 3 { refused } else { Ok(()) });
        }
    }

    #[tokio::test]
    async fn a_scheduled_downgrade_does_not_limit_a_plan_set_by_an_admin() {
        let pool = test_pool_or_skip!();
        let _billing = crate::test_support::BillingMode::hosted();
        for seats in [Some(100), None] {
            let owner = seed_user(&pool).await;
            sqlx::query(
                "UPDATE users SET admin_override = TRUE, seat_count = $1, billing_scheduled_tier = 'teams',
                    billing_scheduled_seats = 3, billing_scheduled_at = now() WHERE id = $2",
            )
            .bind(seats)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
            let expected = seats.map(i64::from);
            assert_eq!(owner_seat_cap(&pool, owner).await.unwrap(), expected);
            let listed = owner_seats_for(&pool, &[owner]).await.unwrap();
            assert_eq!(listed[&owner].total, expected);
        }
    }

    #[tokio::test]
    async fn add_member_without_trial_uses_full_seat_count() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        // Same 50 seats and same 10 members, but no trial → cap stays 50, so the
        // 11th member is admitted. Isolates the trial-only clamp from the base cap.
        set_user_seats(&pool, owner, 50).await;
        let team = seed_team(&pool, owner).await;

        let inviter = fill_seats(&pool, team, 10).await;
        let invitee = seed_user(&pool).await;

        let res = add_member(
            State(pool.clone()),
            Extension(AuthUser(inviter)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest {
                user_id: Some(invitee),
                email: None,
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        assert!(res.is_ok(), "expected Ok, got {:?}", res.err());
    }

    #[tokio::test]
    async fn invite_member_trial_clamps_effective_seats_to_ten() {
        // `invite_member` (email-based) carries its own copy of the seat clamp,
        // separate from `add_member`; lock in the trial branch here too.
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 50).await;
        set_user_trial(&pool, owner, 7).await;
        let team = seed_team(&pool, owner).await;

        // 10 members fill the clamped cap; the inviter holds INVITE_MEMBERS.
        let inviter = fill_seats(&pool, team, 10).await;

        let res = invite_member(
            State(pool.clone()),
            Extension(AuthUser(inviter)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(InviteMemberRequest {
                email: "newcomer@test.local".to_string(),
                role: None,
                name: None,
                role_ids: None,
            }),
        )
        .await;

        match res {
            Err(status) => assert_eq!(status, axum::http::StatusCode::PAYMENT_REQUIRED),
            Ok(_) => panic!("expected PAYMENT_REQUIRED (trial clamp), got Ok"),
        }
    }

    async fn user_email(pool: &sqlx::PgPool, user: Uuid) -> String {
        sqlx::query_scalar("SELECT email FROM users WHERE id = $1").bind(user).fetch_one(pool).await.unwrap()
    }

    async fn call_add(pool: &sqlx::PgPool, team: Uuid, caller: Uuid, invitee: Uuid) -> Result<(StatusCode, String), StatusCode> {
        let (code, Json(body)) = add_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest { user_id: Some(invitee), email: None, role: None, name: None, role_ids: None }),
        )
        .await?;
        Ok((code, body.status))
    }

    async fn call_invite(pool: &sqlx::PgPool, team: Uuid, caller: Uuid, email: String) -> Result<InviteMemberResponse, StatusCode> {
        invite_member(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(InviteMemberRequest { email, role: None, name: None, role_ids: None }),
        )
        .await
        .map(|Json(body)| body)
    }

    #[tokio::test]
    async fn re_adding_a_member_is_a_no_op_when_seats_are_full() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 2).await;
        let team = seed_team(&pool, owner).await;
        let inviter = fill_seats(&pool, team, 1).await;
        let member = member_with_role(&pool, team, 0).await;

        assert_eq!(call_add(&pool, team, inviter, member).await, Ok((StatusCode::OK, "already_member".to_string())));
        let email = user_email(&pool, member).await;
        assert_eq!(call_invite(&pool, team, inviter, email).await.map(|r| r.status), Ok("already_member".to_string()));
    }

    #[tokio::test]
    async fn inviting_someone_from_another_of_the_owners_teams_needs_no_new_seat() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_seats(&pool, owner, 2).await;
        let team = seed_team(&pool, owner).await;
        let inviter = fill_seats(&pool, team, 1).await;
        let elsewhere = member_with_role(&pool, seed_team(&pool, owner).await, 0).await;
        let stranger = seed_user(&pool).await;

        assert_eq!(call_add(&pool, team, inviter, elsewhere).await, Ok((StatusCode::CREATED, "pending".to_string())));
        assert_eq!(call_add(&pool, team, inviter, stranger).await, Err(StatusCode::PAYMENT_REQUIRED));
    }

    #[tokio::test]
    async fn email_invite_reports_when_the_email_was_not_sent() {
        let _env = crate::test_support::DeliveryGuard::off(BillingMode::self_hosted());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let inviter = inviter_with(&pool, team, PERM_INVITE_MEMBERS).await;

        let res = call_invite(&pool, team, inviter, format!("{}@nobody.test", Uuid::new_v4())).await.unwrap();
        assert_eq!((res.status.as_str(), res.email_sent), ("invited", Some(false)));
    }

    #[tokio::test]
    async fn delete_team_succeeds_with_rule_sets_and_pointed_objects() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = crate::test_support::seed_team_with_roles(&pool, owner).await;
        crate::test_support::seed_team_object(&pool, team, owner, "o-1", "connection").await;
        let set = crate::test_support::seed_rule_set(
            &pool, team, owner, &[("everyone", None, 0, crate::permissions::PERM_VIEW)],
        )
        .await;
        crate::test_support::point_object(&pool, team, "o-1", Some(set)).await;

        let res = delete_team(State(pool.clone()), Extension(AuthUser(owner)), Extension(SyncNotifier::new()), Path(team)).await;

        assert_eq!(res.unwrap(), StatusCode::NO_CONTENT);
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM team_rule_sets WHERE team_id = $1")
            .bind(team)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn deleting_a_team_notifies_its_pending_requesters() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = crate::test_support::seed_team_with_roles(&pool, owner).await;
        let pending = seed_user(&pool).await;
        let denied = seed_user(&pool).await;
        for (user, status) in [(pending, "pending"), (denied, "denied")] {
            sqlx::query("INSERT INTO team_join_requests (team_id, user_id, status) VALUES ($1, $2, $3)")
                .bind(team)
                .bind(user)
                .bind(status)
                .execute(&pool)
                .await
                .unwrap();
        }
        let notifier = SyncNotifier::new();
        let mut rx = notifier.subscribe();

        delete_team(State(pool.clone()), Extension(AuthUser(owner)), Extension(notifier), Path(team))
            .await
            .unwrap();

        let told = crate::test_support::told(&mut rx, &format!("my_join_requests_changed:{pending}"));
        assert_eq!(told, std::collections::HashSet::from([pending]));
        assert!(crate::test_support::told(&mut rx, &format!("my_join_requests_changed:{denied}")).is_empty());
    }
}

#[cfg(test)]
mod search_tests {
    use super::*;
    use crate::test_support::unique_handle;
    use uuid::Uuid;

    async fn mk_user(pool: &PgPool, email: &str, handle: &str, custom: bool) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO users (email, account_id, auth_hash, handle, handle_is_custom, public_key)
             VALUES ($1, gen_random_uuid(), 'h', $2, $3, 'pk') RETURNING id",
        )
        .bind(email).bind(handle).bind(custom)
        .fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn a_stranger_is_not_found_by_an_email_substring() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let email = format!("kevin.parker.{}@corp.test", &Uuid::new_v4().simple().to_string()[..6]);
        let them = mk_user(&pool, &email, &unique_handle("quiet-otter"), false).await;

        let hits = search_users_inner(&pool, me, "kevin").await.unwrap();
        assert!(!hits.iter().any(|r| r.user_id == them), "email substring must not resolve a stranger");

        let hits = search_users_inner(&pool, me, &email).await.unwrap();
        assert!(hits.iter().any(|r| r.user_id == them), "a full email address must resolve");
    }

    #[tokio::test]
    async fn a_generated_handle_matches_only_exactly() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let handle = unique_handle("swift-otter");
        let them = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &handle, false).await;

        assert!(!search_users_inner(&pool, me, "swift-otter").await.unwrap().iter().any(|r| r.user_id == them));
        assert!(search_users_inner(&pool, me, &format!("@{handle}")).await.unwrap().iter().any(|r| r.user_id == them));
    }

    #[tokio::test]
    async fn a_custom_handle_matches_fuzzily() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let handle = unique_handle("kevin-p");
        let them = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &handle, true).await;

        // Search on the unique suffix rather than the common "kev" prefix: the
        // test DB is persistent, and LIMIT 8 means a common substring can be
        // crowded out entirely by unrelated rows accumulated across runs.
        let hits = search_users_inner(&pool, me, &handle[..handle.len() - 1]).await.unwrap();
        assert!(hits.iter().any(|r| r.user_id == them));
        assert!(!hits.iter().any(|r| r.is_teammate));
    }

    #[tokio::test]
    async fn a_leading_at_sign_does_not_break_partial_handle_matching() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let handle = unique_handle("kevin-p");
        let them = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &handle, true).await;

        let hits = search_users_inner(&pool, me, &format!("@{}", &handle[..handle.len() - 1])).await.unwrap();
        assert!(hits.iter().any(|r| r.user_id == them));
    }

    #[tokio::test]
    async fn a_teammate_still_matches_an_email_substring_and_is_flagged() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let email = format!("zoe.teammate.{}@a.test", &Uuid::new_v4().simple().to_string()[..6]);
        let mate = mk_user(&pool, &email, &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let team: Uuid = sqlx::query_scalar("INSERT INTO teams (name, owner_id) VALUES ('t', $1) RETURNING id")
            .bind(me).fetch_one(&pool).await.unwrap();
        for u in [me, mate] {
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team).bind(u).execute(&pool).await.unwrap();
        }

        let hits = search_users_inner(&pool, me, "zoe.teammate").await.unwrap();
        let hit = hits.iter().find(|r| r.user_id == mate).expect("teammate must match an email substring");
        assert!(hit.is_teammate);
    }

    #[tokio::test]
    async fn a_teammate_is_no_longer_found_by_a_display_name_substring() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let mate = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let team: Uuid = sqlx::query_scalar("INSERT INTO teams (name, owner_id) VALUES ('t', $1) RETURNING id")
            .bind(me).fetch_one(&pool).await.unwrap();
        for u in [me, mate] {
            sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
                .bind(team).bind(u).execute(&pool).await.unwrap();
        }

        let handle = unique_handle("merry-quartz");
        let email = format!("ada.lovelace.{}@example.com", &Uuid::new_v4().simple().to_string()[..6]);
        sqlx::query("UPDATE users SET handle = $1, email = $2 WHERE id = $3")
            .bind(&handle)
            .bind(&email)
            .bind(mate)
            .execute(&pool)
            .await
            .unwrap();

        // "lovelace" is in the email, so the teammate email fuzzy still finds them.
        let by_email = search_users_inner(&pool, me, "lovelace").await.unwrap();
        assert!(by_email.iter().any(|r| r.user_id == mate));

        // A prefix of the handle is in the handle, but a generated handle is exact-match only.
        let by_handle_substring = search_users_inner(&pool, me, &handle[..handle.len() - 1]).await.unwrap();
        assert!(!by_handle_substring.iter().any(|r| r.user_id == mate));

        // The result still carries the handle under both keys.
        let hit = by_email.iter().find(|r| r.user_id == mate).unwrap();
        assert_eq!(hit.handle, handle);
        assert_eq!(hit.display_name, handle);
    }

    #[tokio::test]
    async fn the_response_carries_no_public_key() {
        let pool = crate::test_pool_or_skip!();
        let me = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &crate::handles::generate_unique_handle(&pool).await.unwrap(), false).await;
        let handle = unique_handle("kevin-pk");
        let them = mk_user(&pool, &format!("{}@a.test", Uuid::new_v4()), &handle, true).await;
        let hits = search_users_inner(&pool, me, &handle).await.unwrap();
        let json = serde_json::to_string(&hits).unwrap();
        assert!(!json.contains("public_key"), "search must never carry key material: {json}");
        assert!(hits.iter().any(|r| r.user_id == them));
    }
}

#[cfg(test)]
mod override_response_tests {
    use super::put_member_overrides;
    use crate::permissions::{PERM_CONNECT, PERM_VIEW_SECRETS};
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, seed_team, seed_user, set_member_overrides};

    #[tokio::test]
    async fn member_masks_are_read_back_from_the_database() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let member = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        add_member(&pool, team, member).await;
        set_member_overrides(&pool, team, member, PERM_CONNECT, PERM_VIEW_SECRETS).await;

        let rows = sqlx::query_as::<_, (i64, i64)>(
            "SELECT COALESCE(o.allow_mask, 0), COALESCE(o.deny_mask, 0) \
             FROM team_members tm \
             LEFT JOIN team_member_permission_overrides o \
                    ON o.team_id = tm.team_id AND o.user_id = tm.user_id \
             WHERE tm.team_id = $1 AND tm.user_id = $2",
        )
        .bind(team)
        .bind(member)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(rows, (PERM_CONNECT, PERM_VIEW_SECRETS));
    }

    #[test]
    fn validates_masks_against_the_known_permission_bits() {
        use super::validate_override_masks;
        use crate::permissions::ALL_PERMISSIONS;

        assert!(validate_override_masks(PERM_CONNECT, PERM_VIEW_SECRETS).is_ok());
        assert!(validate_override_masks(0, 0).is_ok());
        assert!(validate_override_masks(ALL_PERMISSIONS, 0).is_ok());
        // A bit outside the known set.
        assert!(validate_override_masks(1 << 40, 0).is_err());
        assert!(validate_override_masks(0, 1 << 40).is_err());
        // The same bit in both masks is ambiguous.
        assert!(validate_override_masks(PERM_CONNECT, PERM_CONNECT).is_err());
        // Negative masks cannot come from a well-formed client.
        assert!(validate_override_masks(-1, 0).is_err());
    }

    use super::override_guardrails;
    use crate::permissions::{PERM_MANAGE_MEMBERS, PERM_MANAGE_ROLES};
    use crate::test_support::{
        assign_role, rule_set_client_headers, seed_builtin_roles, seed_role, seed_team_with_roles,
        BillingMode,
    };
    use axum::http::StatusCode;

    #[tokio::test]
    async fn guardrail_rejects_editing_your_own_overrides() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let role = seed_role(&pool, team, "admin", PERM_MANAGE_MEMBERS).await;
        add_member(&pool, team, owner).await;
        assign_role(&pool, team, owner, role).await;

        assert_eq!(
            override_guardrails(&pool, team, owner, owner, 0).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn guardrail_rejects_targeting_an_owner() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let manager = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        seed_builtin_roles(&pool, team).await;

        let owner_role = sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT id FROM team_roles WHERE team_id = $1 AND name = 'owner'",
        )
        .bind(team)
        .fetch_one(&pool)
        .await
        .unwrap();
        let manager_role = sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT id FROM team_roles WHERE team_id = $1 AND name = 'manager'",
        )
        .bind(team)
        .fetch_one(&pool)
        .await
        .unwrap();

        add_member(&pool, team, owner).await;
        assign_role(&pool, team, owner, owner_role).await;
        add_member(&pool, team, manager).await;
        assign_role(&pool, team, manager, manager_role).await;

        sqlx::query("UPDATE team_roles SET position = 5 WHERE id = $1")
            .bind(owner_role)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(
            override_guardrails(&pool, team, manager, owner, 0).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn guardrail_rejects_granting_a_permission_the_actor_lacks() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "actor", PERM_MANAGE_MEMBERS).await;
        let target_role = seed_role(&pool, team, "target", PERM_CONNECT).await;
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();

        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;

        // The actor does not hold MANAGE_ROLES, so cannot hand it out.
        assert_eq!(
            override_guardrails(&pool, team, actor, target, PERM_MANAGE_ROLES).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
        // Granting something the actor does hold is fine.
        assert!(override_guardrails(&pool, team, actor, target, PERM_MANAGE_MEMBERS).await.is_ok());
    }

    #[tokio::test]
    async fn set_member_permissions_handler_rejects_stripping_an_allow_override_the_actor_lacks() {
        let _env = BillingMode::self_hosted();
        use crate::permissions::PERM_MANAGE_VAULT;

        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;

        // A roleless contractor whose sole authority is an owner-granted allow.
        let contractor = seed_user(&pool).await;
        add_member(&pool, team, contractor).await;
        set_member_overrides(&pool, team, contractor, PERM_MANAGE_VAULT, 0).await;

        let weak_manager_role = seed_role(&pool, team, "weak-manager", PERM_MANAGE_MEMBERS).await;
        let weak_manager = seed_user(&pool).await;
        add_member(&pool, team, weak_manager).await;
        assign_role(&pool, team, weak_manager, weak_manager_role).await;

        assert_eq!(
            put_member_overrides(&pool, team, weak_manager, contractor, 0, 0, axum::http::HeaderMap::new())
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN,
            "a manager without MANAGE_VAULT must not be able to strip it via an allow override"
        );

        let strong_manager_role =
            seed_role(&pool, team, "strong-manager", PERM_MANAGE_MEMBERS | PERM_MANAGE_VAULT).await;
        let strong_manager = seed_user(&pool).await;
        add_member(&pool, team, strong_manager).await;
        assign_role(&pool, team, strong_manager, strong_manager_role).await;

        assert!(
            put_member_overrides(&pool, team, strong_manager, contractor, 0, 0, axum::http::HeaderMap::new())
            .await
            .is_ok(),
            "a manager holding MANAGE_VAULT can strip it"
        );
    }

    #[tokio::test]
    async fn guardrail_rejects_targeting_someone_at_or_above_the_actors_position() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "actor", PERM_MANAGE_MEMBERS).await;
        let target_role = seed_role(&pool, team, "target", PERM_CONNECT).await;
        sqlx::query("UPDATE team_roles SET position = 3 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();

        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;

        assert_eq!(
            override_guardrails(&pool, team, actor, target, 0).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn guardrail_rejects_an_actor_holding_no_roles() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let target_role = seed_role(&pool, team, "target", PERM_CONNECT).await;

        add_member(&pool, team, actor).await;
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;

        assert_eq!(
            override_guardrails(&pool, team, actor, target, 0).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn guardrail_allows_editing_a_target_holding_no_roles() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let actor_role = seed_role(&pool, team, "actor", PERM_MANAGE_MEMBERS).await;

        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        add_member(&pool, team, target).await;

        assert!(override_guardrails(&pool, team, actor, target, 0).await.is_ok());
    }

    #[tokio::test]
    async fn set_member_permissions_handler_rejects_self_edit() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let role = seed_role(&pool, team, "admin", PERM_MANAGE_MEMBERS).await;
        add_member(&pool, team, owner).await;
        assign_role(&pool, team, owner, role).await;

        assert_eq!(
            put_member_overrides(&pool, team, owner, owner, 0, 0, axum::http::HeaderMap::new())
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn set_member_permissions_handler_rejects_a_lower_ranked_caller() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "lower", PERM_MANAGE_MEMBERS).await;
        let target_role = seed_role(&pool, team, "higher", PERM_MANAGE_MEMBERS).await;
        sqlx::query("UPDATE team_roles SET position = 4 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();

        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;

        assert_eq!(
            put_member_overrides(&pool, team, actor, target, 0, 0, axum::http::HeaderMap::new())
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn set_member_permissions_handler_queues_rotation_when_a_role_granted_bit_is_denied() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "manager", PERM_MANAGE_MEMBERS).await;
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        let target_role = seed_role(&pool, team, "viewer", crate::permissions::PERM_CONNECT | PERM_VIEW_SECRETS | crate::permissions::PERM_VIEW).await;
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;
        crate::test_support::seed_vault_key(&pool, team, target, owner, 1, true).await;

        let rotations = || async {
            crate::test_support::rotation_request_count(&pool, team).await
        };

        put_member_overrides(&pool, team, actor, target, 0, crate::permissions::PERM_CONNECT, axum::http::HeaderMap::new())
        .await
        .unwrap();
        assert_eq!(rotations().await, 1);

        put_member_overrides(&pool, team, actor, target, 0, crate::permissions::PERM_CONNECT, axum::http::HeaderMap::new())
        .await
        .unwrap();
        assert_eq!(rotations().await, 1);
    }

    #[tokio::test]
    async fn set_member_permissions_handler_does_not_queue_rotation_for_non_read_class_denies() {
        let _env = BillingMode::self_hosted();
        use crate::permissions::PERM_EDIT_CONNECTIONS;

        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "manager", PERM_MANAGE_MEMBERS).await;
        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        add_member(&pool, team, target).await;

        put_member_overrides(&pool, team, actor, target, 0, PERM_EDIT_CONNECTIONS, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn set_member_permissions_handler_does_not_queue_rotation_while_connect_still_gates() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "manager", PERM_MANAGE_MEMBERS).await;
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;

        let target_role = seed_role(&pool, team, "reader", PERM_VIEW_SECRETS | PERM_CONNECT | crate::permissions::PERM_VIEW).await;
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;
        crate::test_support::seed_vault_key(&pool, team, target, owner, 1, true).await;

        put_member_overrides(&pool, team, actor, target, 0, PERM_VIEW_SECRETS, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(
            count, 0,
            "CONNECT still satisfies the Any key gate, so the member keeps key access and rotation buys nothing"
        );
    }

    #[tokio::test]
    async fn set_member_permissions_handler_does_not_queue_rotation_for_a_copy_secrets_only_deny() {
        let _env = BillingMode::self_hosted();
        use crate::permissions::PERM_COPY_SECRETS;

        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let actor_role = seed_role(&pool, team, "manager", PERM_MANAGE_MEMBERS).await;
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        add_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        let target_role = seed_role(&pool, team, "copier", PERM_COPY_SECRETS).await;
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;

        put_member_overrides(&pool, team, actor, target, 0, PERM_COPY_SECRETS, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(count, 0, "COPY_SECRETS alone does not gate get_my_vault_key, so rotation buys nothing");
    }

    #[tokio::test]
    async fn set_member_permissions_handler_queues_rotation_when_clearing_the_only_allow_grant() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let contractor = seed_user(&pool).await;
        add_member(&pool, team, contractor).await;
        crate::test_support::set_member_overrides(&pool, team, contractor, crate::permissions::PERM_CONNECT | PERM_VIEW_SECRETS | crate::permissions::PERM_VIEW, 0).await;
        crate::test_support::seed_vault_key(&pool, team, contractor, owner, 1, true).await;

        put_member_overrides(&pool, team, owner, contractor, 0, 0, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(count, 1, "clearing a roleless member's only read-class allow must still revoke key access");
    }

    #[tokio::test]
    async fn set_member_permissions_handler_queues_rotation_when_denying_view_drops_the_widened_gate() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = seed_user(&pool).await;
        let target_role = seed_role(&pool, team, "connect-role", PERM_CONNECT | crate::permissions::PERM_VIEW).await;
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();
        add_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;
        crate::test_support::seed_vault_key(&pool, team, target, owner, 1, true).await;
        crate::test_support::seed_rule_set(&pool, team, owner, &[]).await;

        put_member_overrides(&pool, team, owner, target, 0, crate::permissions::PERM_VIEW, rule_set_client_headers())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(
            count, 1,
            "denying VIEW drops the widened gate's team-level path even though CONNECT is nominally still allowed"
        );
    }

    #[tokio::test]
    async fn set_member_permissions_handler_queues_rotation_when_a_team_deny_wipes_an_object_grant() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let target = seed_user(&pool).await;
        add_member(&pool, team, target).await;

        crate::test_support::seed_team_object(&pool, team, owner, "obj-1", "connection").await;
        let set = crate::test_support::seed_rule_set(
            &pool,
            team,
            owner,
            &[("member", Some(target), PERM_CONNECT | crate::permissions::PERM_VIEW, 0)],
        )
        .await;
        crate::test_support::point_object(&pool, team, "obj-1", Some(set)).await;
        crate::test_support::seed_vault_key(&pool, team, target, owner, 1, true).await;

        put_member_overrides(&pool, team, owner, target, 0, PERM_CONNECT, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(
            count, 1,
            "a team-level deny wipes even an object-level grant of the same bit, dropping the widened gate"
        );
    }

    #[tokio::test]
    async fn denying_a_read_class_bit_records_a_rotation_request() {
        let pool = test_pool_or_skip!();
        let team = seed_team(&pool, seed_user(&pool).await).await;

        let mut conn = pool.acquire().await.unwrap();
        super::request_team_rotation(&mut conn, team).await.unwrap();

        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(count, 1);

        // Idempotent within an epoch.
        let mut conn = pool.acquire().await.unwrap();
        super::request_team_rotation(&mut conn, team).await.unwrap();
        let count: i64 = crate::test_support::rotation_request_count(&pool, team).await;
        assert_eq!(count, 1);
    }
}

#[cfg(test)]
mod rule_set_era_tests {
    use super::put_member_overrides;
    use super::*;
    use crate::auth::AuthUser;
    use crate::permissions::*;
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        add_member as add_team_member, assign_role, env_lock, member_with_role, rule_set_client_headers,
        seed_role, seed_rule_set, seed_team, seed_team_with_roles, seed_user, set_member_overrides,
        BillingMode, EnvLockGuard,
    };
    use axum::extract::{Path, State};
    use axum::{Extension, Json};

    async fn entries_for(pool: &PgPool, subject_type: &str, subject: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM team_rule_set_entries WHERE subject_type = $1 AND subject_id = $2")
            .bind(subject_type)
            .bind(subject)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn remove_member_deletes_their_rule_entries() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = member_with_role(&pool, team, PERM_CONNECT).await;
        let set = seed_rule_set(&pool, team, owner, &[("everyone", None, 0, PERM_VIEW), ("member", Some(member), PERM_VIEW, 0)]).await;

        remove_member(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Extension(SyncNotifier::new()),
            Path((team, member)),
        )
        .await
        .unwrap();

        assert_eq!(entries_for(&pool, "member", member).await, 0);
        let everyone: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM team_rule_set_entries WHERE rule_set_id = $1")
            .bind(set).fetch_one(&pool).await.unwrap();
        assert_eq!(everyone, 1);
    }

    #[tokio::test]
    async fn delete_role_deletes_its_rule_entries() {
        let _env = EnvLockGuard(env_lock());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let role = seed_role(&pool, team, "ops", PERM_VIEW).await;
        seed_rule_set(&pool, team, owner, &[("role", Some(role), PERM_CONNECT, 0)]).await;

        delete_role(State(pool.clone()), Extension(AuthUser(owner)), Extension(SyncNotifier::new()), Path((team, role)))
            .await
            .unwrap();

        assert_eq!(entries_for(&pool, "role", role).await, 0);
    }

    #[tokio::test]
    async fn a_legacy_client_role_gets_view_and_a_current_one_does_not() {
        let _env = EnvLockGuard(env_lock());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let body = |name: &str| Json(CreateRoleRequest { name: name.into(), color: None, permissions: PERM_CONNECT });

        let (_, Json(legacy)) = create_role(State(pool.clone()), Extension(AuthUser(owner)), Extension(SyncNotifier::new()), axum::http::HeaderMap::new(), Path(team), body("legacy"))
            .await
            .unwrap();
        let (_, Json(current)) = create_role(State(pool.clone()), Extension(AuthUser(owner)), Extension(SyncNotifier::new()), rule_set_client_headers(), Path(team), body("current"))
            .await
            .unwrap();

        assert_eq!(legacy.permissions, PERM_CONNECT | PERM_VIEW);
        assert_eq!(current.permissions, PERM_CONNECT);
    }

    #[tokio::test]
    async fn a_legacy_client_role_edit_keeps_view_and_administrator() {
        let _env = EnvLockGuard(env_lock());
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let role = seed_role(&pool, team, "admins", PERM_CONNECT | PERM_VIEW | PERM_ADMINISTRATOR).await;

        update_role(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Extension(SyncNotifier::new()),
            axum::http::HeaderMap::new(),
            Path((team, role)),
            Json(UpdateRoleBody { name: None, color: None, permissions: Some(PERM_EDIT_KEYS), position: None }),
        )
        .await
        .unwrap();

        let stored: i64 = sqlx::query_scalar("SELECT permissions FROM team_roles WHERE id = $1")
            .bind(role).fetch_one(&pool).await.unwrap();
        assert_eq!(stored, PERM_EDIT_KEYS | PERM_VIEW | PERM_ADMINISTRATOR);
    }

    #[tokio::test]
    async fn a_legacy_client_override_edit_keeps_a_view_deny() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let actor = seed_user(&pool).await;
        let target = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let actor_role = seed_role(&pool, team, "manager", PERM_MANAGE_MEMBERS).await;
        sqlx::query("UPDATE team_roles SET position = 1 WHERE id = $1").bind(actor_role).execute(&pool).await.unwrap();
        add_team_member(&pool, team, actor).await;
        assign_role(&pool, team, actor, actor_role).await;
        let target_role = seed_role(&pool, team, "viewer", PERM_VIEW_SECRETS).await;
        sqlx::query("UPDATE team_roles SET position = 2 WHERE id = $1").bind(target_role).execute(&pool).await.unwrap();
        add_team_member(&pool, team, target).await;
        assign_role(&pool, team, target, target_role).await;
        set_member_overrides(&pool, team, target, 0, PERM_VIEW).await;

        put_member_overrides(&pool, team, actor, target, 0, PERM_COPY_SECRETS, axum::http::HeaderMap::new())
        .await
        .unwrap();

        let deny: i64 = sqlx::query_scalar("SELECT deny_mask FROM team_member_permission_overrides WHERE team_id = $1 AND user_id = $2")
            .bind(team).bind(target).fetch_one(&pool).await.unwrap();
        assert_eq!(deny, PERM_COPY_SECRETS | PERM_VIEW);
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;
    use crate::permissions::{ALL_PERMISSIONS, PERM_ADMINISTRATOR, PERM_INVITE_MEMBERS, PERM_MANAGE_MEMBERS, PERM_MANAGE_ROLES};
    use crate::test_support::{
        add_member as seed_member, grant_builtin_role, rule_set_client_headers, seed_role, seed_team_with_roles,
        seed_user, BillingMode,
    };
    use axum::Extension;

    struct Team {
        pool: PgPool,
        id: Uuid,
        creator: Uuid,
        owner_role: Uuid,
    }

    async fn team() -> Option<Team> {
        let pool = crate::test_support::test_pool().await?;
        let creator = seed_user(&pool).await;
        let id = seed_team_with_roles(&pool, creator).await;
        let owner_role = sqlx::query_scalar("SELECT id FROM team_roles WHERE team_id = $1 AND name = 'owner' AND is_builtin")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        Some(Team { pool, id, creator, owner_role })
    }

    impl Team {
        async fn member(&self, builtin: &str) -> Uuid {
            let user = seed_user(&self.pool).await;
            seed_member(&self.pool, self.id, user).await;
            grant_builtin_role(&self.pool, self.id, user, builtin).await;
            user
        }

        async fn assign(&self, actor: Uuid, target: Uuid, role: Uuid) -> Result<StatusCode, StatusCode> {
            assign_member_role(
                State(self.pool.clone()),
                Extension(AuthUser(actor)),
                Extension(SyncNotifier::new()),
                Path((self.id, target)),
                Json(AssignRoleRequest { role_id: role }),
            )
            .await
        }

        async fn unassign(&self, actor: Uuid, target: Uuid, role: Uuid) -> Result<StatusCode, StatusCode> {
            remove_member_role(
                State(self.pool.clone()),
                Extension(AuthUser(actor)),
                Extension(SyncNotifier::new()),
                Path((self.id, target, role)),
            )
            .await
        }

        async fn remove(&self, actor: Uuid, target: Uuid) -> Result<StatusCode, StatusCode> {
            remove_member(
                State(self.pool.clone()),
                Extension(AuthUser(actor)),
                Extension(SyncNotifier::new()),
                Path((self.id, target)),
            )
            .await
        }

        async fn add(&self, actor: Uuid, role: &str) -> Result<StatusCode, StatusCode> {
            let invitee = seed_user(&self.pool).await;
            add_member(
                State(self.pool.clone()),
                Extension(AuthUser(actor)),
                Extension(SyncNotifier::new()),
                Path(self.id),
                Json(AddMemberRequest { email: None, user_id: Some(invitee), role: Some(role.into()), name: None, role_ids: None }),
            )
            .await
            .map(|(status, _)| status)
        }

        async fn create_role(&self, actor: Uuid, permissions: i64) -> Result<StatusCode, StatusCode> {
            create_role(
                State(self.pool.clone()),
                Extension(AuthUser(actor)),
                Extension(SyncNotifier::new()),
                rule_set_client_headers(),
                Path(self.id),
                Json(CreateRoleRequest { name: format!("r-{}", Uuid::new_v4()), color: None, permissions }),
            )
            .await
            .map(|(status, _)| status)
        }

        async fn is_owner(&self, user: Uuid) -> bool {
            holds_owner_role(&self.pool, self.id, user).await.unwrap()
        }
    }

    #[tokio::test]
    async fn a_manager_cannot_make_themselves_or_anyone_an_owner() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let manager = t.member("manager").await;
        let member = t.member("member").await;

        assert_eq!(t.assign(manager, manager, t.owner_role).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.assign(manager, member, t.owner_role).await, Err(StatusCode::FORBIDDEN));
        assert!(!t.is_owner(manager).await && !t.is_owner(member).await);
    }

    #[tokio::test]
    async fn a_manager_cannot_hand_out_a_custom_role_above_their_own_bits() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let manager = t.member("manager").await;
        let admin_role = seed_role(&t.pool, t.id, "admins", ALL_PERMISSIONS).await;

        assert_eq!(t.assign(manager, manager, admin_role).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.create_role(manager, PERM_ADMINISTRATOR).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.create_role(manager, PERM_MANAGE_ROLES | PERM_MANAGE_MEMBERS).await, Ok(StatusCode::CREATED));
    }

    #[tokio::test]
    async fn an_inviter_cannot_admit_someone_above_their_own_role() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let manager = t.member("manager").await;
        let inviter_role = seed_role(&t.pool, t.id, "inviters", PERM_INVITE_MEMBERS).await;
        let inviter = seed_user(&t.pool).await;
        seed_member(&t.pool, t.id, inviter).await;
        crate::test_support::assign_role(&t.pool, t.id, inviter, inviter_role).await;

        assert_eq!(t.add(manager, "owner").await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.add(inviter, "manager").await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.add(manager, "manager").await, Ok(StatusCode::CREATED));
        assert_eq!(t.add(manager, "no-such-role").await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(t.add(t.creator, "owner").await, Ok(StatusCode::CREATED));
    }

    #[tokio::test]
    async fn owners_promote_and_demote_each_other_but_never_the_billing_owner() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let bob = t.member("manager").await;

        assert_eq!(t.assign(t.creator, bob, t.owner_role).await, Ok(StatusCode::NO_CONTENT));
        assert!(t.is_owner(bob).await);
        assert_eq!(t.unassign(bob, t.creator, t.owner_role).await, Err(StatusCode::FORBIDDEN));
        assert!(t.is_owner(t.creator).await);
        assert_eq!(t.unassign(t.creator, bob, t.owner_role).await, Ok(StatusCode::NO_CONTENT));
        assert!(!t.is_owner(bob).await);
    }

    #[tokio::test]
    async fn a_manager_cannot_demote_or_remove_a_co_owner() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let manager = t.member("manager").await;
        let bob = t.member("owner").await;

        assert_eq!(t.unassign(manager, bob, t.owner_role).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.remove(manager, bob).await, Err(StatusCode::FORBIDDEN));
        assert!(t.is_owner(bob).await);
        assert_eq!(t.remove(t.creator, bob).await, Ok(StatusCode::NO_CONTENT));
    }

    #[tokio::test]
    async fn a_co_owner_may_leave_but_the_billing_owner_must_hand_billing_over_first() {
        let _mode = BillingMode::self_hosted();
        let Some(t) = team().await else { return };
        let bob = t.member("owner").await;
        let carol = t.member("owner").await;

        assert_eq!(t.remove(t.creator, t.creator).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.remove(bob, t.creator).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(t.remove(carol, carol).await, Ok(StatusCode::NO_CONTENT));

        crate::routes::team_ownership::transfer_billing_owner(
            State(t.pool.clone()),
            Extension(AuthUser(bob)),
            Extension(SyncNotifier::new()),
            Path(t.id),
            Json(crate::routes::team_ownership::TransferBillingOwnerRequest { user_id: bob }),
        )
        .await
        .unwrap();
        assert_eq!(t.remove(t.creator, t.creator).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(team_owner(&t.pool, t.id).await.unwrap(), bob);
    }

}

#[cfg(test)]
mod invite_role_tests {
    use super::*;
    use crate::auth::AuthUser;
    use crate::permissions::{PERM_INVITE_MEMBERS, PERM_VIEW_SECRETS};
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::{inviter_with, seed_role, seed_team_with_roles, seed_user, set_user_seats, set_user_tier, BillingMode};
    use axum::extract::{Path, State};
    use axum::{Extension, Json};

    async fn builtin_role_id(pool: &PgPool, team: Uuid, name: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM team_roles WHERE team_id = $1 AND name = $2 AND is_builtin")
            .bind(team).bind(name).fetch_one(pool).await.unwrap()
    }

    async fn roles_held(pool: &PgPool, team: Uuid, user: Uuid) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = sqlx::query_scalar("SELECT role_id FROM team_member_roles WHERE team_id = $1 AND user_id = $2")
            .bind(team).bind(user).fetch_all(pool).await.unwrap();
        ids.sort();
        ids
    }

    fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
        ids.sort();
        ids
    }

    async fn invite_with_roles(pool: &PgPool, team: Uuid, actor: Uuid, invitee: Uuid, role: Option<&str>, role_ids: Option<Vec<Uuid>>) -> Result<(), StatusCode> {
        add_member(
            State(pool.clone()),
            Extension(AuthUser(actor)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(AddMemberRequest { user_id: Some(invitee), email: None, role: role.map(str::to_string), name: None, role_ids }),
        )
        .await
        .map(|_| ())
    }

    async fn accept_pending(pool: &PgPool, team: Uuid, invitee: Uuid) {
        let id: Uuid = sqlx::query_scalar("SELECT id FROM pending_invitations WHERE team_id = $1 AND user_id = $2")
            .bind(team).bind(invitee).fetch_one(pool).await.unwrap();
        let res = crate::routes::invitations::accept_my_pending_invitation(
            State(pool.clone()), Extension(AuthUser(invitee)), Extension(SyncNotifier::new()), Path(id),
        )
        .await;
        assert_eq!(res, Ok(StatusCode::NO_CONTENT));
    }

    async fn pending_count(pool: &PgPool, team: Uuid, invitee: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM pending_invitations WHERE team_id = $1 AND user_id = $2")
            .bind(team).bind(invitee).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn an_invite_keeps_every_chosen_role_through_acceptance() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let custom = seed_role(&pool, team, "dba", PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        invite_with_roles(&pool, team, owner, invitee, None, Some(vec![member, custom])).await.unwrap();
        accept_pending(&pool, team, invitee).await;

        assert_eq!(roles_held(&pool, team, invitee).await, sorted(vec![member, custom]));
    }

    #[tokio::test]
    async fn an_email_invite_keeps_every_chosen_role_too() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let editor = builtin_role_id(&pool, team, "editor").await;
        let custom = seed_role(&pool, team, "dba", PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        invite_member(
            State(pool.clone()),
            Extension(AuthUser(owner)),
            Extension(SyncNotifier::new()),
            Path(team),
            Json(InviteMemberRequest { email: crate::test_support::test_user_email(invitee), role: None, name: None, role_ids: Some(vec![custom, editor]) }),
        )
        .await
        .map(|_| ())
        .unwrap();
        accept_pending(&pool, team, invitee).await;

        assert_eq!(roles_held(&pool, team, invitee).await, sorted(vec![editor, custom]));
    }

    #[tokio::test]
    async fn an_invite_names_its_most_senior_role_for_display() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let editor = builtin_role_id(&pool, team, "editor").await;
        let invitee = seed_user(&pool).await;

        invite_with_roles(&pool, team, owner, invitee, Some("connect-only"), Some(vec![member, editor])).await.unwrap();

        let Json(pending) = list_pending_invitations(State(pool.clone()), Extension(AuthUser(owner)), Path(team)).await.unwrap();
        let row = pending.into_iter().next().unwrap();
        assert_eq!(row.role, "editor");
        assert_eq!(sorted(row.role_ids), sorted(vec![member, editor]));
    }

    #[tokio::test]
    async fn an_invited_role_from_another_team_is_refused() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let other_team = seed_team_with_roles(&pool, owner).await;
        let foreign = seed_role(&pool, other_team, "dba", PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        assert_eq!(invite_with_roles(&pool, team, owner, invitee, None, Some(vec![foreign])).await, Err(StatusCode::BAD_REQUEST));
        assert_eq!(pending_count(&pool, team, invitee).await, 0);
    }

    #[tokio::test]
    async fn an_inviter_cannot_invite_into_a_role_above_their_own() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let inviter = inviter_with(&pool, team, PERM_INVITE_MEMBERS).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let manager = builtin_role_id(&pool, team, "manager").await;
        let invitee = seed_user(&pool).await;

        assert_eq!(invite_with_roles(&pool, team, inviter, invitee, None, Some(vec![member, manager])).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(pending_count(&pool, team, invitee).await, 0);
    }

    #[tokio::test]
    async fn a_teams_team_may_invite_into_builtin_roles_but_not_custom_ones() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        set_user_tier(&pool, owner, "teams").await;
        set_user_seats(&pool, owner, 10).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let custom = seed_role(&pool, team, "dba", PERM_VIEW_SECRETS).await;
        let (a, b) = (seed_user(&pool).await, seed_user(&pool).await);

        assert_eq!(invite_with_roles(&pool, team, owner, a, None, Some(vec![member])).await, Ok(()));
        assert_eq!(invite_with_roles(&pool, team, owner, b, None, Some(vec![member, custom])).await, Err(StatusCode::PAYMENT_REQUIRED));
    }

    #[tokio::test]
    async fn a_resent_invite_replaces_its_roles() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let connect_only = builtin_role_id(&pool, team, "connect-only").await;
        let custom = seed_role(&pool, team, "dba", PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        invite_with_roles(&pool, team, owner, invitee, None, Some(vec![member, custom])).await.unwrap();
        invite_with_roles(&pool, team, owner, invitee, Some("connect-only"), None).await.unwrap();
        accept_pending(&pool, team, invitee).await;

        assert_eq!(roles_held(&pool, team, invitee).await, vec![connect_only]);
    }

    #[tokio::test]
    async fn a_role_deleted_before_acceptance_is_skipped() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team_with_roles(&pool, owner).await;
        let member = builtin_role_id(&pool, team, "member").await;
        let custom = seed_role(&pool, team, "dba", PERM_VIEW_SECRETS).await;
        let invitee = seed_user(&pool).await;

        invite_with_roles(&pool, team, owner, invitee, None, Some(vec![member, custom])).await.unwrap();
        sqlx::query("DELETE FROM team_roles WHERE id = $1").bind(custom).execute(&pool).await.unwrap();
        accept_pending(&pool, team, invitee).await;

        assert_eq!(roles_held(&pool, team, invitee).await, vec![member]);
    }
}
