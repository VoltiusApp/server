//! A team's own OpenID Connect provider on the hosted service, and the email domains it proved it runs.

use axum::{
    extract::{MatchedPath, RawPathParams, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::body_drain::drain_body;
use crate::external_auth::{db_failure, Identity};
use crate::routes::coded_error;

const PROVIDER_PREFIX: &str = "team:";

/// What `external_sign_ins` and `user_external_identities` call a team's provider.
pub fn provider_name(team_id: Uuid) -> String {
    format!("{PROVIDER_PREFIX}{team_id}")
}

pub fn team_of(provider: &str) -> Option<Uuid> {
    provider.strip_prefix(PROVIDER_PREFIX)?.parse().ok()
}

#[derive(sqlx::FromRow)]
pub struct Stored {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub domains: Vec<String>,
}

/// None until at least one domain is verified: the provider may only speak for those addresses.
pub async fn usable(pool: &PgPool, team_id: Uuid) -> Result<Option<Stored>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.issuer, s.client_id, s.client_secret, array_agg(d.domain) AS domains
         FROM team_sso s JOIN team_sso_domains d ON d.team_id = s.team_id AND d.verified_at IS NOT NULL
         WHERE s.team_id = $1 GROUP BY s.team_id",
    )
    .bind(team_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Company {
    pub provider: String,
    pub name: String,
}

pub async fn for_domain(pool: &PgPool, domain: &str) -> Result<Option<Company>, sqlx::Error> {
    let found: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT s.team_id, s.name FROM team_sso s JOIN team_sso_domains d ON d.team_id = s.team_id
         WHERE d.domain = $1 AND d.verified_at IS NOT NULL",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await?;
    Ok(found.map(|(team_id, name)| Company { provider: provider_name(team_id), name }))
}

/// Notes that the company vouched for this account just now. Does nothing for the other providers.
pub async fn record(conn: &mut PgConnection, identity: &Identity, user_id: Uuid) -> Result<(), sqlx::Error> {
    let Some(team_id) = team_of(&identity.provider) else { return Ok(()) };
    sqlx::query(
        "INSERT INTO team_sso_members (team_id, user_id, subject, email, joined_at)
         SELECT s.team_id, $2, $3, $4,
                CASE WHEN EXISTS (SELECT 1 FROM team_members WHERE team_id = $1 AND user_id = $2) THEN now() END
         FROM team_sso s WHERE s.team_id = $1
         ON CONFLICT (team_id, user_id) DO UPDATE SET
             subject = EXCLUDED.subject, email = EXCLUDED.email, signed_in_at = now(),
             joined_at = COALESCE(team_sso_members.joined_at, EXCLUDED.joined_at)",
    )
    .bind(team_id)
    .bind(user_id)
    .bind(&identity.subject)
    .bind(&identity.email)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn mark_joined(conn: &mut PgConnection, team_id: Uuid, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE team_sso_members SET joined_at = COALESCE(joined_at, now()) WHERE team_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Drops what the previous provider vouched for, sign-ins still under way included.
pub async fn forget_sign_ins(conn: &mut PgConnection, team_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM external_sign_ins WHERE provider = $1").bind(provider_name(team_id)).execute(&mut *conn).await?;
    sqlx::query("DELETE FROM team_sso_members WHERE team_id = $1").bind(team_id).execute(conn).await?;
    Ok(())
}

/// Identities whose team is gone or no longer has a provider.
pub async fn sweep(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM user_external_identities i WHERE i.provider LIKE 'team:%'
         AND NOT EXISTS (SELECT 1 FROM team_sso s WHERE i.provider = 'team:' || s.team_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// How one member stands with the company sign-in of one of their teams.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Standing {
    #[serde(skip)]
    pub team_id: Uuid,
    pub provider: String,
    pub name: String,
    pub required: bool,
    pub max_age_days: i32,
    pub signed_in_at: Option<DateTime<Utc>>,
    /// False while the team's vaults wait for this member's company sign-in.
    pub open: bool,
}

/// Owners always keep access, so a broken provider can't lock a team out of its own settings.
const MEMBER_STANDINGS: &str = "
    SELECT tm.team_id, tm.user_id, 'team:' || s.team_id AS provider, s.name, s.required, s.max_age_days, m.signed_in_at,
           COALESCE(m.signed_in_at > now() - make_interval(days => s.max_age_days), FALSE)
           OR t.owner_id = tm.user_id
           OR EXISTS (SELECT 1 FROM team_member_roles mr JOIN team_roles r ON r.id = mr.role_id
                      WHERE mr.team_id = tm.team_id AND mr.user_id = tm.user_id AND r.is_builtin AND r.name = 'owner') AS admitted
    FROM team_sso s
    JOIN teams t ON t.id = s.team_id
    JOIN team_members tm ON tm.team_id = s.team_id
    LEFT JOIN team_sso_members m ON m.team_id = tm.team_id AND m.user_id = tm.user_id";

/// Only the teams of `team_ids` that have a working provider.
pub async fn standings(pool: &PgPool, user_id: Uuid, team_ids: &[Uuid]) -> Result<Vec<Standing>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT team_id, provider, name, required, max_age_days, signed_in_at, admitted OR NOT required AS open
         FROM ({MEMBER_STANDINGS} WHERE tm.user_id = $1 AND tm.team_id = ANY($2)) standing
         WHERE required
            OR EXISTS (SELECT 1 FROM team_sso_domains d WHERE d.team_id = standing.team_id AND d.verified_at IS NOT NULL)"
    ))
    .bind(user_id)
    .bind(team_ids)
    .fetch_all(pool)
    .await
}

/// The teams of `team_ids` whose vaults wait for this member's company sign-in.
pub async fn closed_teams(pool: &PgPool, user_id: Uuid, team_ids: &[Uuid]) -> Result<Vec<Uuid>, StatusCode> {
    let found = standings(pool, user_id, team_ids).await.map_err(|err| db_failure(err).0)?;
    Ok(found.into_iter().filter(|standing| !standing.open).map(|standing| standing.team_id).collect())
}

/// How many members the team has, and how many would have to sign in first.
pub async fn count_members(pool: &PgPool, team_id: Uuid) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE NOT admitted) FROM ({MEMBER_STANDINGS} WHERE tm.team_id = $1) standing"
    ))
    .bind(team_id)
    .fetch_one(pool)
    .await
}

const TEAM_ROUTES: &str = "/v1/teams/{team_id}";

/// What the app needs to show the team and to let its member sign in or leave.
fn stays_open(method: &Method, route: &str, about_self: bool) -> bool {
    let read = method.is_safe() && ["/policy", "/members", "/roles"].iter().any(|open| route.starts_with(open));
    let leave = method == Method::DELETE && route == "/members/{user_id}" && about_self;
    route.starts_with("/sso") || read || leave
}

/// Refuses a team's routes to a member who has to sign in with the company first. Every new route is covered unless
/// `stays_open` names it.
pub async fn require_company_sign_in(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    path: MatchedPath,
    params: RawPathParams,
    req: Request,
    next: Next,
) -> Response {
    // The decoded parameter, as the handler reads it: the raw path may have it percent-encoded.
    let param = |name: &str| params.iter().find(|(key, _)| *key == name).and_then(|(_, value)| value.parse::<Uuid>().ok());
    let (Some(route), Some(team_id)) = (path.as_str().strip_prefix(TEAM_ROUTES), param("team_id")) else {
        return next.run(req).await;
    };
    if stays_open(req.method(), route, param("user_id") == Some(auth.0)) {
        return next.run(req).await;
    }
    let refusal = match closed_teams(&pool, auth.0, &[team_id]).await {
        Ok(closed) if closed.is_empty() => return next.run(req).await,
        Ok(_) => coded_error(StatusCode::FORBIDDEN, "COMPANY_SIGN_IN_NEEDED"),
        Err(status) => status.into_response(),
    };
    drain_body(req).await;
    refusal
}

#[derive(Debug, sqlx::FromRow)]
pub struct Domain {
    pub domain: String,
    pub token: String,
    pub verified_at: Option<DateTime<Utc>>,
}

impl Domain {
    pub fn record_name(&self) -> String {
        format!("_voltius.{}", self.domain)
    }

    pub fn record_value(&self) -> String {
        format!("voltius-verify={}", self.token)
    }
}

/// Marks the domain verified. A team that verified it before loses it once its own record is gone from `records`;
/// while that record is still there this is a unique violation.
pub async fn verify(pool: &PgPool, team_id: Uuid, domain: &str, records: &[String]) -> Result<DateTime<Utc>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE team_sso_domains SET verified_at = NULL
         WHERE domain = $1 AND team_id <> $2 AND verified_at IS NOT NULL AND NOT ('voltius-verify=' || token = ANY($3))",
    )
    .bind(domain)
    .bind(team_id)
    .bind(records)
    .execute(&mut *tx)
    .await?;
    let verified_at = sqlx::query_scalar(
        "UPDATE team_sso_domains SET verified_at = now() WHERE team_id = $1 AND domain = $2 RETURNING verified_at",
    )
    .bind(team_id)
    .bind(domain)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(verified_at)
}
