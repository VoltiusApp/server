//! A team's own OpenID Connect provider on the hosted service, and the email domains it proved it runs.

use std::time::Duration;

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
use tracing::{error, info};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::body_drain::drain_body;
use crate::email::{send_company_domain_email, DomainWarning};
use crate::external_auth::{db_failure, ExternalAuth, Identity};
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
        "INSERT INTO team_sso_members (team_id, user_id, subject, email)
         SELECT s.team_id, $2, $3, $4 FROM team_sso s WHERE s.team_id = $1
         ON CONFLICT (team_id, user_id) DO UPDATE SET subject = EXCLUDED.subject, email = EXCLUDED.email, signed_in_at = now()",
    )
    .bind(team_id)
    .bind(user_id)
    .bind(&identity.subject)
    .bind(&identity.email)
    .execute(conn)
    .await?;
    Ok(())
}

/// Takes back what the company said about this account, so its identity can go to another one.
pub async fn forget_member(conn: &mut PgConnection, provider: &str, user_id: Uuid) -> Result<u64, sqlx::Error> {
    let Some(team_id) = team_of(provider) else { return Ok(0) };
    let forgotten = sqlx::query("DELETE FROM team_sso_members WHERE team_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(forgotten.rows_affected())
}

/// Ends the sign-ins still under way, which carry what the provider could say when they started.
pub async fn end_pending(conn: &mut PgConnection, team_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM external_sign_ins WHERE provider = $1").bind(provider_name(team_id)).execute(conn).await?;
    Ok(())
}

/// Drops what the previous provider vouched for, sign-ins still under way included.
pub async fn forget_sign_ins(conn: &mut PgConnection, team_id: Uuid) -> Result<(), sqlx::Error> {
    end_pending(&mut *conn, team_id).await?;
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

/// The members of one team whose access waits for their company sign-in.
pub async fn members_kept_out(pool: &PgPool, team_id: Uuid) -> Result<Vec<Uuid>, StatusCode> {
    sqlx::query_scalar(&format!(
        "SELECT user_id FROM ({MEMBER_STANDINGS} WHERE tm.team_id = $1) standing WHERE required AND NOT admitted"
    ))
    .bind(team_id)
    .fetch_all(pool)
    .await
    .map_err(|err| db_failure(err).0)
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

pub const SIGN_IN_NEEDED: &str = "COMPANY_SIGN_IN_NEEDED";

const TEAM_ROUTES: &str = "/v1/teams/{team_id}";

/// What the app needs to show the team and to let its member sign in or leave. The provider's settings check for an
/// Owner themselves, who is never kept out.
fn stays_open(method: &Method, route: &str, about_self: bool) -> bool {
    match route {
        "/sso/enter" => true,
        "/policy" | "/members" | "/members/{user_id}/roles" | "/roles" => method.is_safe(),
        "/members/{user_id}" => method == Method::DELETE && about_self,
        _ => false,
    }
}

/// Refuses a team's routes to a member who has to sign in with the company first. Every new team route behind
/// the shared sign-in check is covered unless `stays_open` names it; what a device reports to the audit log is not.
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
        Ok(_) => coded_error(StatusCode::FORBIDDEN, SIGN_IN_NEEDED),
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
    /// Since when a verified domain's record can't be found any more.
    pub missing_since: Option<DateTime<Utc>>,
}

impl Domain {
    pub fn record_name(&self) -> String {
        format!("_voltius.{}", self.domain)
    }

    pub fn record_value(&self) -> String {
        format!("voltius-verify={}", self.token)
    }
}

/// Tells the owners in their audit log: nobody in the team did this.
async fn domain_lost(conn: &mut PgConnection, team_id: Uuid, domain: &str) -> Result<(), sqlx::Error> {
    end_pending(&mut *conn, team_id).await?;
    sqlx::query(
        "INSERT INTO audit_logs (team_id, action, source, target_type, target_id, metadata)
         VALUES ($1, 'team.company_domain_lost', 'system', 'team', $2, jsonb_build_object('domain', $3::text))",
    )
    .bind(team_id)
    .bind(team_id.to_string())
    .bind(domain)
    .execute(conn)
    .await?;
    Ok(())
}

/// The owners whose address is confirmed and takes mail.
async fn owner_addresses(pool: &PgPool, team_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT u.email FROM users u JOIN team_members tm ON tm.user_id = u.id
         WHERE tm.team_id = $1 AND u.email_verified AND u.email_undeliverable_at IS NULL AND NOT u.is_banned AND u.deleted_at IS NULL
           AND EXISTS (SELECT 1 FROM team_member_roles mr JOIN team_roles r ON r.id = mr.role_id
                       WHERE mr.team_id = tm.team_id AND mr.user_id = tm.user_id AND r.is_builtin AND r.name = 'owner')",
    )
    .bind(team_id)
    .fetch_all(pool)
    .await
}

#[derive(sqlx::FromRow)]
struct Owed {
    team_id: Uuid,
    team: String,
    owed_warning: String,
    #[sqlx(flatten)]
    domain: Domain,
}

/// Emails the owners what they have to know about their domains. A warning nobody could be sent stays for the next run.
pub async fn send_owed_warnings(pool: &PgPool) -> Result<(), sqlx::Error> {
    let owed: Vec<Owed> = sqlx::query_as(
        "SELECT d.team_id, t.name AS team, d.owed_warning, d.domain, d.token, d.verified_at, d.missing_since
         FROM team_sso_domains d JOIN teams t ON t.id = d.team_id WHERE d.owed_warning IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    for Owed { team_id, team, owed_warning, domain } in owed {
        let warning = match (owed_warning.as_str(), domain.missing_since) {
            ("missing", Some(since)) => DomainWarning::Missing {
                record_name: domain.record_name(),
                record_value: domain.record_value(),
                until: since + chrono::Duration::days(7),
            },
            ("taken", _) => DomainWarning::Taken,
            _ => DomainWarning::Lost,
        };
        let addresses = owner_addresses(pool, team_id).await?;
        let mut failed = 0;
        for address in &addresses {
            if let Err(e) = send_company_domain_email(address, &team, &domain.domain, &warning).await {
                error!(error = %e, team_id = %team_id, "Failed to send a company domain warning");
                failed += 1;
            }
        }
        if addresses.is_empty() || failed < addresses.len() {
            sqlx::query("UPDATE team_sso_domains SET owed_warning = NULL WHERE team_id = $1 AND domain = $2 AND owed_warning = $3")
                .bind(team_id)
                .bind(&domain.domain)
                .bind(&owed_warning)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

/// Marks the domain verified, and says whether another team lost it. A team that verified it before loses it once its own record is gone from `records`;
/// while that record is still there this is a unique violation.
pub async fn verify(pool: &PgPool, team_id: Uuid, domain: &str, records: &[String]) -> Result<(DateTime<Utc>, bool), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let former: Option<Uuid> = sqlx::query_scalar(
        "UPDATE team_sso_domains SET verified_at = NULL, owed_warning = 'taken'
         WHERE domain = $1 AND team_id <> $2 AND verified_at IS NOT NULL AND NOT ('voltius-verify=' || token = ANY($3))
         RETURNING team_id",
    )
    .bind(domain)
    .bind(team_id)
    .bind(records)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(former) = former {
        domain_lost(&mut tx, former, domain).await?;
    }
    let verified_at = sqlx::query_scalar(
        "UPDATE team_sso_domains SET verified_at = now(), missing_since = NULL, owed_warning = NULL WHERE team_id = $1 AND domain = $2 RETURNING verified_at",
    )
    .bind(team_id)
    .bind(domain)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((verified_at, former.is_some()))
}

pub const RECHECK_EVERY: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(sqlx::FromRow)]
struct Held {
    team_id: Uuid,
    #[sqlx(flatten)]
    domain: Domain,
}

/// A domain may be sold or given up, so its record has to stay. One that is gone for a week no longer counts; a
/// lookup that fails says nothing.
pub async fn recheck_domains(pool: &PgPool, external: &ExternalAuth) -> Result<(), sqlx::Error> {
    let held: Vec<Held> =
        sqlx::query_as("SELECT team_id, domain, token, verified_at, missing_since FROM team_sso_domains WHERE verified_at IS NOT NULL")
            .fetch_all(pool)
            .await?;
    for Held { team_id, domain } in held {
        let Ok(records) = external.txt_records(&domain.record_name()).await else { continue };
        let mut tx = pool.begin().await?;
        let lost: Option<bool> = sqlx::query_scalar(
            "UPDATE team_sso_domains SET
                 missing_since = CASE WHEN $4 THEN NULL ELSE COALESCE(missing_since, now()) END,
                 verified_at = CASE WHEN $4 OR missing_since IS NULL OR missing_since > now() - interval '7 days' THEN verified_at END,
                 owed_warning = CASE WHEN $4 THEN NULL
                                     WHEN missing_since IS NULL THEN 'missing'
                                     WHEN missing_since > now() - interval '7 days' THEN owed_warning
                                     ELSE 'lost' END
             WHERE team_id = $1 AND domain = $2 AND token = $3 AND verified_at IS NOT NULL
             RETURNING verified_at IS NULL",
        )
        .bind(team_id)
        .bind(&domain.domain)
        .bind(&domain.token)
        .bind(records.contains(&domain.record_value()))
        .fetch_optional(&mut *tx)
        .await?;
        if lost == Some(true) {
            info!(team_id = %team_id, domain = %domain.domain, "A company's domain no longer counts: its record is gone");
            domain_lost(&mut tx, team_id, &domain.domain).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}
