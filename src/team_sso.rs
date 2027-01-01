//! A team's own OpenID Connect provider on the hosted service, and the email domains it proved it runs.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, PgPool};
use tracing::info;
use uuid::Uuid;

use crate::external_auth::{ExternalAuth, Identity};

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

/// Marks the domain verified. A team that verified it before loses it once its own record is gone from `records`;
/// while that record is still there this is a unique violation.
pub async fn verify(pool: &PgPool, team_id: Uuid, domain: &str, records: &[String]) -> Result<DateTime<Utc>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let former: Option<Uuid> = sqlx::query_scalar(
        "UPDATE team_sso_domains SET verified_at = NULL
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
        "UPDATE team_sso_domains SET verified_at = now(), missing_since = NULL WHERE team_id = $1 AND domain = $2 RETURNING verified_at",
    )
    .bind(team_id)
    .bind(domain)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(verified_at)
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
                 verified_at = CASE WHEN $4 OR missing_since IS NULL OR missing_since > now() - interval '7 days' THEN verified_at END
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
