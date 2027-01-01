use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::enrollment::{email_domain, join_by_company, mint_secret, normalize_domains, RedeemResponse};
use crate::external_auth::{self, db_failure, ExternalAuth};
use crate::rate_limit::{check_budget, EnrollmentRedeemRateLimiter};
use crate::routes::team_grants::validate_public_key;
use crate::routes::team_policy::announce;
use crate::routes::ApiError;
use crate::sync_notifier::SyncNotifier;
use crate::team_authority::holds_owner_role;
use crate::team_plan::require_granular;
use crate::team_sso::{self, Company, Domain};

const MAX_DOMAINS: i64 = 20;
const MAX_NAME_CHARS: usize = 40;
const MAX_CREDENTIAL_LEN: usize = 2048;

/// Whoever controls the provider decides who enters the team, so only an Owner may set it.
async fn require_owner(pool: &PgPool, team_id: Uuid, user_id: Uuid) -> Result<(), StatusCode> {
    if holds_owner_role(pool, team_id, user_id).await? { Ok(()) } else { Err(StatusCode::FORBIDDEN) }
}

/// Every change but a removal: an Owner, on the Business plan.
async fn require_may_configure(pool: &PgPool, team_id: Uuid, user_id: Uuid) -> Result<(), StatusCode> {
    require_owner(pool, team_id, user_id).await?;
    require_granular(pool, team_id, false).await
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Provider {
    pub issuer: String,
    pub client_id: String,
    pub name: String,
    pub auto_join: bool,
}

#[derive(Debug, Serialize)]
pub struct DomainView {
    pub domain: String,
    pub record_name: String,
    pub record_value: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub missing_since: Option<DateTime<Utc>>,
}

impl From<Domain> for DomainView {
    fn from(domain: Domain) -> Self {
        Self {
            record_name: domain.record_name(),
            record_value: domain.record_value(),
            domain: domain.domain,
            verified_at: domain.verified_at,
            missing_since: domain.missing_since,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CompanySignIn {
    pub redirect_url: String,
    pub provider: Option<Provider>,
    pub domains: Vec<DomainView>,
}

pub async fn get(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(external): Extension<ExternalAuth>,
    Path(team_id): Path<Uuid>,
) -> Result<Json<CompanySignIn>, ApiError> {
    require_owner(&pool, team_id, auth.0).await?;
    let provider = sqlx::query_as("SELECT issuer, client_id, name, auto_join FROM team_sso WHERE team_id = $1")
        .bind(team_id)
        .fetch_optional(&pool)
        .await
        .map_err(db_failure)?;
    let domains: Vec<Domain> =
        sqlx::query_as("SELECT domain, token, verified_at, missing_since FROM team_sso_domains WHERE team_id = $1 ORDER BY created_at, domain")
            .bind(team_id)
            .fetch_all(&pool)
            .await
            .map_err(db_failure)?;
    Ok(Json(CompanySignIn {
        redirect_url: external.company_callback()?.to_string(),
        provider,
        domains: domains.into_iter().map(Into::into).collect(),
    }))
}

#[derive(Deserialize)]
pub struct SetProvider {
    pub issuer: String,
    pub client_id: String,
    /// Left out to keep the stored one.
    #[serde(default)]
    pub client_secret: Option<String>,
    pub name: String,
}

fn filled(value: &str, max_chars: usize) -> Result<String, StatusCode> {
    let value = value.trim();
    let fits = !value.is_empty() && value.chars().count() <= max_chars && !value.chars().any(char::is_control);
    fits.then(|| value.to_string()).ok_or(StatusCode::BAD_REQUEST)
}

pub async fn set(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(external): Extension<ExternalAuth>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<SetProvider>,
) -> Result<StatusCode, ApiError> {
    require_may_configure(&pool, team_id, auth.0).await?;
    let issuer = filled(&body.issuer, MAX_CREDENTIAL_LEN)?.trim_end_matches('/').to_string();
    let client_id = filled(&body.client_id, MAX_CREDENTIAL_LEN)?;
    let name = filled(&body.name, MAX_NAME_CHARS)?;
    let secret = body.client_secret.as_deref().map(|secret| filled(secret, MAX_CREDENTIAL_LEN)).transpose()?;
    let sealed = external.check_company(&issuer, secret.as_deref().unwrap_or_default()).await?;

    let mut tx = pool.begin().await.map_err(db_failure)?;
    let previous: Option<(String, String, String)> =
        sqlx::query_as("SELECT issuer, client_id, client_secret FROM team_sso WHERE team_id = $1 FOR UPDATE")
            .bind(team_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_failure)?;
    // The stored secret must never go to an address it was not entered for.
    let kept = previous.as_ref().filter(|(at, id, _)| *at == issuer && *id == client_id).map(|(_, _, sealed)| sealed.clone());
    let sealed = match (secret, kept) {
        (Some(_), _) => sealed,
        (None, Some(kept)) => kept,
        (None, None) => return Err(ApiError::coded(StatusCode::BAD_REQUEST, "COMPANY_SECRET_NEEDED")),
    };
    if previous.is_some_and(|(at, _, _)| at != issuer) {
        team_sso::forget_sign_ins(&mut tx, team_id).await.map_err(db_failure)?;
    }
    sqlx::query(
        "INSERT INTO team_sso (team_id, issuer, client_id, client_secret, name) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (team_id) DO UPDATE SET issuer = EXCLUDED.issuer, client_id = EXCLUDED.client_id,
             client_secret = EXCLUDED.client_secret, name = EXCLUDED.name",
    )
    .bind(team_id)
    .bind(&issuer)
    .bind(&client_id)
    .bind(&sealed)
    .bind(&name)
    .execute(&mut *tx)
    .await
    .map_err(db_failure)?;
    tx.commit().await.map_err(db_failure)?;
    let metadata = json!({ "issuer": issuer, "name": name });
    announce(&pool, &notifier, team_id, auth.0, "team.company_sign_in_set", Some(metadata)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ChangeSettings {
    pub auto_join: bool,
}

pub async fn change(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<ChangeSettings>,
) -> Result<StatusCode, ApiError> {
    require_owner(&pool, team_id, auth.0).await?;
    require_granular(&pool, team_id, !body.auto_join).await?;
    let changed = sqlx::query("UPDATE team_sso SET auto_join = $2 WHERE team_id = $1")
        .bind(team_id)
        .bind(body.auto_join)
        .execute(&pool)
        .await
        .map_err(db_failure)?;
    if changed.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND.into());
    }
    let metadata = json!({ "auto_join": body.auto_join });
    announce(&pool, &notifier, team_id, auth.0, "team.company_sign_in_changed", Some(metadata)).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(team_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_owner(&pool, team_id, auth.0).await?;
    let mut tx = pool.begin().await.map_err(db_failure)?;
    team_sso::forget_sign_ins(&mut tx, team_id).await.map_err(db_failure)?;
    let removed = sqlx::query("DELETE FROM team_sso WHERE team_id = $1").bind(team_id).execute(&mut *tx).await.map_err(db_failure)?;
    tx.commit().await.map_err(db_failure)?;
    if removed.rows_affected() == 1 {
        announce(&pool, &notifier, team_id, auth.0, "team.company_sign_in_removed", None).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct AddDomain {
    pub domain: String,
}

fn one_domain(domain: String) -> Result<String, ApiError> {
    let normalized = normalize_domains(&[domain]).ok().and_then(|mut domains| domains.pop());
    normalized.ok_or(ApiError::coded(StatusCode::BAD_REQUEST, "COMPANY_DOMAIN_INVALID"))
}

pub async fn add_domain(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<AddDomain>,
) -> Result<Json<DomainView>, ApiError> {
    require_may_configure(&pool, team_id, auth.0).await?;
    let domain = one_domain(body.domain)?;
    let (configured, held): (bool, i64) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM team_sso WHERE team_id = $1),
                (SELECT COUNT(*) FROM team_sso_domains WHERE team_id = $1 AND domain <> $2)",
    )
    .bind(team_id)
    .bind(&domain)
    .fetch_one(&pool)
    .await
    .map_err(db_failure)?;
    if !configured {
        return Err(StatusCode::NOT_FOUND.into());
    }
    if held >= MAX_DOMAINS {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, "COMPANY_TOO_MANY_DOMAINS"));
    }
    let added: Domain = sqlx::query_as(
        "INSERT INTO team_sso_domains (team_id, domain, token) VALUES ($1, $2, $3)
         ON CONFLICT (team_id, domain) DO UPDATE SET domain = EXCLUDED.domain
         RETURNING domain, token, verified_at, missing_since",
    )
    .bind(team_id)
    .bind(&domain)
    .bind(mint_secret())
    .fetch_one(&pool)
    .await
    .map_err(db_failure)?;
    Ok(Json(added.into()))
}

/// Looks the record up now. An answer without `verified_at` means it is not there yet.
pub async fn check_domain(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(external): Extension<ExternalAuth>,
    Path((team_id, domain)): Path<(Uuid, String)>,
) -> Result<Json<DomainView>, ApiError> {
    require_may_configure(&pool, team_id, auth.0).await?;
    let domain = one_domain(domain)?;
    let mut asked: Domain =
        sqlx::query_as("SELECT domain, token, verified_at, missing_since FROM team_sso_domains WHERE team_id = $1 AND domain = $2")
            .bind(team_id)
            .bind(&domain)
            .fetch_optional(&pool)
            .await
            .map_err(db_failure)?
            .ok_or(StatusCode::NOT_FOUND)?;
    if asked.verified_at.is_none() || asked.missing_since.is_some() {
        let records = external.txt_records(&asked.record_name()).await?;
        if records.contains(&asked.record_value()) {
            let verified = team_sso::verify(&pool, team_id, &domain, &records).await.map_err(|err| match err {
                sqlx::Error::Database(e) if e.is_unique_violation() => ApiError::coded(StatusCode::CONFLICT, "COMPANY_DOMAIN_IN_USE"),
                other => db_failure(other),
            })?;
            (asked.verified_at, asked.missing_since) = (Some(verified), None);
            announce(&pool, &notifier, team_id, auth.0, "team.company_domain_verified", Some(json!({ "domain": domain }))).await;
        }
    }
    Ok(Json(asked.into()))
}

pub async fn remove_domain(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path((team_id, domain)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    require_owner(&pool, team_id, auth.0).await?;
    let domain = one_domain(domain)?;
    let mut tx = pool.begin().await.map_err(db_failure)?;
    let removed = sqlx::query("DELETE FROM team_sso_domains WHERE team_id = $1 AND domain = $2")
        .bind(team_id)
        .bind(&domain)
        .execute(&mut *tx)
        .await
        .map_err(db_failure)?;
    team_sso::end_pending(&mut tx, team_id).await.map_err(db_failure)?;
    tx.commit().await.map_err(db_failure)?;
    if removed.rows_affected() == 1 {
        announce(&pool, &notifier, team_id, auth.0, "team.company_domain_removed", Some(json!({ "domain": domain }))).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct FindRequest {
    pub email: String,
}

/// Which company signs this work address in.
pub async fn find(
    State(pool): State<PgPool>,
    Extension(external): Extension<ExternalAuth>,
    Json(body): Json<FindRequest>,
) -> Result<Json<Company>, ApiError> {
    external.company_callback()?;
    let domain = email_domain(&crate::email::normalize(&body.email)).ok_or(StatusCode::BAD_REQUEST)?;
    let found = team_sso::for_domain(&pool, &domain).await.map_err(db_failure)?;
    found.map(Json).ok_or(ApiError::coded(StatusCode::NOT_FOUND, "COMPANY_NOT_FOUND"))
}

#[derive(Deserialize)]
pub struct EnterRequest {
    /// From a company sign-in made inside an open session. Left out right after signing in with the company.
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
}

pub async fn enter(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(EnrollmentRedeemRateLimiter(limiter)): Extension<EnrollmentRedeemRateLimiter>,
    Path(team_id): Path<Uuid>,
    Json(body): Json<EnterRequest>,
) -> Result<Json<RedeemResponse>, ApiError> {
    check_budget(&limiter, auth.0, "company_enter").await?;
    validate_public_key(body.public_key.as_deref())?;
    if let Some(ticket) = &body.ticket {
        external_auth::confirm_company(&pool, ticket, team_id, auth.0).await?;
    }
    let outcome = join_by_company(&pool, &notifier, team_id, auth.0, body.public_key.as_deref()).await?;
    Ok(Json(RedeemResponse { outcome, team_id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{PendingReason, RedeemOutcome};
    use crate::routes::external_auth::tests::{fake_provider, finish_code, link_to, sign_in_at, ticket, TXT_RECORDS};
    use crate::routes::external_auth::Finished;
    use crate::team_sso::provider_name;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        add_member, grant_builtin_role, seed_team_with_roles, seed_user, seed_user_with_credentials, set_user_seats, set_user_tier,
        team_audit_count, BillingMode,
    };

    struct Case {
        pool: PgPool,
        external: ExternalAuth,
        owner: Uuid,
        team: Uuid,
        domain: String,
    }

    async fn team(pool: &PgPool, external: &ExternalAuth) -> Case {
        let owner = seed_user(pool).await;
        set_user_tier(pool, owner, "business").await;
        set_user_seats(pool, owner, 5).await;
        let team = seed_team_with_roles(pool, owner).await;
        Case { pool: pool.clone(), external: external.clone(), owner, team, domain: format!("{}.test", Uuid::new_v4().simple()) }
    }

    fn provider(issuer: &str, secret: Option<&str>) -> SetProvider {
        SetProvider { issuer: issuer.into(), client_id: "client".into(), client_secret: secret.map(Into::into), name: "Acme".into() }
    }

    impl Case {
        async fn set(&self, user: Uuid, body: SetProvider) -> Result<StatusCode, ApiError> {
            let (pool, external) = (State(self.pool.clone()), Extension(self.external.clone()));
            set(pool, Extension(AuthUser(user)), Extension(SyncNotifier::new()), external, Path(self.team), Json(body)).await
        }

        async fn add_domain(&self) -> DomainView {
            let body = AddDomain { domain: self.domain.clone() };
            add_domain(State(self.pool.clone()), Extension(AuthUser(self.owner)), Path(self.team), Json(body)).await.unwrap().0
        }

        async fn check(&self) -> Result<DomainView, ApiError> {
            let (pool, external) = (State(self.pool.clone()), Extension(self.external.clone()));
            let path = Path((self.team, self.domain.clone()));
            check_domain(pool, Extension(AuthUser(self.owner)), Extension(SyncNotifier::new()), external, path).await.map(|view| view.0)
        }

        async fn publish(&self) {
            let added = self.add_domain().await;
            TXT_RECORDS.lock().unwrap().entry(added.record_name).or_default().push(added.record_value);
        }

        async fn find(&self) -> Result<Company, ApiError> {
            let body = FindRequest { email: format!("Ada@{}", self.domain) };
            find(State(self.pool.clone()), Extension(self.external.clone()), Json(body)).await.map(|found| found.0)
        }

        async fn sign_in(&self, subject: &str) -> Finished {
            let email = format!("{subject}@{}", self.domain);
            let back = sign_in_at(&self.pool, &self.external, &provider_name(self.team), |claims| {
                claims["sub"] = json!(subject);
                claims["email"] = json!(email);
            })
            .await;
            finish_code(&self.pool, &back["c"]).await
        }

        async fn enter(&self, user: Uuid, ticket: Option<String>) -> Result<RedeemOutcome, ApiError> {
            let limiter = EnrollmentRedeemRateLimiter(crate::rate_limit::RateLimiter::new(100, std::time::Duration::from_secs(60)));
            let body = EnterRequest { ticket, public_key: None };
            let pool = State(self.pool.clone());
            enter(pool, Extension(AuthUser(user)), Extension(SyncNotifier::new()), Extension(limiter), Path(self.team), Json(body))
                .await
                .map(|entered| entered.0.outcome)
        }

        /// An account that signed in with the company, as the app links it.
        async fn employee(&self, subject: &str) -> Uuid {
            let user = seed_user_with_credentials(&self.pool, Uuid::new_v4(), "key").await;
            assert_eq!(link_to(&self.pool, user, "key", ticket(self.sign_in(subject).await)).await, StatusCode::NO_CONTENT);
            user
        }
    }

    async fn ready(pool: &PgPool) -> Case {
        let case = team(pool, &fake_provider().await).await;
        let issuer = case.external.oidc_issuer().unwrap().to_string();
        case.set(case.owner, provider(&issuer, Some("secret"))).await.unwrap();
        case.publish().await;
        assert!(case.check().await.unwrap().verified_at.is_some());
        case
    }

    fn refusal(result: Result<impl std::fmt::Debug, ApiError>) -> (StatusCode, Option<&'static str>) {
        let ApiError(status, code) = result.unwrap_err();
        (status, code)
    }

    #[tokio::test]
    async fn only_an_owner_on_business_sets_the_provider_and_the_secret_stays_inside() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = team(&pool, &fake_provider().await).await;
        let issuer = case.external.oidc_issuer().unwrap().to_string();
        let manager = seed_user(&pool).await;
        add_member(&pool, case.team, manager).await;
        grant_builtin_role(&pool, case.team, manager, "manager").await;
        assert_eq!(refusal(case.set(manager, provider(&issuer, Some("secret"))).await).0, StatusCode::FORBIDDEN);
        assert_eq!(refusal(case.set(case.owner, provider(&issuer, None)).await).1, Some("COMPANY_SECRET_NEEDED"));
        assert_eq!(refusal(case.set(case.owner, provider("ftp://acme.test", Some("s"))).await).1, Some("COMPANY_ISSUER_INVALID"));
        assert_eq!(
            refusal(case.set(case.owner, provider("http://127.0.0.1:1", Some("s"))).await).1,
            Some("EXTERNAL_PROVIDER_UNREACHABLE")
        );

        case.set(case.owner, provider(&issuer, Some("secret"))).await.unwrap();
        case.set(case.owner, provider(&issuer, None)).await.expect("the stored secret is kept");
        let another = fake_provider().await;
        let moved = provider(another.oidc_issuer().unwrap(), None);
        assert_eq!(refusal(case.set(case.owner, moved).await).1, Some("COMPANY_SECRET_NEEDED"));
        assert_eq!(team_audit_count(&pool, case.team, "team.company_sign_in_set").await, 2);

        let view = get(State(pool.clone()), Extension(AuthUser(case.owner)), Extension(case.external.clone()), Path(case.team)).await.unwrap().0;
        assert_eq!(view.redirect_url, "https://api.voltius.test/v1/auth/external/callback");
        assert!(!serde_json::to_string(&view).unwrap().contains("secret"));
        let stored: String =
            sqlx::query_scalar("SELECT client_secret FROM team_sso WHERE team_id = $1").bind(case.team).fetch_one(&pool).await.unwrap();
        assert_ne!(stored, "secret");

        set_user_tier(&pool, case.owner, "teams").await;
        assert_eq!(refusal(case.set(case.owner, provider(&issuer, Some("secret"))).await).0, StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn self_hosted_servers_keep_to_the_operators_provider() {
        let _env = BillingMode::self_hosted();
        let pool = test_pool_or_skip!();
        let case = team(&pool, &fake_provider().await).await;
        assert!(!case.external.offers_companies());
        assert_eq!(refusal(case.find().await).1, Some("COMPANY_SIGN_IN_UNAVAILABLE"));
    }

    #[tokio::test]
    async fn a_domain_counts_once_its_record_is_there_and_moves_when_the_record_does() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = team(&pool, &fake_provider().await).await;
        let issuer = case.external.oidc_issuer().unwrap().to_string();
        case.set(case.owner, provider(&issuer, Some("secret"))).await.unwrap();
        let added = case.add_domain().await;
        assert_eq!(added.record_name, format!("_voltius.{}", case.domain));
        assert_eq!(case.add_domain().await.record_value, added.record_value);
        assert!(case.check().await.unwrap().verified_at.is_none());
        assert_eq!(refusal(case.find().await).1, Some("COMPANY_NOT_FOUND"));
        case.publish().await;
        assert!(case.check().await.unwrap().verified_at.is_some());
        assert_eq!(case.find().await.unwrap(), Company { provider: provider_name(case.team), name: "Acme".into() });

        let rival = Case { domain: case.domain.clone(), ..team(&pool, &case.external).await };
        rival.set(rival.owner, provider(&issuer, Some("secret"))).await.unwrap();
        rival.publish().await;
        assert_eq!(refusal(rival.check().await).1, Some("COMPANY_DOMAIN_IN_USE"));
        TXT_RECORDS.lock().unwrap().get_mut(&added.record_name).unwrap().retain(|value| *value != added.record_value);
        assert!(rival.check().await.unwrap().verified_at.is_some());
        assert_eq!(rival.find().await.unwrap().provider, provider_name(rival.team));
        assert_eq!(team_audit_count(&pool, case.team, "team.company_domain_lost").await, 1);
        assert_eq!(team_audit_count(&pool, rival.team, "team.company_domain_lost").await, 0);
    }

    #[test]
    fn a_name_that_is_no_domain_is_refused_with_a_reason() {
        assert_eq!(refusal(one_domain("acme".into())), (StatusCode::BAD_REQUEST, Some("COMPANY_DOMAIN_INVALID")));
        assert_eq!(one_domain("Acme.example".into()).unwrap(), "acme.example");
    }

    #[tokio::test]
    async fn the_provider_speaks_only_for_its_own_domains() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        for email in ["ada@elsewhere.test".to_string(), format!("ada@sub.{}", case.domain)] {
            let back = sign_in_at(&pool, &case.external, &provider_name(case.team), |claims| claims["email"] = json!(email)).await;
            assert_eq!(back["e"], "email_domain");
        }
        assert!(matches!(case.sign_in("new").await, Finished::New { .. }));
    }

    #[tokio::test]
    async fn an_employee_joins_while_a_seat_is_free_and_waits_otherwise() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        set_user_seats(&pool, case.owner, 2).await;
        let first = case.employee("ada").await;
        assert_eq!(case.enter(first, None).await.unwrap(), RedeemOutcome::Admitted);
        assert_eq!(case.enter(first, None).await.unwrap(), RedeemOutcome::Member);
        let second = case.employee("bob").await;
        assert_eq!(case.enter(second, None).await.unwrap(), RedeemOutcome::Pending(PendingReason::SeatLimit));
    }

    #[tokio::test]
    async fn someone_removed_comes_back_only_with_an_approval() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let user = case.employee("ada").await;
        assert_eq!(case.enter(user, None).await.unwrap(), RedeemOutcome::Admitted);
        sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2").bind(case.team).bind(user).execute(&pool).await.unwrap();
        assert!(matches!(case.sign_in("ada").await, Finished::Known { .. }));
        assert_eq!(case.enter(user, None).await.unwrap(), RedeemOutcome::Pending(PendingReason::Approval));
    }

    #[tokio::test]
    async fn someone_removed_before_the_company_signed_them_in_needs_an_approval_too() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let user = seed_user_with_credentials(&pool, Uuid::new_v4(), "key").await;
        add_member(&pool, case.team, user).await;
        sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2").bind(case.team).bind(user).execute(&pool).await.unwrap();
        let issuer = case.external.oidc_issuer().unwrap().to_string();
        remove(State(pool.clone()), Extension(AuthUser(case.owner)), Extension(SyncNotifier::new()), Path(case.team)).await.unwrap();
        case.set(case.owner, provider(&issuer, Some("secret"))).await.unwrap();
        case.publish().await;
        case.check().await.unwrap();
        let proof = ticket(case.sign_in("ada").await);
        assert_eq!(case.enter(user, Some(proof)).await.unwrap(), RedeemOutcome::Pending(PendingReason::Approval));
    }

    #[tokio::test]
    async fn someone_turned_down_does_not_get_in_by_asking_again() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let user = case.employee("ada").await;
        sqlx::query("INSERT INTO team_join_requests (team_id, user_id, status) VALUES ($1, $2, 'denied')")
            .bind(case.team)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(case.enter(user, None).await.unwrap(), RedeemOutcome::Pending(PendingReason::Approval));
    }

    #[tokio::test]
    async fn the_company_gives_the_default_role_even_to_someone_waiting_with_a_token() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let user = case.employee("ada").await;
        let token: Uuid = sqlx::query_scalar(
            "INSERT INTO team_enrollment_tokens (team_id, secret_hash, role, require_approval, created_by)
             VALUES ($1, $2, 'manager', TRUE, $3) RETURNING id",
        )
        .bind(case.team)
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(case.owner)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO team_join_requests (team_id, user_id, token_id, status, reason) VALUES ($1, $2, $3, 'pending', 'approval')")
            .bind(case.team)
            .bind(user)
            .bind(token)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(case.enter(user, None).await.unwrap(), RedeemOutcome::Admitted);
        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT r.name FROM team_member_roles m JOIN team_roles r ON r.id = m.role_id WHERE m.team_id = $1 AND m.user_id = $2",
        )
        .bind(case.team)
        .bind(user)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(roles, ["member"]);
    }

    #[tokio::test]
    async fn a_domain_whose_record_stays_away_for_a_week_no_longer_counts() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let record = case.add_domain().await.record_name;
        let recheck = || async {
            team_sso::recheck_domains(&pool, &case.external).await.unwrap();
            let held = case.add_domain().await;
            (held.verified_at.is_some(), held.missing_since.is_some())
        };
        assert_eq!(recheck().await, (true, false));
        let values = TXT_RECORDS.lock().unwrap().remove(&record).unwrap();
        assert_eq!(recheck().await, (true, true));
        TXT_RECORDS.lock().unwrap().insert(record.clone(), values);
        assert_eq!(recheck().await, (true, false));

        TXT_RECORDS.lock().unwrap().remove(&record);
        recheck().await;
        sqlx::query("UPDATE team_sso_domains SET missing_since = now() - interval '8 days' WHERE team_id = $1").bind(case.team).execute(&pool).await.unwrap();
        let under_way = ticket(case.sign_in("bob").await);
        assert_eq!(team_audit_count(&pool, case.team, "team.company_domain_lost").await, 0);
        assert_eq!(recheck().await, (false, true));
        assert_eq!(team_audit_count(&pool, case.team, "team.company_domain_lost").await, 1);
        assert_eq!(refusal(case.find().await).1, Some("COMPANY_NOT_FOUND"));
        let user = seed_user_with_credentials(&pool, Uuid::new_v4(), "key").await;
        assert_eq!(link_to(&pool, user, "key", under_way).await, StatusCode::GONE);
    }

    #[tokio::test]
    async fn an_address_the_provider_never_checked_is_not_taken_back_from_anyone() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let email = format!("ada@{}", case.domain);
        let holder = seed_user(&pool).await;
        sqlx::query("UPDATE users SET email = $2, email_verified = FALSE WHERE id = $1").bind(holder).bind(&email).execute(&pool).await.unwrap();
        for (claim, expected) in [(json!(false), false), (json!("false"), false), (serde_json::Value::Null, true)] {
            let back = sign_in_at(&pool, &case.external, &provider_name(case.team), |claims| {
                claims["email"] = json!(email);
                claims["email_verified"] = claim;
            })
            .await;
            let found = finish_code(&pool, &back["c"]).await;
            assert!(matches!(found, Finished::EmailTaken { can_release, .. } if can_release == expected), "{found:?}");
        }
    }

    #[tokio::test]
    async fn an_account_that_loses_its_address_frees_the_company_identity() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let first = seed_user(&pool).await;
        add_member(&pool, case.team, first).await;
        let email = format!("ada@{}", case.domain);
        sqlx::query("UPDATE users SET email = $2, email_verified = FALSE WHERE id = $1").bind(first).bind(&email).execute(&pool).await.unwrap();
        let proof = ticket(case.sign_in("ada").await);
        case.enter(first, Some(proof)).await.unwrap();

        let mut conn = pool.acquire().await.unwrap();
        assert!(crate::user_purge::release_unverified_email(&mut conn, &email).await.unwrap());
        drop(conn);
        let second = seed_user_with_credentials(&pool, Uuid::new_v4(), "key").await;
        assert_eq!(link_to(&pool, second, "key", ticket(case.sign_in("ada").await)).await, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn disconnecting_the_company_frees_its_identity_for_another_account() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let company = provider_name(case.team);
        let linked = case.employee("ada").await;
        assert!(crate::routes::external_auth::remove(&pool, linked, &company).await.unwrap());
        assert!(!crate::routes::external_auth::remove(&pool, linked, &company).await.unwrap());

        let confirmed = seed_user(&pool).await;
        add_member(&pool, case.team, confirmed).await;
        case.enter(confirmed, Some(ticket(case.sign_in("ada").await))).await.unwrap();
        assert!(crate::routes::external_auth::remove(&pool, confirmed, &company).await.unwrap());
        case.employee("ada").await;
    }

    #[tokio::test]
    async fn joining_needs_a_recent_company_sign_in_and_the_switch_on() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let stranger = seed_user(&pool).await;
        assert_eq!(refusal(case.enter(stranger, None).await).0, StatusCode::NOT_FOUND);

        let user = case.employee("ada").await;
        let switch = |auto_join| {
            let (pool, owner) = (State(pool.clone()), Extension(AuthUser(case.owner)));
            change(pool, owner, Extension(SyncNotifier::new()), Path(case.team), Json(ChangeSettings { auto_join }))
        };
        switch(false).await.unwrap();
        assert_eq!(refusal(case.enter(user, None).await).1, Some("COMPANY_JOIN_OFF"));
        switch(true).await.unwrap();
        sqlx::query("UPDATE team_sso_members SET signed_in_at = now() - interval '2 hours' WHERE user_id = $1").bind(user).execute(&pool).await.unwrap();
        assert_eq!(refusal(case.enter(user, None).await).0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_open_session_can_confirm_the_company_without_linking_it() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let member = seed_user(&pool).await;
        add_member(&pool, case.team, member).await;
        let proof = ticket(case.sign_in("ada").await);
        assert_eq!(case.enter(member, Some(proof.clone())).await.unwrap(), RedeemOutcome::Member);
        assert_eq!(refusal(case.enter(member, Some(proof)).await).0, StatusCode::GONE);

        let other = seed_user(&pool).await;
        let found = case.sign_in("ada").await;
        assert!(matches!(&found, Finished::EmailTaken { email, can_release: false, .. } if *email == format!("{member}@test.local")));
        assert_eq!(refusal(case.enter(other, Some(ticket(found))).await).1, Some("EXTERNAL_ACCOUNT_IN_USE"));
    }

    #[tokio::test]
    async fn a_linked_identity_can_not_confirm_another_account() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        case.employee("ada").await;
        let other = seed_user(&pool).await;
        let proof = ticket(case.sign_in("ada").await);
        assert_eq!(refusal(case.enter(other, Some(proof)).await).1, Some("EXTERNAL_ACCOUNT_IN_USE"));
    }

    #[tokio::test]
    async fn removing_the_provider_ends_its_sign_ins() {
        let _env = BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let case = ready(&pool).await;
        let user = case.employee("ada").await;
        let under_way = ticket(case.sign_in("bob").await);
        remove(State(pool.clone()), Extension(AuthUser(case.owner)), Extension(SyncNotifier::new()), Path(case.team)).await.unwrap();
        assert_eq!(link_to(&pool, seed_user_with_credentials(&pool, Uuid::new_v4(), "key").await, "key", under_way).await, StatusCode::GONE);
        assert_eq!(refusal(case.find().await).1, Some("COMPANY_NOT_FOUND"));
        team_sso::sweep(&pool).await.unwrap();
        let left: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_external_identities WHERE user_id = $1").bind(user).fetch_one(&pool).await.unwrap();
        assert_eq!(left, 0);
    }
}
