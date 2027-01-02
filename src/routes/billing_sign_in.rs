//! Signing in to the web portal with a provider. It proves who someone is without their password or recovery key,
//! so it opens the billing routes and nothing else.

use axum::{
    extract::State,
    http::StatusCode,
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::{error, info};
use uuid::Uuid;

use crate::auth::jwt::{create_billing_token, PENDING_BILLING};
use crate::external_auth;
use crate::login_sessions::{self, Device};
use crate::passkeys::Passkeys;
use crate::routes::auth::{
    fetch_tier, pending_sign_in, session_db_failure, LoginOutcome, SecondFactorChallenge, TierInfo,
};
use crate::self_host;
use crate::two_factor::{self, Refusal, SecondFactorProof, SeedCipher};

pub fn routes() -> Router<PgPool> {
    Router::new()
        .route("/v1/auth/external/billing", post(sign_in))
        .route("/v1/auth/external/billing/2fa", post(second_factor))
        .route_layer(from_fn(self_host::block_when_self_hosted))
}

#[derive(Deserialize)]
pub struct SignInRequest {
    pub ticket: String,
    #[serde(default)]
    pub device: Device,
}

#[derive(Deserialize)]
pub struct SecondFactorRequest {
    pub pending_token: String,
    #[serde(default)]
    pub device: Device,
    #[serde(flatten)]
    pub proof: SecondFactorProof,
}

#[derive(Debug, Serialize)]
pub struct BillingSession {
    pub billing_token: String,
    pub email: String,
    pub email_verified: bool,
    pub tier: String,
    pub trial_ends_at: Option<i64>,
}

async fn open_session(
    pool: &PgPool,
    user_id: Uuid,
    identity: Uuid,
    tier: TierInfo,
    device: &Device,
) -> Result<BillingSession, StatusCode> {
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(session_db_failure(user_id))?;
    let sid = login_sessions::open_billing(pool, user_id, device, identity).await.map_err(|err| match err {
        sqlx::Error::Database(e) if e.is_foreign_key_violation() => StatusCode::UNAUTHORIZED,
        other => session_db_failure(user_id)(other),
    })?;
    let billing_token = create_billing_token(user_id, tier.token_version, sid).map_err(|err| {
        error!(error = %err, user_id = %user_id, "Failed to create billing token");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    info!(user_id = %user_id, "Signed in to billing with a provider");
    Ok(BillingSession {
        billing_token,
        email,
        email_verified: tier.email_verified,
        tier: tier.tier,
        trial_ends_at: tier.trial_ends_at,
    })
}

pub async fn sign_in(
    State(pool): State<PgPool>,
    Extension(cipher): Extension<SeedCipher>,
    Extension(passkeys): Extension<Passkeys>,
    Json(body): Json<SignInRequest>,
) -> Result<LoginOutcome<BillingSession>, Response> {
    let (user_id, identity) = external_auth::billing_account(&pool, &body.ticket).await.map_err(IntoResponse::into_response)?;
    let tier = fetch_tier(&pool, user_id).await.map_err(IntoResponse::into_response)?;
    let outcome = if two_factor::is_enabled(&pool, user_id).await.map_err(IntoResponse::into_response)? {
        SecondFactorChallenge::issue(&pool, &cipher, &passkeys, user_id, tier.token_version, Some(identity))
            .await
            .map(LoginOutcome::SecondFactorRequired)
    } else {
        open_session(&pool, user_id, identity, tier, &body.device).await.map(LoginOutcome::Session)
    };
    outcome.map_err(IntoResponse::into_response)
}

pub async fn second_factor(
    State(pool): State<PgPool>,
    Extension(cipher): Extension<SeedCipher>,
    Json(body): Json<SecondFactorRequest>,
) -> Result<Json<BillingSession>, Refusal> {
    let pending = pending_sign_in(&pool, &body.pending_token, &[PENDING_BILLING]).await?;
    let identity = pending.billing_identity.ok_or(StatusCode::UNAUTHORIZED)?;
    let context = two_factor::Context::Billing { pending_token: &body.pending_token };
    two_factor::verify_in(&pool, &cipher, pending.user_id, &body.proof, context).await?;
    Ok(Json(open_session(&pool, pending.user_id, identity, pending.tier, &body.device).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::auth_middleware;
    use crate::passkeys::{digest, ReturnTo};
    use crate::routes::external_auth::tests::{fake_provider, finish_code, link_to, sign_in_at, ticket};
    use crate::routes::two_factor::tests::{challenge_with, code, enrol, finish, jwt_env, unused_code, Enrolled, AUTH_KEY};
    use crate::test_pool_or_skip;
    use crate::test_support::{dead_pool, seed_user_with_credentials, BillingMode};
    use axum::{body::Body, http::Request, middleware::from_fn_with_state, Router};
    use serde_json::json;
    use tower::ServiceExt;

    /// A ticket for the person `subject` at the operator's provider.
    async fn ticket_of(pool: &PgPool, external: &external_auth::ExternalAuth, subject: &str) -> String {
        let back = sign_in_at(pool, external, "oidc", |claims| claims["sub"] = json!(subject)).await;
        ticket(finish_code(pool, &back["c"]).await)
    }

    async fn open(pool: &PgPool, ticket: String) -> Result<LoginOutcome<BillingSession>, Response> {
        let request = SignInRequest { ticket, device: Device::default() };
        sign_in(State(pool.clone()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Json(request)).await
    }

    async fn link_directly(pool: &PgPool, user_id: Uuid, provider: &str, subject: &str) {
        sqlx::query("INSERT INTO user_external_identities (user_id, provider, subject, email) VALUES ($1, $2, $3, 'a@ext.test')")
            .bind(user_id)
            .bind(provider)
            .bind(subject)
            .execute(pool)
            .await
            .unwrap();
    }

    /// An account with two-factor and the pending token its linked provider got.
    async fn challenged(pool: &PgPool) -> (Enrolled, String) {
        let external = fake_provider().await;
        let subject = Uuid::new_v4().to_string();
        let user = enrol(pool).await;
        link_directly(pool, user.uid, "oidc", &format!("{} {subject}", external.oidc_issuer().unwrap())).await;
        let ticket = ticket_of(pool, &external, &subject).await;
        let Ok(LoginOutcome::SecondFactorRequired(challenge)) = open(pool, ticket).await else {
            panic!("billing was opened without the second factor")
        };
        (user, challenge.pending_token)
    }

    async fn confirm(pool: &PgPool, pending_token: &str, proof: SecondFactorProof) -> Result<BillingSession, Refusal> {
        let request = SecondFactorRequest { pending_token: pending_token.into(), device: Device::default(), proof };
        second_factor(State(pool.clone()), Extension(SeedCipher::for_tests()), Json(request)).await.map(|Json(session)| session)
    }

    async fn status(pool: &PgPool, path: &str, token: &str) -> StatusCode {
        let app = Router::new()
            .fallback(|| async { "in" })
            .layer(from_fn_with_state(pool.clone(), auth_middleware));
        let request = Request::builder().uri(path).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap();
        app.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_linked_provider_opens_billing_and_nothing_else() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let subject = Uuid::new_v4().to_string();
        let user_id = seed_user_with_credentials(&pool, Uuid::new_v4(), AUTH_KEY).await;
        let linking = ticket_of(&pool, &external, &subject).await;
        assert_eq!(link_to(&pool, user_id, AUTH_KEY, linking).await, StatusCode::NO_CONTENT);

        let unused = ticket_of(&pool, &external, &subject).await;
        let ticket = ticket_of(&pool, &external, &subject).await;
        let Ok(LoginOutcome::Session(session)) = open(&pool, ticket.clone()).await else { panic!("no session") };
        assert_eq!(open(&pool, ticket).await.err().unwrap().status(), StatusCode::GONE);

        for path in ["/v1/billing/subscription", "/v1/billing/checkout", "/v1/promos", "/v1/promos/events"] {
            assert_eq!(status(&pool, path, &session.billing_token).await, StatusCode::OK, "{path}");
        }
        for path in ["/v1/auth/me", "/v1/auth/account", "/v1/sync/devices", "/v1/teams", "/v1/billing", "/v1/promosx"] {
            assert_eq!(status(&pool, path, &session.billing_token).await, StatusCode::UNAUTHORIZED, "{path}");
        }
        assert!(crate::auth::authenticate(&pool, &session.billing_token).await.is_err());

        sqlx::query("UPDATE users SET is_banned = TRUE WHERE id = $1").bind(user_id).execute(&pool).await.unwrap();
        assert_eq!(status(&pool, "/v1/billing/subscription", &session.billing_token).await, StatusCode::FORBIDDEN);
        assert_eq!(open(&pool, unused).await.err().unwrap().status(), StatusCode::FORBIDDEN);

        sqlx::query("UPDATE users SET is_banned = FALSE, token_version = token_version + 1 WHERE id = $1").bind(user_id).execute(&pool).await.unwrap();
        assert_eq!(status(&pool, "/v1/billing/subscription", &session.billing_token).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_account_that_is_not_linked_stays_closed() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let ticket = ticket_of(&pool, &external, &Uuid::new_v4().to_string()).await;
        assert_eq!(open(&pool, ticket).await.err().unwrap().status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn the_second_factor_is_asked_and_its_pending_token_never_opens_a_full_session() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let (user, pending) = challenged(&pool).await;
        assert_eq!(status(&pool, "/v1/billing/subscription", &pending).await, StatusCode::UNAUTHORIZED);
        assert!(finish(&pool, &pending, code(&unused_code(&pool, &user).await)).await.is_err());
        let full = challenge_with(&pool, SeedCipher::for_tests(), user.account_id).await.pending_token;
        let crossed = confirm(&pool, &full, code(&unused_code(&pool, &user).await)).await;
        assert_eq!(crossed.err(), Some(Refusal::Status(StatusCode::UNAUTHORIZED)));

        assert_eq!(confirm(&pool, &pending, SecondFactorProof::default()).await.err(), Some(Refusal::Required));
        assert_eq!(confirm(&pool, &pending, code("000000")).await.err(), Some(Refusal::Invalid));
        let session = confirm(&pool, &pending, code(&unused_code(&pool, &user).await)).await.expect("signed in");
        assert_eq!(status(&pool, "/v1/billing/subscription", &session.billing_token).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn wrong_codes_from_a_provider_never_lock_the_owner_out() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let (user, pending) = challenged(&pool).await;
        for _ in 0..5 {
            assert_eq!(confirm(&pool, &pending, code("000000")).await.err(), Some(Refusal::Invalid));
        }
        let right = unused_code(&pool, &user).await;
        assert_eq!(confirm(&pool, &pending, code(&right)).await.err(), Some(Refusal::Locked));
        let full = challenge_with(&pool, SeedCipher::for_tests(), user.account_id).await.pending_token;
        assert!(finish(&pool, &full, code(&right)).await.is_ok());
    }

    #[tokio::test]
    async fn unlinking_the_provider_ends_what_it_opened() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let (user, pending) = challenged(&pool).await;
        let session = confirm(&pool, &pending, code(&unused_code(&pool, &user).await)).await.expect("signed in");
        let listed = login_sessions::list(&pool, user.uid, None).await.unwrap();
        assert_eq!(listed.iter().filter(|s| s.billing_only).count(), 1);

        assert!(crate::routes::external_auth::remove(&pool, user.uid, "oidc").await.unwrap());
        assert_eq!(status(&pool, "/v1/billing/subscription", &session.billing_token).await, StatusCode::UNAUTHORIZED);
        let late = confirm(&pool, &pending, code(&unused_code(&pool, &user).await)).await;
        assert_eq!(late.err(), Some(Refusal::Status(StatusCode::UNAUTHORIZED)));
    }

    #[tokio::test]
    async fn a_companys_provider_never_opens_billing() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let user_id = seed_user_with_credentials(&pool, Uuid::new_v4(), AUTH_KEY).await;
        let (provider, ticket) = (format!("team:{}", Uuid::new_v4()), Uuid::new_v4().to_string());
        link_directly(&pool, user_id, &provider, "7").await;
        sqlx::query(
            "INSERT INTO external_sign_ins (provider, state_hash, app_secret_hash, pkce_verifier, nonce, return_to, subject, email, ticket_hash, expires_at)
             VALUES ($1, $2, '', '', '', '{\"kind\":\"portal\"}', '7', 'a@ext.test', $2, now() + interval '5 minutes')",
        )
        .bind(&provider)
        .bind(digest(&ticket))
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(open(&pool, ticket).await.err().unwrap().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_self_hosted_server_has_none_of_this() {
        let app = routes().with_state(dead_pool().await);
        for path in ["/v1/auth/external/billing", "/v1/auth/external/billing/2fa"] {
            let request = Request::builder().method("POST").uri(path).body(Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(request).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[tokio::test]
    async fn only_the_hosted_service_sends_the_browser_back_to_the_portal() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let start = async || external.start(&pool, "github", &digest("secret"), ReturnTo::Portal { state: "mine".into() }).await;
        assert_eq!(start().await.err().map(|e| e.0), Some(StatusCode::BAD_REQUEST));
        let _hosted = BillingMode::hosted();
        assert!(start().await.is_ok());
    }
}
