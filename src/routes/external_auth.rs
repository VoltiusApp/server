use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::device_approvals;
use crate::external_auth::{self, db_failure, Callback, ExternalAuth};
use crate::passkeys::ReturnTo;
use crate::routes::auth::require_auth_key;
use crate::routes::two_factor::StepUpRequest;
use crate::routes::ApiError;
use crate::sync_notifier::SyncNotifier;
use crate::team_sso;
use crate::two_factor::{self, Refusal, SeedCipher};

#[derive(Deserialize)]
pub struct StartRequest {
    pub provider: String,
    /// SHA-256 of a secret the app keeps; `finish` takes the secret itself.
    pub app_secret_hash: String,
    pub return_to: ReturnTo,
}

#[derive(Serialize)]
pub struct Started {
    pub url: String,
}

pub async fn start(
    State(pool): State<PgPool>,
    Extension(external): Extension<ExternalAuth>,
    Json(body): Json<StartRequest>,
) -> Result<Json<Started>, ApiError> {
    let url = external.start(&pool, &body.provider, &body.app_secret_hash, body.return_to).await?;
    Ok(Json(Started { url }))
}

pub async fn callback(
    State(pool): State<PgPool>,
    Extension(external): Extension<ExternalAuth>,
    Query(answer): Query<Callback>,
) -> Response {
    let page = match external.callback(&pool, answer).await {
        Ok(target) if target.starts_with("http://127.0.0.1:") => Redirect::to(&target).into_response(),
        Ok(target) => Html(open_app_page(&target)).into_response(),
        Err(ApiError(status, _)) => {
            (status, Html(page("This sign-in has expired. Go back to Voltius and try again."))).into_response()
        }
    };
    ([(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")], page).into_response()
}

fn page(body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>Voltius</title><body style=\"font-family:system-ui;text-align:center;padding:20vh 16px\"><p>{body}</p></body></html>"
    )
}

// A redirect to an app link is dropped by some phone browsers without a tap, so the page has a link too.
fn open_app_page(target: &str) -> String {
    let target = target.replace('&', "&amp;");
    page(&format!("<meta http-equiv=\"refresh\" content=\"0;url={target}\"><a href=\"{target}\">Open Voltius</a>"))
}

#[derive(Deserialize)]
pub struct FinishRequest {
    pub code: String,
    pub app_secret: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Finished {
    /// The provider account is linked: signing in still takes the password, the recovery key or an approval.
    Known { email: String, account_id: Uuid, uses_recovery_key: bool, ticket: String },
    New { email: String, ticket: String },
    /// `can_release`: nobody ever proved the address there and the provider just did, so registering may take it back.
    EmailTaken { email: String, account_id: Uuid, can_release: bool, ticket: String },
    RecentlyDeleted,
}

#[derive(sqlx::FromRow)]
struct Account {
    email: String,
    account_id: Uuid,
    is_banned: bool,
    deleted: bool,
    verified: bool,
    /// Set when the provider account is linked to this account.
    linked: Option<Uuid>,
    uses_recovery_key: bool,
}

pub async fn finish(State(pool): State<PgPool>, Json(body): Json<FinishRequest>) -> Result<Json<Finished>, ApiError> {
    let mut tx = pool.begin().await.map_err(db_failure)?;
    let (identity, ticket) = external_auth::redeem(&mut tx, &body.code, &body.app_secret).await?;
    // Someone whose company vouched for them in an open session has an account, maybe under another address.
    let found: Option<Account> = sqlx::query_as(
        "SELECT u.email, u.account_id, u.is_banned, u.deleted_at IS NOT NULL AS deleted,
                u.email_verified OR u.email_proven_at IS NOT NULL AS verified, i.user_id AS linked, u.uses_recovery_key
         FROM users u
         LEFT JOIN user_external_identities i ON i.user_id = u.id AND i.provider = $1 AND i.subject = $2
         LEFT JOIN team_sso_members m ON m.user_id = u.id AND m.team_id = $4 AND m.subject = $2
         WHERE i.id IS NOT NULL OR m.user_id IS NOT NULL OR u.email = $3
         ORDER BY i.id IS NULL, m.user_id IS NULL
         LIMIT 1",
    )
    .bind(&identity.provider)
    .bind(&identity.subject)
    .bind(&identity.email)
    .bind(team_sso::team_of(&identity.provider))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_failure)?;

    let finished = match found {
        None => Finished::New { email: identity.email, ticket },
        Some(Account { is_banned: true, .. }) => return Err(StatusCode::FORBIDDEN.into()),
        Some(Account { deleted: true, .. }) => Finished::RecentlyDeleted,
        Some(Account { email, account_id, linked: Some(user_id), uses_recovery_key, .. }) => {
            sqlx::query(
                "UPDATE user_external_identities SET last_used_at = now() WHERE provider = $1 AND subject = $2",
            )
            .bind(&identity.provider)
            .bind(&identity.subject)
            .execute(&mut *tx)
            .await
            .map_err(db_failure)?;
            team_sso::record(&mut tx, &identity, user_id).await.map_err(db_failure)?;
            Finished::Known { email, account_id, uses_recovery_key, ticket }
        }
        Some(Account { email, account_id, verified, .. }) => {
            let can_release = identity.owns_email && !verified && email == identity.email;
            Finished::EmailTaken { email, account_id, can_release, ticket }
        }
    };
    tx.commit().await.map_err(db_failure)?;
    Ok(Json(finished))
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Linked {
    pub provider: String,
    /// What a company calls its own provider; null for the others.
    pub name: Option<String>,
    pub email: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

pub async fn list(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(external): Extension<ExternalAuth>,
) -> Result<Json<Vec<Linked>>, ApiError> {
    // An identity from the provider the operator moved away from counts as not connected.
    sqlx::query_as(
        "SELECT i.provider, s.name, i.email, i.created_at, i.last_used_at FROM user_external_identities i
         LEFT JOIN team_sso s ON i.provider = 'team:' || s.team_id
         WHERE i.user_id = $1 AND (i.provider <> 'oidc' OR rtrim(split_part(i.subject, ' ', 1), '/') = COALESCE($2, ''))
         ORDER BY i.created_at",
    )
    .bind(auth.0)
    .bind(external.oidc_issuer())
    .fetch_all(&pool)
    .await
    .map(Json)
    .map_err(db_failure)
}

#[derive(Deserialize)]
pub struct LinkRequest {
    #[serde(flatten)]
    pub step_up: StepUpRequest,
    pub ticket: String,
}

async fn step_up(pool: &PgPool, cipher: &SeedCipher, user_id: Uuid, request: &StepUpRequest) -> Result<(), Refusal> {
    require_auth_key(pool, user_id, &request.auth_key).await?;
    two_factor::verify_if_enabled(pool, cipher, user_id, &request.proof).await
}

pub async fn link(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(cipher): Extension<SeedCipher>,
    Json(body): Json<LinkRequest>,
) -> Result<StatusCode, Response> {
    step_up(&pool, &cipher, auth.0, &body.step_up).await.map_err(IntoResponse::into_response)?;
    external_auth::link(&pool, &body.ticket, auth.0).await.map_err(IntoResponse::into_response)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Also drops an open device approval: it may come from the provider account being removed.
pub(crate) async fn remove(pool: &PgPool, user_id: Uuid, provider: &str) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let removed = sqlx::query("DELETE FROM user_external_identities WHERE user_id = $1 AND provider = $2")
        .bind(user_id)
        .bind(provider)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let forgotten = team_sso::forget_member(&mut tx, provider, user_id).await?;
    device_approvals::withdraw(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(removed + forgotten > 0)
}

pub async fn unlink(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(cipher): Extension<SeedCipher>,
    Path(provider): Path<String>,
    Json(body): Json<StepUpRequest>,
) -> Result<StatusCode, Response> {
    step_up(&pool, &cipher, auth.0, &body).await.map_err(IntoResponse::into_response)?;
    if !remove(&pool, auth.0, &provider).await.map_err(|e| db_failure(e).into_response())? {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    notifier.notify_device_approval_changed(auth.0);
    info!(user_id = %auth.0, provider, "Unlinked a sign-in provider");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::password::hash_auth_key;
    use crate::passkeys::digest;
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_user, seed_user_with_credentials};
    use crate::routes::auth::{login, LoginOutcome, LoginRequest};
    use crate::routes::two_factor::tests::{code, enrol, finish_linking, jwt_env, step_up_request, unused_code, AUTH_KEY};
    use crate::two_factor::SecondFactorProof;
    use axum::routing::{get, post};
    use axum::{http::HeaderMap, Form, Router};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    use url::Url;

    const APP_SECRET: &str = "kept by the app";

    /// What the fake DNS answers, by record name.
    pub(crate) static TXT_RECORDS: LazyLock<Mutex<HashMap<String, Vec<String>>>> = LazyLock::new(Mutex::default);

    /// Stands in for the providers. The browser's code is the answer: GitHub's is "id email verified".
    pub(crate) async fn fake_provider() -> ExternalAuth {
        fake_provider_listing(|_| {}).await
    }

    /// `change` edits the discovery document of the operator's provider.
    async fn fake_provider_listing(change: impl FnOnce(&mut Value)) -> ExternalAuth {
        fn granted(headers: &HeaderMap) -> Vec<String> {
            let token = headers["authorization"].to_str().unwrap().trim_start_matches("Bearer ");
            String::from_utf8(B64URL.decode(token).unwrap()).unwrap().split(' ').map(str::to_string).collect()
        }
        async fn token(Form(form): Form<HashMap<String, String>>) -> Json<Value> {
            assert_eq!(form["client_secret"], "secret");
            assert!(!form["code_verifier"].is_empty());
            Json(json!({ "id_token": form["code"], "access_token": form["code"] }))
        }
        async fn oidc_token(headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Json<Value> {
            let expected = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("client:secret"));
            assert_eq!(headers["authorization"], expected.as_str());
            assert!(!form.contains_key("client_secret"));
            Json(json!({ "id_token": form["code"], "access_token": "at" }))
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let issuer = format!("{base}/oidc");
        let mut discovery = json!({
            "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize?tenant=acme"),
            "token_endpoint": format!("{issuer}/token"), "userinfo_endpoint": format!("{issuer}/userinfo"),
        });
        change(&mut discovery);
        let app = Router::new()
            .route("/oidc/.well-known/openid-configuration", get(move || async move { Json(discovery) }))
            .route("/oidc/token", post(oidc_token))
            .route("/oidc/form", post(token))
            .route("/oidc/userinfo", get(|| async { Json(json!({ "sub": "7", "email": "From.Info@Acme.test" })) }))
            .route(
                "/dns-query",
                get(|Query(asked): Query<HashMap<String, String>>| async move {
                    let found = TXT_RECORDS.lock().unwrap().get(&asked["name"]).cloned().unwrap_or_default();
                    let answer: Vec<Value> = found.iter().map(|v| json!({ "type": 16, "data": format!("\"{v}\"") })).collect();
                    Json(json!({ "Status": if answer.is_empty() { 3 } else { 0 }, "Answer": answer }))
                }),
            )
            .route("/google/token", post(token))
            .route("/github/token", post(token))
            .route("/user", get(|h: HeaderMap| async move { Json(json!({ "id": granted(&h)[0].parse::<u64>().unwrap() })) }))
            .route(
                "/user/emails",
                get(|h: HeaderMap| async move {
                    let parts = granted(&h);
                    Json(json!([{ "email": parts[1], "primary": true, "verified": parts[2] == "true" }]))
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        ExternalAuth::for_tests(&base)
    }

    struct Person {
        id: u64,
        email: String,
    }

    fn person() -> Person {
        let id = Uuid::new_v4().as_u128() as u32 as u64;
        Person { id, email: format!("{}@ext.test", Uuid::new_v4()) }
    }

    async fn open(pool: &PgPool, external: &ExternalAuth, provider: &str) -> HashMap<String, String> {
        let url = external
            .start(pool, provider, &digest(APP_SECRET), ReturnTo::Loopback { port: 49152, state: "mine".into() })
            .await
            .expect("start");
        Url::parse(&url).unwrap().query_pairs().into_owned().collect()
    }

    async fn answer(pool: &PgPool, external: &ExternalAuth, state: &str, code: Option<String>, error: Option<&str>) -> Result<HashMap<String, String>, ApiError> {
        let callback = Callback { state: state.to_string(), code, error: error.map(str::to_string) };
        let target = Url::parse(&external.callback(pool, callback).await?).unwrap();
        assert_eq!((target.port(), target.path()), (Some(49152), "/external"));
        Ok(target.query_pairs().into_owned().collect())
    }

    async fn github_code(pool: &PgPool, external: &ExternalAuth, who: &Person, verified: bool) -> HashMap<String, String> {
        let opened = open(pool, external, "github").await;
        let code = B64URL.encode(format!("{} {} {verified}", who.id, who.email));
        answer(pool, external, &opened["state"], Some(code), None).await.expect("callback")
    }

    fn google_token(nonce: &str, email: &str) -> String {
        let claims = json!({
            "iss": "https://accounts.google.com", "aud": "client", "sub": Uuid::new_v4(), "nonce": nonce,
            "email": email, "email_verified": true, "exp": Utc::now().timestamp() + 60,
        });
        format!("h.{}.s", B64URL.encode(claims.to_string()))
    }

    pub(crate) async fn finish_code(pool: &PgPool, code: &str) -> Finished {
        finish(State(pool.clone()), Json(FinishRequest { code: code.into(), app_secret: APP_SECRET.into() })).await.expect("finish").0
    }

    async fn finished(pool: &PgPool, external: &ExternalAuth, who: &Person) -> Finished {
        finish_code(pool, &github_code(pool, external, who, true).await["c"]).await
    }

    pub(crate) fn ticket(finished: Finished) -> String {
        match finished {
            Finished::Known { ticket, .. } | Finished::New { ticket, .. } | Finished::EmailTaken { ticket, .. } => ticket,
            other => panic!("no ticket in {other:?}"),
        }
    }

    pub(crate) async fn link_to(pool: &PgPool, user_id: Uuid, auth_key: &str, ticket: String) -> StatusCode {
        link_with(pool, user_id, step_up_request(auth_key, SecondFactorProof::default()), ticket).await
    }

    async fn link_with(pool: &PgPool, user_id: Uuid, step_up: StepUpRequest, ticket: String) -> StatusCode {
        link(State(pool.clone()), Extension(AuthUser(user_id)), Extension(SeedCipher::for_tests()), Json(LinkRequest { step_up, ticket }))
            .await
            .unwrap_or_else(|refused| refused.status())
    }

    #[tokio::test]
    async fn a_new_person_gets_a_ticket_and_the_code_works_once_with_the_apps_secret() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let who = person();
        let back = github_code(&pool, &external, &who, true).await;
        assert_eq!(back["s"], "mine");
        let finish = |secret: &str| {
            finish(State(pool.clone()), Json(FinishRequest { code: back["c"].clone(), app_secret: secret.into() }))
        };
        assert_eq!(finish("another app").await.unwrap_err().0, StatusCode::GONE);
        assert!(matches!(finish(APP_SECRET).await.unwrap().0, Finished::New { email, .. } if email == who.email));
        assert_eq!(finish(APP_SECRET).await.unwrap_err().0, StatusCode::GONE);
    }

    #[tokio::test]
    async fn google_vouches_only_for_the_sign_in_that_was_opened() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let token = |nonce: &str| google_token(nonce, "new@ext.test");
        let opened = open(&pool, &external, "google").await;
        assert_eq!(opened["code_challenge_method"], "S256");
        let back = answer(&pool, &external, &opened["state"], Some(token(&opened["nonce"])), None).await.unwrap();
        assert!(back.contains_key("c"));
        let replayed = answer(&pool, &external, &opened["state"], Some(token(&opened["nonce"])), None).await;
        assert_eq!(replayed.unwrap_err().0, StatusCode::GONE);

        let opened = open(&pool, &external, "google").await;
        let back = answer(&pool, &external, &opened["state"], Some(token(&crate::passkeys::digest(&opened["nonce"]))), None).await.unwrap();
        assert_eq!(back["e"], "failed");
    }

    /// Signs in with the operator's provider; `change` edits the claims of its token.
    async fn company_sign_in(pool: &PgPool, external: &ExternalAuth, change: impl FnOnce(&mut Value)) -> HashMap<String, String> {
        sign_in_at(pool, external, "oidc", change).await
    }

    pub(crate) async fn sign_in_at(
        pool: &PgPool,
        external: &ExternalAuth,
        provider: &str,
        change: impl FnOnce(&mut Value),
    ) -> HashMap<String, String> {
        let opened = open(pool, external, provider).await;
        assert_eq!(opened["tenant"], "acme");
        assert!(!opened.contains_key("prompt"));
        let mut claims = json!({
            "iss": external.oidc_issuer(), "aud": "client", "sub": "7", "nonce": opened["nonce"],
            "email": "Ada@Acme.test", "exp": Utc::now().timestamp() + 60,
        });
        change(&mut claims);
        let token = format!("h.{}.s", B64URL.encode(claims.to_string()));
        answer(pool, external, &opened["state"], Some(token), None).await.expect("callback")
    }

    #[tokio::test]
    async fn the_operators_provider_signs_people_in() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let email = format!("{}@acme.test", Uuid::new_v4());
        let back = company_sign_in(&pool, &external, |c| c["email"] = json!(email)).await;
        assert!(matches!(finish_code(&pool, &back["c"]).await, Finished::New { email: found, .. } if found == email));

        let back = company_sign_in(&pool, &external, |c| { c.as_object_mut().unwrap().remove("email"); }).await;
        assert!(matches!(finish_code(&pool, &back["c"]).await, Finished::New { email, .. } if email == "from.info@acme.test"));
    }

    #[tokio::test]
    async fn the_operators_provider_is_held_to_its_own_sign_in() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        type Change = fn(&mut Value);
        let refused: [(&str, Change); 6] = [
            ("failed", |c| c["iss"] = json!("https://evil.test")),
            ("failed", |c| c["aud"] = json!("other")),
            ("failed", |c| c["nonce"] = json!("other")),
            ("failed", |c| c["exp"] = json!(1)),
            ("failed", |c| c["sub"] = json!("")),
            // Its user info describes person 7.
            ("failed", |c| { c["sub"] = json!("8"); c.as_object_mut().unwrap().remove("email"); }),
        ];
        for (reason, change) in refused {
            assert_eq!(company_sign_in(&pool, &external, change).await["e"], reason);
        }
    }

    #[tokio::test]
    async fn a_provider_that_takes_the_secret_in_the_form_gets_it_there() {
        let pool = test_pool_or_skip!();
        let external = fake_provider_listing(|d| {
            d["token_endpoint"] = json!(d["token_endpoint"].as_str().unwrap().replace("/token", "/form"));
            d["token_endpoint_auth_methods_supported"] = json!(["client_secret_post"]);
        })
        .await;
        assert!(company_sign_in(&pool, &external, |_| {}).await.contains_key("c"));
    }

    #[tokio::test]
    async fn a_provider_that_gives_no_email_is_named_as_the_cause() {
        let pool = test_pool_or_skip!();
        let external = fake_provider_listing(|d| { d.as_object_mut().unwrap().remove("userinfo_endpoint"); }).await;
        let back = company_sign_in(&pool, &external, |c| { c.as_object_mut().unwrap().remove("email"); }).await;
        assert_eq!(back["e"], "email_missing");
    }

    #[tokio::test]
    async fn a_discovery_document_for_another_issuer_or_over_http_is_refused() {
        let pool = test_pool_or_skip!();
        for (field, value) in [("issuer", "https://evil.test"), ("token_endpoint", "http://id.acme.test/token")] {
            let external = fake_provider_listing(|d| d[field] = json!(value)).await;
            let to = ReturnTo::Loopback { port: 49152, state: "mine".into() };
            assert_eq!(external.start(&pool, "oidc", &digest(APP_SECRET), to).await.unwrap_err().0, StatusCode::BAD_GATEWAY);
        }
    }

    #[tokio::test]
    async fn moving_to_another_provider_replaces_the_old_identity() {
        let pool = test_pool_or_skip!();
        let (before, after) = (fake_provider().await, fake_provider().await);
        let account_id = Uuid::new_v4();
        let user_id = seed_user_with_credentials(&pool, account_id, "key").await;
        let signed_in = async |external: &ExternalAuth, sub: &str| {
            let back = company_sign_in(&pool, external, |c| c["sub"] = json!(sub)).await;
            finish_code(&pool, &back["c"]).await
        };
        let connected = async |external: &ExternalAuth| {
            list(State(pool.clone()), Extension(AuthUser(user_id)), Extension(external.clone())).await.unwrap().0.len()
        };
        for external in [&before, &after] {
            assert_eq!(connected(external).await, 0);
            let ticket = ticket(signed_in(external, "7").await);
            assert_eq!(link_to(&pool, user_id, "key", ticket).await, StatusCode::NO_CONTENT);
            assert!(matches!(signed_in(external, "7").await, Finished::Known { account_id: found, .. } if found == account_id));
            assert_eq!(connected(external).await, 1);
        }
        assert!(!matches!(signed_in(&before, "7").await, Finished::Known { .. }));
        let colleague = ticket(signed_in(&after, "8").await);
        assert_eq!(link_to(&pool, user_id, "key", colleague).await, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn an_unreachable_provider_says_so_before_the_browser_opens() {
        let pool = test_pool_or_skip!();
        let gone = ExternalAuth::for_tests("http://127.0.0.1:1");
        let to = ReturnTo::Loopback { port: 49152, state: "mine".into() };
        assert_eq!(gone.start(&pool, "oidc", &digest(APP_SECRET), to).await.unwrap_err().0, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn a_refusal_goes_back_to_the_app_with_its_reason() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let opened = open(&pool, &external, "github").await;
        let back = answer(&pool, &external, &opened["state"], None, Some("access_denied")).await.unwrap();
        assert_eq!((back["e"].as_str(), back["s"].as_str()), ("cancelled", "mine"));
        assert_eq!(github_code(&pool, &external, &person(), false).await["e"], "email_unverified");
    }

    #[tokio::test]
    async fn a_linked_provider_finds_its_account_whatever_the_email() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let account_id = Uuid::new_v4();
        let user_id = seed_user_with_credentials(&pool, account_id, "key").await;
        let who = person();

        let first = ticket(finished(&pool, &external, &who).await);
        assert_eq!(link_to(&pool, user_id, "wrong", first.clone()).await, StatusCode::UNAUTHORIZED);
        assert_eq!(link_to(&pool, user_id, "key", first.clone()).await, StatusCode::NO_CONTENT);
        assert_eq!(link_to(&pool, user_id, "key", first).await, StatusCode::GONE);
        for generated in [false, true] {
            sqlx::query("UPDATE users SET uses_recovery_key = $2 WHERE id = $1").bind(user_id).bind(generated).execute(&pool).await.unwrap();
            let found = finished(&pool, &external, &who).await;
            assert!(matches!(found, Finished::Known { account_id: id, uses_recovery_key, .. } if id == account_id && uses_recovery_key == generated));
        }

        let step_up = || Json(step_up_request("key", SecondFactorProof::default()));
        let unlink = || {
            unlink(State(pool.clone()), Extension(AuthUser(user_id)), Extension(SyncNotifier::new()), Extension(SeedCipher::for_tests()), Path("github".into()), step_up())
        };
        assert_eq!(unlink().await.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(unlink().await.unwrap_err().status(), StatusCode::NOT_FOUND);
        assert!(matches!(finished(&pool, &external, &who).await, Finished::New { .. }));
    }

    #[tokio::test]
    async fn one_provider_account_cannot_be_on_two_accounts() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let who = person();
        let (one, two) = (ticket(finished(&pool, &external, &who).await), ticket(finished(&pool, &external, &who).await));
        for (ticket, expected) in [(one, StatusCode::NO_CONTENT), (two, StatusCode::CONFLICT)] {
            let user_id = seed_user(&pool).await;
            sqlx::query("UPDATE users SET auth_hash = $2 WHERE id = $1")
                .bind(user_id)
                .bind(hash_auth_key("key").unwrap())
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(link_to(&pool, user_id, "key", ticket).await, expected);
        }
    }

    #[tokio::test]
    async fn a_known_email_is_never_joined_on_its_own() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let user_id = seed_user(&pool).await;
        let who = Person { email: format!("{user_id}@test.local"), ..person() };
        let set = |sql: &'static str| sqlx::query(sql).bind(user_id).execute(&pool);

        set("UPDATE users SET email_verified = FALSE WHERE id = $1").await.unwrap();
        assert!(matches!(finished(&pool, &external, &who).await, Finished::EmailTaken { can_release: false, .. }));
        set("UPDATE users SET deleted_at = now() WHERE id = $1").await.unwrap();
        assert_eq!(finished(&pool, &external, &who).await, Finished::RecentlyDeleted);
    }

    #[tokio::test]
    async fn only_the_mailbox_provider_can_offer_an_unproven_address_back() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let user_id = seed_user(&pool).await;
        let email = format!("{user_id}@gmail.com");
        for verified in [false, true] {
            sqlx::query("UPDATE users SET email = $2, email_verified = $3 WHERE id = $1")
                .bind(user_id)
                .bind(&email)
                .bind(verified)
                .execute(&pool)
                .await
                .unwrap();
            let opened = open(&pool, &external, "google").await;
            let token = google_token(&opened["nonce"], &email);
            let back = answer(&pool, &external, &opened["state"], Some(token), None).await.unwrap();
            let outcome = finish_code(&pool, &back["c"]).await;
            assert!(matches!(outcome, Finished::EmailTaken { can_release, .. } if can_release != verified));
        }
    }

    #[tokio::test]
    async fn linking_and_unlinking_need_the_second_factor() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let user = enrol(&pool).await;
        let ticket = ticket(finished(&pool, &external, &person()).await);
        assert_ne!(link_to(&pool, user.uid, AUTH_KEY, ticket.clone()).await, StatusCode::NO_CONTENT);
        let proven = step_up_request(AUTH_KEY, code(&unused_code(&pool, &user).await));
        assert_eq!(link_with(&pool, user.uid, proven, ticket).await, StatusCode::NO_CONTENT);

        let unlink = |proof| {
            unlink(
                State(pool.clone()),
                Extension(AuthUser(user.uid)),
                Extension(SyncNotifier::new()),
                Extension(SeedCipher::for_tests()),
                Path("github".into()),
                Json(step_up_request(AUTH_KEY, proof)),
            )
        };
        assert!(unlink(SecondFactorProof::default()).await.is_err());
        assert_eq!(unlink(code(&unused_code(&pool, &user).await)).await.unwrap(), StatusCode::NO_CONTENT);
    }

    async fn sign_in(pool: &PgPool, account_id: Uuid, ticket: &str) -> LoginOutcome {
        let request = LoginRequest { external_ticket: Some(ticket.into()), ..LoginRequest::for_tests(account_id, AUTH_KEY) };
        login(State(pool.clone()), Extension(SeedCipher::for_tests()), Extension(crate::passkeys::Passkeys::for_tests()), Json(request))
            .await
            .expect("password accepted")
    }

    #[tokio::test]
    async fn signing_in_connects_the_provider_and_a_spent_ticket_does_not_undo_it() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let account_id = Uuid::new_v4();
        seed_user_with_credentials(&pool, account_id, AUTH_KEY).await;
        let who = person();
        let ticket = ticket(finished(&pool, &external, &who).await);
        for expected in [true, false] {
            let LoginOutcome::Session(session) = sign_in(&pool, account_id, &ticket).await else { panic!("no second factor here") };
            assert_eq!(session.external_linked, Some(expected));
        }
        assert!(matches!(finished(&pool, &external, &who).await, Finished::Known { account_id: found, .. } if found == account_id));
    }

    #[tokio::test]
    async fn with_a_second_factor_the_provider_is_connected_only_once_it_is_proven() {
        let _env = jwt_env();
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let user = enrol(&pool).await;
        let who = person();
        let ticket = ticket(finished(&pool, &external, &who).await);
        let LoginOutcome::SecondFactorRequired(challenge) = sign_in(&pool, user.account_id, &ticket).await else {
            panic!("a session was issued without the second factor")
        };
        let finish = |proof| finish_linking(&pool, SeedCipher::for_tests(), &challenge.pending_token, proof, Some(ticket.clone()));
        assert!(finish(code("000000")).await.is_err());
        assert!(matches!(finished(&pool, &external, &who).await, Finished::New { .. }));

        let session = finish(code(&unused_code(&pool, &user).await)).await.expect("signed in");
        assert_eq!(session.external_linked, Some(true));
        assert!(matches!(finished(&pool, &external, &who).await, Finished::Known { .. }));
    }

    #[tokio::test]
    async fn a_second_account_of_the_same_provider_says_so() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let user_id = seed_user_with_credentials(&pool, Uuid::new_v4(), "key").await;
        let first = ticket(finished(&pool, &external, &person()).await);
        assert_eq!(link_to(&pool, user_id, "key", first).await, StatusCode::NO_CONTENT);
        let second = ticket(finished(&pool, &external, &person()).await);
        let refused = link(
            State(pool.clone()),
            Extension(AuthUser(user_id)),
            Extension(SeedCipher::for_tests()),
            Json(LinkRequest { step_up: step_up_request("key", SecondFactorProof::default()), ticket: second }),
        )
        .await
        .unwrap_err();
        let body = axum::body::to_bytes(refused.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("EXTERNAL_PROVIDER_ALREADY_LINKED"));
    }

    #[tokio::test]
    async fn the_callback_goes_back_to_the_app_and_is_never_cached() {
        let pool = test_pool_or_skip!();
        let external = fake_provider().await;
        let opened = open(&pool, &external, "github").await;
        let visit = || {
            let answer = Callback { state: opened["state"].clone(), code: None, error: Some("access_denied".into()) };
            callback(State(pool.clone()), Extension(external.clone()), Query(answer))
        };
        let back = visit().await;
        assert!(back.status().is_redirection());
        assert!(back.headers()["location"].to_str().unwrap().starts_with("http://127.0.0.1:49152/external?"));
        assert_eq!((&back.headers()["cache-control"], &back.headers()["referrer-policy"]), (&"no-store".parse().unwrap(), &"no-referrer".parse().unwrap()));
        assert_eq!(visit().await.status(), StatusCode::GONE);
    }
}
