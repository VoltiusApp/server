//! Sign-in through Google or GitHub: proves who someone is. It never yields a session or a wrapped secret.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use chrono::Utc;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{types::Json, PgConnection, PgPool};
use tracing::{error, info, warn};
use url::Url;
use uuid::Uuid;

use crate::enrollment::mint_secret;
use crate::passkeys::{digest, ReturnTo};
use crate::routes::ApiError;
use crate::settings::{self, Setting};

const SIGN_IN_MINUTES: i32 = 10;
const RETURN_PATH: &str = "external";
const CALLBACK_PATH: &str = "v1/auth/external/callback";
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Google,
    GitHub,
}

impl Kind {
    const ALL: [Kind; 2] = [Kind::Google, Kind::GitHub];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Google => "google",
            Kind::GitHub => "github",
        }
    }

    fn settings(self) -> (Setting, Setting) {
        match self {
            Kind::Google => (Setting::GoogleClientId, Setting::GoogleClientSecret),
            Kind::GitHub => (Setting::GithubClientId, Setting::GithubClientSecret),
        }
    }

    fn endpoints(self) -> Endpoints {
        let (authorize, token, api) = match self {
            Kind::Google => ("https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", ""),
            Kind::GitHub => (
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com",
            ),
        };
        Endpoints { authorize: authorize.into(), token: token.into(), api: api.into() }
    }

    fn scope(self) -> &'static str {
        match self {
            Kind::Google => "openid email",
            Kind::GitHub => "user:email",
        }
    }
}

#[derive(Clone)]
struct Endpoints {
    authorize: String,
    token: String,
    api: String,
}

#[derive(Clone)]
struct Provider {
    kind: Kind,
    client_id: String,
    client_secret: String,
    endpoints: Endpoints,
}

struct Inner {
    callback: Url,
    providers: Vec<Provider>,
    http: reqwest::Client,
}

/// The providers this server offers. Empty until `SERVER_PUBLIC_URL` and a provider's id and secret are set.
#[derive(Clone)]
pub struct ExternalAuth(Option<Arc<Inner>>);

#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct Identity {
    pub provider: String,
    pub subject: String,
    pub email: String,
    /// The provider runs this mailbox. Otherwise its "verified" may date from a former owner of the address.
    pub owns_email: bool,
}

/// Why a provider could not vouch for someone, as the app reads it in the `e` parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Denied {
    Cancelled,
    EmailUnverified,
    Failed,
}

impl Denied {
    fn as_str(self) -> &'static str {
        match self {
            Denied::Cancelled => "cancelled",
            Denied::EmailUnverified => "email_unverified",
            Denied::Failed => "failed",
        }
    }
}

#[derive(sqlx::FromRow)]
struct Claimed {
    id: Uuid,
    provider: String,
    pkce_verifier: String,
    nonce: String,
    return_to: Json<ReturnTo>,
}

#[derive(Deserialize)]
pub struct Callback {
    pub state: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

pub(crate) fn expired() -> ApiError {
    ApiError::coded(StatusCode::GONE, "EXTERNAL_SIGN_IN_EXPIRED")
}

pub(crate) fn db_failure(err: sqlx::Error) -> ApiError {
    error!(error = %err, "External sign-in query failed");
    StatusCode::INTERNAL_SERVER_ERROR.into()
}

fn transport(err: reqwest::Error) -> Denied {
    warn!(timeout = err.is_timeout(), status = ?err.status(), "Sign-in provider did not answer");
    Denied::Failed
}

impl ExternalAuth {
    pub fn from_env() -> Self {
        Self::parse(&settings::get).unwrap_or_else(|why| panic!("{why}"))
    }

    fn parse(get: &dyn Fn(Setting) -> Option<String>) -> Result<Self, String> {
        let value = |setting: Setting| get(setting).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let mut providers = Vec::new();
        for kind in Kind::ALL {
            let (id, secret) = kind.settings();
            match (value(id), value(secret)) {
                (Some(client_id), Some(client_secret)) => {
                    providers.push(Provider { kind, client_id, client_secret, endpoints: kind.endpoints() });
                }
                (None, None) => {}
                _ => return Err(format!("{} and {} must be set together", id.key(), secret.key())),
            }
        }
        if providers.is_empty() {
            return Ok(Self(None));
        }
        let public = value(Setting::ServerPublicUrl)
            .ok_or_else(|| format!("{} is needed to sign in with a provider", Setting::ServerPublicUrl.key()))?;
        let callback = Url::parse(&format!("{}/{CALLBACK_PATH}", public.trim_end_matches('/')))
            .map_err(|_| format!("{} is not a URL: {public:?}", Setting::ServerPublicUrl.key()))?;
        let http = reqwest::Client::builder()
            .timeout(PROVIDER_TIMEOUT)
            .user_agent("voltius-server")
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("could not build the sign-in client: {err}"))?;
        Ok(Self(Some(Arc::new(Inner { callback, providers, http }))))
    }

    pub fn offered(&self) -> Vec<&'static str> {
        self.0.iter().flat_map(|inner| &inner.providers).map(|p| p.kind.as_str()).collect()
    }

    fn provider(&self, name: &str) -> Option<(&Inner, &Provider)> {
        let inner = self.0.as_deref()?;
        inner.providers.iter().find(|p| p.kind.as_str() == name).map(|p| (inner, p))
    }

    /// Opens a sign-in and returns the address the browser goes to.
    pub async fn start(
        &self,
        pool: &PgPool,
        provider: &str,
        app_secret_hash: &str,
        return_to: ReturnTo,
    ) -> Result<String, ApiError> {
        let (inner, provider) = self
            .provider(provider)
            .ok_or(ApiError::coded(StatusCode::NOT_FOUND, "EXTERNAL_PROVIDER_UNAVAILABLE"))?;
        let hashed = app_secret_hash.len() == 64 && app_secret_hash.bytes().all(|b| b.is_ascii_hexdigit());
        if !hashed || return_to == ReturnTo::Inline || !return_to.acceptable() {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let (state, verifier, nonce) = (mint_secret(), mint_secret(), mint_secret());
        sqlx::query(
            "INSERT INTO external_sign_ins
                 (provider, state_hash, app_secret_hash, pkce_verifier, nonce, return_to, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(mins => $7))",
        )
        .bind(provider.kind.as_str())
        .bind(digest(&state))
        .bind(app_secret_hash.to_ascii_lowercase())
        .bind(&verifier)
        .bind(&nonce)
        .bind(Json(return_to))
        .bind(SIGN_IN_MINUTES)
        .execute(pool)
        .await
        .map_err(db_failure)?;

        let mut url = Url::parse(&provider.endpoints.authorize).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        url.query_pairs_mut()
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", inner.callback.as_str())
            .append_pair("response_type", "code")
            .append_pair("scope", provider.kind.scope())
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &B64URL.encode(Sha256::digest(verifier.as_bytes())))
            .append_pair("code_challenge_method", "S256")
            .append_pair("prompt", "select_account");
        Ok(url.into())
    }

    /// Turns the provider's answer into the address that hands the app a one-time code, or a reason.
    pub async fn callback(&self, pool: &PgPool, answer: Callback) -> Result<String, ApiError> {
        let claimed: Claimed = sqlx::query_as(
            "UPDATE external_sign_ins SET claimed_at = now()
             WHERE state_hash = $1 AND claimed_at IS NULL AND expires_at > now()
             RETURNING id, provider, pkce_verifier, nonce, return_to",
        )
        .bind(digest(&answer.state))
        .fetch_optional(pool)
        .await
        .map_err(db_failure)?
        .ok_or_else(expired)?;

        let query = match self.vouch(&claimed, answer).await {
            Ok(identity) => {
                let code = mint_secret();
                sqlx::query("UPDATE external_sign_ins SET subject = $2, email = $3, code_hash = $4, owns_email = $5 WHERE id = $1")
                    .bind(claimed.id)
                    .bind(&identity.subject)
                    .bind(&identity.email)
                    .bind(digest(&code))
                    .bind(identity.owns_email)
                    .execute(pool)
                    .await
                    .map_err(db_failure)?;
                format!("c={code}")
            }
            Err(denied) => format!("e={}", denied.as_str()),
        };
        claimed.return_to.0.redirect(RETURN_PATH, &query).ok_or_else(|| StatusCode::BAD_REQUEST.into())
    }

    async fn vouch(&self, claimed: &Claimed, answer: Callback) -> Result<Identity, Denied> {
        let code = match (answer.code, answer.error) {
            (_, Some(error)) if error == "access_denied" => return Err(Denied::Cancelled),
            (Some(code), None) => code,
            _ => return Err(Denied::Failed),
        };
        let (inner, provider) = self.provider(&claimed.provider).ok_or(Denied::Failed)?;
        let tokens: Value = inner
            .http
            .post(&provider.endpoints.token)
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("client_id", provider.client_id.as_str()),
                ("client_secret", provider.client_secret.as_str()),
                ("redirect_uri", inner.callback.as_str()),
                ("code_verifier", claimed.pkce_verifier.as_str()),
            ])
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(transport)?
            .json()
            .await
            .map_err(transport)?;
        if let Some(reason) = tokens["error"].as_str() {
            warn!(provider = %claimed.provider, reason, "Sign-in provider refused the code; check the client id and secret");
        }
        let token = |name: &str| tokens[name].as_str().map(str::to_string).ok_or(Denied::Failed);
        let (subject, email, owns_email) = match provider.kind {
            Kind::Google => google_identity(&token("id_token")?, &provider.client_id, &claimed.nonce)?,
            Kind::GitHub => inner.github_identity(&provider.endpoints.api, &token("access_token")?).await?,
        };
        Ok(Identity { provider: claimed.provider.clone(), subject, email: crate::email::normalize(&email), owns_email })
    }
}

impl Inner {
    async fn github_identity(&self, api: &str, token: &str) -> Result<(String, String, bool), Denied> {
        let read = |path: &str| self.http.get(format!("{api}{path}")).bearer_auth(token).send();
        let (user, emails) = tokio::try_join!(read("/user"), read("/user/emails")).map_err(transport)?;
        let user: Value = user.error_for_status().map_err(transport)?.json().await.map_err(transport)?;
        let emails: Value = emails.error_for_status().map_err(transport)?.json().await.map_err(transport)?;
        let id = user["id"].as_u64().ok_or(Denied::Failed)?;
        let email = emails
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["primary"] == true && e["verified"] == true)
            .and_then(|e| e["email"].as_str())
            .ok_or(Denied::EmailUnverified)?;
        Ok((id.to_string(), email.to_string(), false))
    }
}

/// The signature is not checked: the token came straight from Google over TLS (OpenID Connect Core 3.1.3.7).
fn google_identity(id_token: &str, client_id: &str, nonce: &str) -> Result<(String, String, bool), Denied> {
    let claims: Value = id_token
        .split('.')
        .nth(1)
        .and_then(|payload| B64URL.decode(payload).ok())
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or(Denied::Failed)?;
    let issued_by_google =
        matches!(claims["iss"].as_str(), Some("https://accounts.google.com" | "accounts.google.com"));
    let live = claims["exp"].as_i64().is_some_and(|exp| exp > Utc::now().timestamp());
    if !issued_by_google || !live || claims["aud"] != client_id || claims["nonce"] != nonce {
        warn!("Refused a Google token meant for another sign-in");
        return Err(Denied::Failed);
    }
    if claims["email_verified"] != true {
        return Err(Denied::EmailUnverified);
    }
    match (claims["sub"].as_str(), claims["email"].as_str()) {
        (Some(subject), Some(email)) => {
            let owns_email = claims["hd"].is_string() || email.to_ascii_lowercase().ends_with("@gmail.com");
            Ok((subject.to_string(), email.to_string(), owns_email))
        }
        _ => Err(Denied::Failed),
    }
}

/// Spends the browser's code, which only works together with the secret of the app that opened the sign-in.
/// The returned ticket stands for the same proof until it is spent on an account.
pub async fn redeem(conn: &mut PgConnection, code: &str, app_secret: &str) -> Result<(Identity, String), ApiError> {
    let ticket = mint_secret();
    let identity = sqlx::query_as(
        "UPDATE external_sign_ins
         SET code_hash = NULL, ticket_hash = $3, expires_at = now() + make_interval(mins => $4)
         WHERE code_hash = $1 AND app_secret_hash = $2 AND expires_at > now()
         RETURNING provider, subject, email, owns_email",
    )
    .bind(digest(code.trim()))
    .bind(digest(app_secret))
    .bind(digest(&ticket))
    .bind(SIGN_IN_MINUTES)
    .fetch_optional(conn)
    .await
    .map_err(db_failure)?
    .ok_or_else(expired)?;
    Ok((identity, ticket))
}

/// Who a ticket stands for, without spending it.
pub async fn read_ticket(pool: &PgPool, ticket: &str) -> Result<Identity, ApiError> {
    sqlx::query_as(
        "SELECT provider, subject, email, owns_email FROM external_sign_ins
         WHERE ticket_hash = $1 AND consumed_at IS NULL AND expires_at > now()",
    )
    .bind(digest(ticket))
    .fetch_optional(pool)
    .await
    .map_err(db_failure)?
    .ok_or_else(expired)
}

/// Spends the ticket on this account. `RowNotFound` means it was already spent or has expired.
pub async fn attach(conn: &mut PgConnection, ticket: &str, user_id: Uuid) -> Result<(), sqlx::Error> {
    let identity: Identity = sqlx::query_as(
        "UPDATE external_sign_ins SET consumed_at = now()
         WHERE ticket_hash = $1 AND consumed_at IS NULL AND expires_at > now()
         RETURNING provider, subject, email, owns_email",
    )
    .bind(digest(ticket))
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO user_external_identities (user_id, provider, subject, email) VALUES ($1, $2, $3, $4)")
        .bind(user_id)
        .bind(&identity.provider)
        .bind(&identity.subject)
        .bind(&identity.email)
        .execute(conn)
        .await?;
    Ok(())
}

/// `attach` for an account that already exists; the caller has checked the password and the second factor.
pub async fn link(pool: &PgPool, ticket: &str, user_id: Uuid) -> Result<(), ApiError> {
    let failed = |err: sqlx::Error| match err {
        sqlx::Error::RowNotFound => expired(),
        sqlx::Error::Database(e) if e.is_unique_violation() => {
            let already_linked = e.constraint() == Some("user_external_identities_user_id_provider_key");
            ApiError::coded(
                StatusCode::CONFLICT,
                if already_linked { "EXTERNAL_PROVIDER_ALREADY_LINKED" } else { "EXTERNAL_ACCOUNT_IN_USE" },
            )
        }
        other => db_failure(other),
    };
    let mut tx = pool.begin().await.map_err(db_failure)?;
    attach(&mut tx, ticket, user_id).await.map_err(failed)?;
    tx.commit().await.map_err(db_failure)?;
    info!(user_id = %user_id, "Linked a sign-in provider");
    Ok(())
}

#[cfg(test)]
impl ExternalAuth {
    pub fn absent() -> Self {
        Self(None)
    }

    pub fn for_tests(base: &str) -> Self {
        let real = Self::parse(&|setting| match setting {
            Setting::ServerPublicUrl => Some("https://api.voltius.test".into()),
            Setting::GoogleClientId | Setting::GithubClientId => Some("client".into()),
            Setting::GoogleClientSecret | Setting::GithubClientSecret => Some("secret".into()),
            _ => None,
        })
        .unwrap();
        let mut inner = Arc::into_inner(real.0.unwrap()).unwrap();
        for provider in &mut inner.providers {
            provider.endpoints.token = format!("{base}/{}/token", provider.kind.as_str());
            provider.endpoints.api = base.to_string();
        }
        Self(Some(Arc::new(inner)))
    }
}

/// A finished provider sign-in for `email`, as `redeem` leaves it.
#[cfg(test)]
pub async fn seed_ticket(pool: &PgPool, email: &str, owns_email: bool) -> String {
    let ticket = mint_secret();
    sqlx::query(
        "INSERT INTO external_sign_ins (provider, state_hash, app_secret_hash, pkce_verifier, nonce, return_to,
             subject, email, ticket_hash, owns_email, claimed_at, expires_at)
         VALUES ('google', $1, '', '', '', '{\"kind\":\"inline\"}', $1, $2, $3, $4, now(), now() + interval '5 minutes')",
    )
    .bind(mint_secret())
    .bind(email)
    .bind(digest(&ticket))
    .bind(owns_email)
    .execute(pool)
    .await
    .expect("seed ticket");
    ticket
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(set: &[(Setting, &str)]) -> Result<ExternalAuth, String> {
        ExternalAuth::parse(&|setting| set.iter().find(|(s, _)| *s == setting).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn a_provider_is_offered_only_when_fully_configured() {
        assert!(parse(&[]).unwrap().offered().is_empty());
        assert!(parse(&[(Setting::ServerPublicUrl, "https://api.test")]).unwrap().offered().is_empty());
        assert!(parse(&[(Setting::GoogleClientId, "id")]).is_err());
        assert!(parse(&[(Setting::GoogleClientId, "id"), (Setting::GoogleClientSecret, "s")]).is_err());
        let both = parse(&[
            (Setting::ServerPublicUrl, "https://api.test/"),
            (Setting::GithubClientId, "id"),
            (Setting::GithubClientSecret, "s"),
            (Setting::GoogleClientId, "id"),
            (Setting::GoogleClientSecret, "s"),
        ])
        .unwrap();
        assert_eq!(both.offered(), ["google", "github"]);
        assert_eq!(both.0.unwrap().callback.as_str(), "https://api.test/v1/auth/external/callback");
    }

    fn token(nonce: &str, change: impl FnOnce(&mut Value)) -> String {
        let mut claims = json!({
            "iss": "https://accounts.google.com", "aud": "client", "sub": "42", "nonce": nonce,
            "email": "Ada@Example.com", "email_verified": true, "exp": Utc::now().timestamp() + 60,
        });
        change(&mut claims);
        format!("h.{}.s", B64URL.encode(claims.to_string()))
    }

    #[test]
    fn a_google_token_must_be_live_and_meant_for_this_sign_in() {
        let nonce = mint_secret();
        let read = |change: fn(&mut Value)| google_identity(&token(&nonce, change), "client", &nonce);
        assert_eq!(read(|_| {}), Ok(("42".into(), "Ada@Example.com".into(), false)));
        assert!(read(|c| c["hd"] = json!("example.com")).unwrap().2, "a Workspace domain is Google's to vouch for");
        assert!(read(|c| c["email"] = json!("Ada@Gmail.com")).unwrap().2);
        assert_eq!(read(|c| c["aud"] = json!("other")), Err(Denied::Failed));
        assert_eq!(read(|c| c["nonce"] = json!("other")), Err(Denied::Failed));
        assert_eq!(read(|c| c["iss"] = json!("https://evil.test")), Err(Denied::Failed));
        assert_eq!(read(|c| c["exp"] = json!(1)), Err(Denied::Failed));
        assert_eq!(read(|c| c["email_verified"] = json!(false)), Err(Denied::EmailUnverified));
        assert_eq!(google_identity("not a token", "client", &nonce), Err(Denied::Failed));
    }
}
