//! Sign-in through Google, GitHub or an OpenID Connect provider: proves who someone is. It never yields a session or a wrapped secret.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use chrono::Utc;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{types::Json, PgConnection, PgPool};
use tracing::{error, info, warn};
use url::Url;
use uuid::Uuid;

use crate::enrollment::{email_domain, mint_secret};
use crate::outside_http::{is_outside, OutsideOnly};
use crate::passkeys::{digest, ReturnTo};
use crate::routes::ApiError;
use crate::self_host;
use crate::settings::{self, Setting};
use crate::team_sso;
use crate::two_factor::SeedCipher;

const SIGN_IN_MINUTES: i32 = 10;
const RETURN_PATH: &str = "external";
const CALLBACK_PATH: &str = "v1/auth/external/callback";
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER_BYTES: usize = 1024 * 1024;
const DNS_LOOKUP: &str = "https://cloudflare-dns.com/dns-query";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The OpenID Connect provider this server's operator runs or chose.
    Oidc,
    Google,
    GitHub,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Oidc, Kind::Google, Kind::GitHub];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Oidc => "oidc",
            Kind::Google => "google",
            Kind::GitHub => "github",
        }
    }

    fn settings(self) -> (Setting, Setting) {
        match self {
            Kind::Oidc => (Setting::OidcClientId, Setting::OidcClientSecret),
            Kind::Google => (Setting::GoogleClientId, Setting::GoogleClientSecret),
            Kind::GitHub => (Setting::GithubClientId, Setting::GithubClientSecret),
        }
    }

    fn source(self, issuer: Option<String>) -> Result<Source, String> {
        let (authorize, token, api) = match self {
            Kind::Oidc => {
                let key = Setting::OidcIssuerUrl.key();
                let issuer = issuer.ok_or_else(|| format!("{key} is needed with {}", Setting::OidcClientId.key()))?;
                if !is_private_in_transit(&issuer) {
                    return Err(format!("{key} must be an https address: {issuer:?}"));
                }
                return Ok(Source::Issuer(issuer));
            }
            Kind::Google => ("https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", ""),
            Kind::GitHub => (
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com",
            ),
        };
        Ok(Source::Fixed(Endpoints {
            authorize: authorize.into(),
            token: token.into(),
            api: api.into(),
            issuer: String::new(),
            basic_auth: false,
        }))
    }

    fn scope(self) -> &'static str {
        match self {
            Kind::Oidc | Kind::Google => "openid email",
            Kind::GitHub => "user:email",
        }
    }
}

#[derive(Clone)]
struct Endpoints {
    authorize: String,
    token: String,
    /// GitHub's API, or the user info address of an OpenID Connect provider (empty when it has none).
    api: String,
    issuer: String,
    basic_auth: bool,
}

#[derive(Clone)]
enum Source {
    Fixed(Endpoints),
    /// Looked up in the issuer's discovery document on each sign-in.
    Issuer(String),
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// Token signatures are not checked, so nothing may travel in the clear except on this machine.
fn is_private_in_transit(address: &str) -> bool {
    let Ok(url) = Url::parse(address) else { return false };
    let on_this_machine = match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    url.scheme() == "https" || (url.scheme() == "http" && on_this_machine)
}

#[derive(Clone)]
struct Provider {
    name: String,
    kind: Kind,
    client_id: String,
    client_secret: String,
    source: Source,
    /// The verified email domains of a team's own provider; None for the server's providers.
    company: Option<Vec<String>>,
}

#[derive(Clone)]
struct Reach {
    http: reqwest::Client,
    allows: fn(&str) -> bool,
}

struct Inner {
    callback: Url,
    oidc_name: Option<String>,
    providers: Vec<Provider>,
    http: Reach,
    companies: Reach,
    cipher: SeedCipher,
    dns: String,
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
    EmailMissing,
    /// A company's provider named an address outside the domains that company verified.
    EmailDomain,
    Failed,
}

impl Denied {
    fn as_str(self) -> &'static str {
        match self {
            Denied::Cancelled => "cancelled",
            Denied::EmailUnverified => "email_unverified",
            Denied::EmailMissing => "email_missing",
            Denied::EmailDomain => "email_domain",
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
    warn!(error = ?err, "Could not read the sign-in provider's answer");
    Denied::Failed
}

fn unavailable() -> ApiError {
    ApiError::coded(StatusCode::NOT_FOUND, "EXTERNAL_PROVIDER_UNAVAILABLE")
}

fn unreachable_provider(_: Denied) -> ApiError {
    ApiError::coded(StatusCode::BAD_GATEWAY, "EXTERNAL_PROVIDER_UNREACHABLE")
}

async fn read_json<T: DeserializeOwned>(mut answer: reqwest::Response) -> Result<T, Denied> {
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(transport)? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            warn!("The sign-in provider's answer is too long");
            return Err(Denied::Failed);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|err| {
        warn!(error = %err, "Could not read the sign-in provider's answer");
        Denied::Failed
    })
}

async fn read_ok_json<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, Denied> {
    read_json(request.send().await.and_then(reqwest::Response::error_for_status).map_err(transport)?).await
}

impl ExternalAuth {
    pub fn from_env(cipher: SeedCipher) -> Self {
        Self::parse(&settings::get, cipher).unwrap_or_else(|why| panic!("{why}"))
    }

    fn parse(get: &dyn Fn(Setting) -> Option<String>, cipher: SeedCipher) -> Result<Self, String> {
        let value = |setting: Setting| get(setting).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let mut providers = Vec::new();
        for kind in Kind::ALL {
            let (id, secret) = kind.settings();
            match (value(id), value(secret)) {
                (Some(client_id), Some(client_secret)) => {
                    let source = kind.source(value(Setting::OidcIssuerUrl))?;
                    providers.push(Provider { name: kind.as_str().into(), kind, client_id, client_secret, source, company: None });
                }
                (None, None) => {}
                _ => return Err(format!("{} and {} must be set together", id.key(), secret.key())),
            }
        }
        if value(Setting::OidcIssuerUrl).is_some() && !providers.iter().any(|p| p.kind == Kind::Oidc) {
            return Err(format!("{} is needed with {}", Setting::OidcClientId.key(), Setting::OidcIssuerUrl.key()));
        }
        let oidc_name = value(Setting::OidcName).filter(|_| providers.iter().any(|p| p.kind == Kind::Oidc));
        if providers.is_empty() {
            return Ok(Self(None));
        }
        let public = value(Setting::ServerPublicUrl)
            .ok_or_else(|| format!("{} is needed to sign in with a provider", Setting::ServerPublicUrl.key()))?;
        let callback = Url::parse(&format!("{}/{CALLBACK_PATH}", public.trim_end_matches('/')))
            .map_err(|_| format!("{} is not a URL: {public:?}", Setting::ServerPublicUrl.key()))?;
        let client = || {
            reqwest::Client::builder()
                .timeout(PROVIDER_TIMEOUT)
                .user_agent("voltius-server")
                .redirect(reqwest::redirect::Policy::none())
        };
        let unbuilt = |err: reqwest::Error| format!("could not build the sign-in client: {err}");
        let mut http = client();
        if let Some(path) = value(Setting::OidcCaFile) {
            let unusable = |why: String| format!("{} can't be used: {why}", Setting::OidcCaFile.key());
            let pem = std::fs::read(&path).map_err(|err| unusable(format!("{path:?}: {err}")))?;
            let authorities = reqwest::Certificate::from_pem_bundle(&pem).map_err(|err| unusable(err.to_string()))?;
            if authorities.is_empty() {
                return Err(unusable(format!("{path:?} holds no PEM certificate")));
            }
            for authority in authorities {
                http = http.add_root_certificate(authority);
            }
        }
        let http = Reach { http: http.build().map_err(unbuilt)?, allows: is_private_in_transit };
        let outside = client().no_proxy().https_only(true).dns_resolver(Arc::new(OutsideOnly)).build().map_err(unbuilt)?;
        let companies = Reach { http: outside, allows: is_outside };
        Ok(Self(Some(Arc::new(Inner { callback, oidc_name, providers, http, companies, cipher, dns: DNS_LOOKUP.into() }))))
    }

    pub fn offered(&self) -> Vec<&'static str> {
        self.0.iter().flat_map(|inner| &inner.providers).map(|p| p.kind.as_str()).collect()
    }

    /// What the operator calls their OpenID Connect provider, when they named it.
    pub fn oidc_name(&self) -> Option<&str> {
        self.0.as_ref()?.oidc_name.as_deref()
    }

    /// Without a trailing slash, which the issuer in a stored subject may have.
    pub fn oidc_issuer(&self) -> Option<&str> {
        self.0.as_ref()?.providers.iter().find_map(|p| match &p.source {
            Source::Issuer(issuer) => Some(issuer.trim_end_matches('/')),
            Source::Fixed(_) => None,
        })
    }

    fn for_companies(&self) -> Result<&Inner, ApiError> {
        self.0
            .as_deref()
            .filter(|inner| inner.cipher.available() && !self_host::is_self_hosted())
            .ok_or(ApiError::coded(StatusCode::NOT_FOUND, "COMPANY_SIGN_IN_UNAVAILABLE"))
    }

    /// Whether teams can bring their own provider: only on the hosted service, as an operator has `OIDC_*`.
    pub fn offers_companies(&self) -> bool {
        self.for_companies().is_ok()
    }

    /// The address a company registers at its provider.
    pub fn company_callback(&self) -> Result<&str, ApiError> {
        Ok(self.for_companies()?.callback.as_str())
    }

    /// Reads the provider's discovery document, then seals the client secret for storage.
    pub async fn check_company(&self, issuer: &str, client_secret: &str) -> Result<String, ApiError> {
        let inner = self.for_companies()?;
        if !(inner.companies.allows)(issuer) {
            return Err(ApiError::coded(StatusCode::BAD_REQUEST, "COMPANY_ISSUER_INVALID"));
        }
        discover(&inner.companies, issuer).await.map_err(unreachable_provider)?;
        inner.cipher.seal(client_secret.as_bytes()).ok_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into())
    }

    pub async fn txt_records(&self, name: &str) -> Result<Vec<String>, ApiError> {
        let inner = self.for_companies()?;
        let request = inner.http.http.get(&inner.dns).query(&[("name", name), ("type", "TXT")]).header("Accept", "application/dns-json");
        let answer: Value = read_ok_json(request).await.unwrap_or_default();
        txt_values(&answer).ok_or(ApiError::coded(StatusCode::BAD_GATEWAY, "DNS_UNAVAILABLE"))
    }

    async fn provider(&self, pool: &PgPool, name: &str) -> Result<Option<(&Inner, Provider)>, sqlx::Error> {
        let Some(team_id) = team_sso::team_of(name) else {
            let inner = self.0.as_deref();
            return Ok(inner.and_then(|inner| Some((inner, inner.providers.iter().find(|p| p.name == name)?.clone()))));
        };
        let Ok(inner) = self.for_companies() else { return Ok(None) };
        let Some(stored) = team_sso::usable(pool, team_id).await? else { return Ok(None) };
        let Some(secret) = inner.cipher.open(&stored.client_secret).and_then(|secret| String::from_utf8(secret).ok()) else {
            error!(team_id = %team_id, "A company's client secret can't be opened with this TOTP_ENC_KEY");
            return Ok(None);
        };
        let provider = Provider {
            name: team_sso::provider_name(team_id),
            kind: Kind::Oidc,
            client_id: stored.client_id,
            client_secret: secret,
            source: Source::Issuer(stored.issuer),
            company: Some(stored.domains),
        };
        Ok(Some((inner, provider)))
    }

    /// Opens a sign-in and returns the address the browser goes to.
    pub async fn start(
        &self,
        pool: &PgPool,
        provider: &str,
        app_secret_hash: &str,
        return_to: ReturnTo,
    ) -> Result<String, ApiError> {
        let (inner, provider) = self.provider(pool, provider).await.map_err(db_failure)?.ok_or_else(unavailable)?;
        let hashed = app_secret_hash.len() == 64 && app_secret_hash.bytes().all(|b| b.is_ascii_hexdigit());
        let no_portal = matches!(return_to, ReturnTo::Portal { .. }) && self_host::is_self_hosted();
        if !hashed || no_portal || return_to == ReturnTo::Inline || !return_to.acceptable() {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        let endpoints = inner.endpoints(&provider).await.map_err(unreachable_provider)?;
        let (state, verifier, nonce) = (mint_secret(), mint_secret(), mint_secret());
        sqlx::query(
            "INSERT INTO external_sign_ins
                 (provider, state_hash, app_secret_hash, pkce_verifier, nonce, return_to, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(mins => $7))",
        )
        .bind(&provider.name)
        .bind(digest(&state))
        .bind(app_secret_hash.to_ascii_lowercase())
        .bind(&verifier)
        .bind(&nonce)
        .bind(Json(return_to))
        .bind(SIGN_IN_MINUTES)
        .execute(pool)
        .await
        .map_err(db_failure)?;

        let mut url = Url::parse(&endpoints.authorize).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        url.query_pairs_mut()
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", inner.callback.as_str())
            .append_pair("response_type", "code")
            .append_pair("scope", provider.kind.scope())
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &B64URL.encode(Sha256::digest(verifier.as_bytes())))
            .append_pair("code_challenge_method", "S256");
        // Optional in OpenID Connect, and some providers refuse a value they don't support.
        if provider.kind != Kind::Oidc {
            url.query_pairs_mut().append_pair("prompt", "select_account");
        }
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

        let query = match self.vouch(pool, &claimed, answer).await {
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

    async fn vouch(&self, pool: &PgPool, claimed: &Claimed, answer: Callback) -> Result<Identity, Denied> {
        let code = match (answer.code, answer.error) {
            (_, Some(error)) if error == "access_denied" => return Err(Denied::Cancelled),
            (Some(code), None) => code,
            _ => return Err(Denied::Failed),
        };
        let found = self.provider(pool, &claimed.provider).await.map_err(|err| {
            error!(error = %err, "Could not read the sign-in provider");
            Denied::Failed
        })?;
        let (inner, provider) = found.ok_or(Denied::Failed)?;
        let http = &inner.reach(&provider).http;
        let endpoints = inner.endpoints(&provider).await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", inner.callback.as_str()),
            ("code_verifier", claimed.pkce_verifier.as_str()),
        ];
        let mut request = http.post(&endpoints.token).header("Accept", "application/json");
        if endpoints.basic_auth {
            request = request.basic_auth(form_encoded(&provider.client_id), Some(form_encoded(&provider.client_secret)));
        } else {
            form.extend([("client_id", provider.client_id.as_str()), ("client_secret", provider.client_secret.as_str())]);
        }
        let answer = request.form(&form).send().await.map_err(transport)?;
        let status = answer.status();
        let tokens: Value = match read_json(answer).await {
            Err(denied) if status.is_success() => return Err(denied),
            read => read.unwrap_or_default(),
        };
        if !status.is_success() || tokens["error"].is_string() {
            let reason = tokens["error"].as_str();
            warn!(provider = %claimed.provider, %status, reason, "Sign-in provider gave no token; for a 400 or 401, check the client id and secret");
            return Err(Denied::Failed);
        }
        let token = |name: &str| tokens[name].as_str().map(str::to_string).ok_or(Denied::Failed);
        let (subject, email, owns_email) = match provider.kind {
            Kind::Oidc => {
                let claims = checked_claims(&token("id_token")?, &provider.client_id, &claimed.nonce, |iss| iss == endpoints.issuer)?;
                oidc_identity(http, &endpoints, &claims, tokens["access_token"].as_str(), provider.company.is_some()).await?
            }
            Kind::Google => google_identity(&token("id_token")?, &provider.client_id, &claimed.nonce)?,
            Kind::GitHub => github_identity(http, &endpoints.api, &token("access_token")?).await?,
        };
        let email = crate::email::normalize(&email);
        let of_company = |domains: &Vec<String>| email_domain(&email).is_some_and(|domain| domains.contains(&domain));
        if !provider.company.as_ref().is_none_or(of_company) {
            return Err(Denied::EmailDomain);
        }
        Ok(Identity { provider: provider.name, subject, email, owns_email })
    }
}

impl Inner {
    fn reach(&self, provider: &Provider) -> &Reach {
        if provider.company.is_some() { &self.companies } else { &self.http }
    }

    async fn endpoints(&self, provider: &Provider) -> Result<Endpoints, Denied> {
        match &provider.source {
            Source::Fixed(endpoints) => Ok(endpoints.clone()),
            Source::Issuer(issuer) => discover(self.reach(provider), issuer).await,
        }
    }
}

async fn discover(reach: &Reach, issuer: &str) -> Result<Endpoints, Denied> {
    let issuer = issuer.trim_end_matches('/');
    let found: Discovery = read_ok_json(reach.http.get(format!("{issuer}/.well-known/openid-configuration"))).await?;
    if found.issuer.trim_end_matches('/') != issuer {
        warn!(configured = issuer, found = %found.issuer, "The sign-in provider has another issuer than the configured one");
        return Err(Denied::Failed);
    }
    let api = found.userinfo_endpoint.unwrap_or_default();
    let used = [&found.authorization_endpoint, &found.token_endpoint, &api];
    if used.into_iter().any(|address| !address.is_empty() && !(reach.allows)(address)) {
        warn!(issuer, "The sign-in provider lists an address that is not https");
        return Err(Denied::Failed);
    }
    Ok(Endpoints {
        authorize: found.authorization_endpoint,
        token: found.token_endpoint,
        api,
        issuer: found.issuer,
        basic_auth: found
            .token_endpoint_auth_methods_supported
            .is_none_or(|methods| methods.iter().any(|m| m == "client_secret_basic")),
    })
}

/// The TXT values in a DNS-over-HTTPS answer, or None when the lookup itself failed.
fn txt_values(answer: &Value) -> Option<Vec<String>> {
    const NO_ERROR: u64 = 0;
    const NO_SUCH_NAME: u64 = 3;
    const TXT: u64 = 16;
    if !matches!(answer["Status"].as_u64()?, NO_ERROR | NO_SUCH_NAME) {
        return None;
    }
    let records = answer["Answer"].as_array().into_iter().flatten().filter(|record| record["type"] == TXT);
    // A long value comes as several quoted parts.
    Some(records.filter_map(|record| Some(record["data"].as_str()?.replace("\" \"", "").trim_matches('"').to_string())).collect())
}

async fn oidc_identity(
    http: &reqwest::Client,
    endpoints: &Endpoints,
    claims: &Value,
    access_token: Option<&str>,
    company: bool,
) -> Result<(String, String, bool), Denied> {
    let subject = claims["sub"].as_str().filter(|sub| !sub.is_empty()).ok_or(Denied::Failed)?;
    let (email, denied) = match (oidc_email(claims), access_token) {
        (Some(found), _) => (found, denies_email(claims)),
        // Some providers give the address only here.
        (None, Some(token)) if !endpoints.api.is_empty() => {
            let info: Value = read_ok_json(http.get(&endpoints.api).bearer_auth(token)).await?;
            if info["sub"] != subject {
                warn!("The sign-in provider described another person than the one who signed in");
                return Err(Denied::Failed);
            }
            (oidc_email(&info).ok_or(Denied::EmailMissing)?, denies_email(&info))
        }
        _ => return Err(Denied::EmailMissing),
    };
    // With the issuer, so a server moved to another provider can't take its people for someone else.
    Ok((format!("{} {subject}", endpoints.issuer), email, company && !denied))
}

async fn github_identity(http: &reqwest::Client, api: &str, token: &str) -> Result<(String, String, bool), Denied> {
    let read = |path: &str| read_ok_json::<Value>(http.get(format!("{api}{path}")).bearer_auth(token));
    let (user, emails) = tokio::try_join!(read("/user"), read("/user/emails"))?;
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

/// RFC 6749 2.3.1. `~` needs no encoding, and is the one sign in Entra's secrets that would get some.
fn form_encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>().replace("%7E", "~")
}

/// `email_verified` is left aside: Entra doesn't send it, Authentik says no by default, and a yes may cover an
/// address people can edit. The address is proven by email instead, as for a password sign-up.
fn oidc_email(claims: &Value) -> Option<String> {
    claims["email"].as_str().filter(|email| email.contains('@')).map(str::to_string)
}

/// A company runs the domain of its people's addresses, unless its provider says it never checked this one.
fn denies_email(claims: &Value) -> bool {
    claims["email_verified"] == false || claims["email_verified"] == "false"
}

/// The signature is not checked: the token came straight from the provider over TLS (OpenID Connect Core 3.1.3.7).
fn checked_claims(id_token: &str, client_id: &str, nonce: &str, issued_by: impl Fn(&str) -> bool) -> Result<Value, Denied> {
    let claims: Value = id_token
        .split('.')
        .nth(1)
        .and_then(|payload| B64URL.decode(payload).ok())
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or(Denied::Failed)?;
    let issued = claims["iss"].as_str().is_some_and(issued_by);
    let for_us = match &claims["aud"] {
        Value::Array(all) => all.iter().any(|aud| aud == client_id) && (all.len() == 1 || claims["azp"] == client_id),
        one => one == client_id,
    };
    let live = claims["exp"].as_i64().is_some_and(|exp| exp > Utc::now().timestamp());
    if !issued || !live || !for_us || claims["nonce"] != nonce {
        warn!("Refused a token meant for another sign-in");
        return Err(Denied::Failed);
    }
    Ok(claims)
}

fn google_identity(id_token: &str, client_id: &str, nonce: &str) -> Result<(String, String, bool), Denied> {
    let claims = checked_claims(id_token, client_id, nonce, |iss| {
        matches!(iss, "https://accounts.google.com" | "accounts.google.com")
    })?;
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

/// `RowNotFound` means the ticket was already spent or has expired.
async fn spend(conn: &mut PgConnection, ticket: &str) -> Result<Identity, sqlx::Error> {
    sqlx::query_as(
        "UPDATE external_sign_ins SET consumed_at = now()
         WHERE ticket_hash = $1 AND consumed_at IS NULL AND expires_at > now()
         RETURNING provider, subject, email, owns_email",
    )
    .bind(digest(ticket))
    .fetch_one(conn)
    .await
}

/// Spends the ticket on this account.
pub async fn attach(conn: &mut PgConnection, ticket: &str, user_id: Uuid) -> Result<(), sqlx::Error> {
    let identity = spend(conn, ticket).await?;
    // The operator or the company moved to another provider: the identity from the old one can't sign in any more.
    sqlx::query(
        "DELETE FROM user_external_identities
         WHERE user_id = $1 AND provider = $2 AND (provider = 'oidc' OR provider LIKE 'team:%') AND split_part(subject, ' ', 1) <> split_part($3, ' ', 1)",
    )
    .bind(user_id)
    .bind(&identity.provider)
    .bind(&identity.subject)
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO user_external_identities (user_id, provider, subject, email) VALUES ($1, $2, $3, $4)")
        .bind(user_id)
        .bind(&identity.provider)
        .bind(&identity.subject)
        .bind(&identity.email)
        .execute(&mut *conn)
        .await?;
    team_sso::record(conn, &identity, user_id).await
}

fn refused_ticket(err: sqlx::Error) -> ApiError {
    match err {
        sqlx::Error::RowNotFound => expired(),
        sqlx::Error::Database(e) if e.is_unique_violation() => {
            let already_linked = e.constraint() == Some("user_external_identities_user_id_provider_key");
            ApiError::coded(
                StatusCode::CONFLICT,
                if already_linked { "EXTERNAL_PROVIDER_ALREADY_LINKED" } else { "EXTERNAL_ACCOUNT_IN_USE" },
            )
        }
        other => db_failure(other),
    }
}

/// `attach` for an account that already exists; the caller has checked the password and the second factor.
pub async fn link(pool: &PgPool, ticket: &str, user_id: Uuid) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(db_failure)?;
    attach(&mut tx, ticket, user_id).await.map_err(refused_ticket)?;
    tx.commit().await.map_err(db_failure)?;
    info!(user_id = %user_id, "Linked a sign-in provider");
    Ok(())
}

/// Spends the ticket and names the account it may open billing for, with the linked identity that proves it.
/// A company's provider can't: the plan is the person's, and the company decides who its provider says they are.
pub async fn billing_account(pool: &PgPool, ticket: &str) -> Result<(Uuid, Uuid), ApiError> {
    let mut conn = pool.acquire().await.map_err(db_failure)?;
    let identity = spend(&mut conn, ticket).await.map_err(refused_ticket)?;
    if team_sso::team_of(&identity.provider).is_some() {
        return Err(unavailable());
    }
    let found: Option<(Uuid, Uuid, bool)> = sqlx::query_as(
        "SELECT u.id, i.id, u.is_banned FROM user_external_identities i JOIN users u ON u.id = i.user_id
         WHERE i.provider = $1 AND i.subject = $2 AND u.deleted_at IS NULL",
    )
    .bind(&identity.provider)
    .bind(&identity.subject)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_failure)?;
    match found {
        Some((_, _, true)) => Err(StatusCode::FORBIDDEN.into()),
        Some((user_id, identity, false)) => Ok((user_id, identity)),
        None => Err(ApiError::coded(StatusCode::CONFLICT, "EXTERNAL_ACCOUNT_NOT_LINKED")),
    }
}

/// Notes a company sign-in for an account that already has a session. It can't open the account later, unlike `link`.
pub async fn confirm_company(pool: &PgPool, ticket: &str, team_id: Uuid, user_id: Uuid) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(db_failure)?;
    let identity = spend(&mut tx, ticket).await.map_err(refused_ticket)?;
    if identity.provider != team_sso::provider_name(team_id) {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let someone_else: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_external_identities WHERE provider = $1 AND subject = $2 AND user_id <> $3)",
    )
    .bind(&identity.provider)
    .bind(&identity.subject)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_failure)?;
    if someone_else {
        return Err(ApiError::coded(StatusCode::CONFLICT, "EXTERNAL_ACCOUNT_IN_USE"));
    }
    team_sso::record(&mut tx, &identity, user_id).await.map_err(refused_ticket)?;
    tx.commit().await.map_err(db_failure)
}

#[cfg(test)]
impl ExternalAuth {
    pub fn absent() -> Self {
        Self(None)
    }

    pub fn for_tests(base: &str) -> Self {
        let real = Self::parse(&|setting| match setting {
            Setting::ServerPublicUrl => Some("https://api.voltius.test".into()),
            Setting::OidcIssuerUrl => Some("https://id.voltius.test".into()),
            Setting::OidcName => Some("Acme".into()),
            Setting::OidcClientId | Setting::GoogleClientId | Setting::GithubClientId => Some("client".into()),
            Setting::OidcClientSecret | Setting::GoogleClientSecret | Setting::GithubClientSecret => Some("secret".into()),
            _ => None,
        }, SeedCipher::for_tests())
        .unwrap();
        let mut inner = Arc::into_inner(real.0.unwrap()).unwrap();
        inner.companies = inner.http.clone();
        inner.dns = format!("{base}/dns-query");
        for provider in &mut inner.providers {
            match &mut provider.source {
                Source::Issuer(issuer) => *issuer = format!("{base}/oidc"),
                Source::Fixed(endpoints) => {
                    endpoints.token = format!("{base}/{}/token", provider.kind.as_str());
                    endpoints.api = base.to_string();
                }
            }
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
        ExternalAuth::parse(&|setting| set.iter().find(|(s, _)| *s == setting).map(|(_, v)| v.to_string()), SeedCipher::for_tests())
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

    #[test]
    fn an_openid_provider_needs_all_three_values_and_https() {
        let with = |issuer: &str| {
            parse(&[
                (Setting::ServerPublicUrl, "https://api.test"),
                (Setting::OidcIssuerUrl, issuer),
                (Setting::OidcClientId, "id"),
                (Setting::OidcClientSecret, "s"),
            ])
        };
        assert_eq!(with("https://id.example.com/realms/acme").unwrap().offered(), ["oidc"]);
        assert_eq!(with("http://localhost:8080").unwrap().offered(), ["oidc"]);
        assert!(with("http://id.example.com").is_err());
        assert!(with("id.example.com").is_err());
        assert!(with("").is_err());
        assert!(parse(&[(Setting::OidcIssuerUrl, "https://id.example.com")]).is_err());
    }

    #[test]
    fn a_token_for_several_clients_must_have_been_asked_for_by_this_one() {
        let nonce = mint_secret();
        let read = |change: fn(&mut Value)| google_identity(&token(&nonce, change), "client", &nonce).is_ok();
        assert!(read(|c| c["aud"] = json!(["client"])));
        assert!(!read(|c| c["aud"] = json!(["client", "other"])));
        assert!(!read(|c| { c["aud"] = json!(["client", "other"]); c["azp"] = json!("other") }));
        assert!(read(|c| { c["aud"] = json!(["client", "other"]); c["azp"] = json!("client") }));
        assert!(!read(|c| c["aud"] = json!(["other"])));
    }

    #[test]
    fn a_txt_answer_gives_whole_values_and_a_failed_lookup_none() {
        let found = json!({ "Status": 0, "Answer": [
            { "type": 5, "data": "alias.acme.test." },
            { "type": 16, "data": "\"voltius-\" \"verify=abc\"" },
        ] });
        assert_eq!(txt_values(&found), Some(vec!["voltius-verify=abc".to_string()]));
        assert_eq!(txt_values(&json!({ "Status": 3 })), Some(vec![]));
        assert_eq!(txt_values(&json!({ "Status": 2 })), None);
        assert_eq!(txt_values(&Value::Null), None);
    }

    #[test]
    fn only_an_address_counts_as_an_email() {
        assert_eq!(oidc_email(&json!({ "email": "ada@acme.test", "email_verified": false })).as_deref(), Some("ada@acme.test"));
        assert_eq!(oidc_email(&json!({ "email": "ada" })), None);
        assert_eq!(oidc_email(&json!({})), None);
    }

    #[test]
    fn a_name_without_its_provider_is_not_shown() {
        let google = [
            (Setting::ServerPublicUrl, "https://api.test"),
            (Setting::GoogleClientId, "id"),
            (Setting::GoogleClientSecret, "s"),
            (Setting::OidcName, "Acme"),
        ];
        assert_eq!(parse(&google).unwrap().oidc_name(), None);
    }

    #[test]
    fn a_certificate_file_without_a_certificate_stops_the_start() {
        let set = [
            (Setting::ServerPublicUrl, "https://api.test"),
            (Setting::OidcIssuerUrl, "https://id.test"),
            (Setting::OidcClientId, "id"),
            (Setting::OidcClientSecret, "s"),
            (Setting::OidcCaFile, "/nowhere/ca.pem"),
        ];
        assert!(parse(&set).err().unwrap().contains("OIDC_CA_FILE"));
        let empty = std::env::temp_dir().join(format!("{}.pem", Uuid::new_v4()));
        std::fs::write(&empty, "no certificate").unwrap();
        let mut set = set;
        set[4].1 = empty.to_str().unwrap();
        assert!(parse(&set).err().unwrap().contains("holds no PEM certificate"));
        std::fs::remove_file(&empty).unwrap();
    }

    #[test]
    fn a_secret_is_encoded_for_the_header() {
        assert_eq!(form_encoded("a:b c~d%"), "a%3Ab+c~d%25");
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
