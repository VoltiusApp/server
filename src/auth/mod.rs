use crate::settings::{self, Setting};
pub mod jwt;
pub mod password;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use sqlx::PgPool;
use tracing::{error, warn};
use uuid::Uuid;

use crate::body_drain::refuse;
use jwt::Claims;

/// Thin wrapper so existing handlers keep using `auth.0` (UUID).
#[derive(Debug, Clone, Copy)]
pub struct AuthUser(pub Uuid);

/// Admin identity injected by require_admin_key.
#[derive(Debug, Clone)]
pub struct AdminEmail(pub String);

/// Full JWT claims — injected alongside AuthUser for tier-aware handlers.
#[derive(Debug, Clone)]
pub struct AuthClaims(pub Claims);

/// The login session the caller's access token belongs to, if it carries one.
#[derive(Debug, Clone, Copy, Default)]
pub struct CurrentSession(pub Option<Uuid>);

/// Decodes an access token and refuses one whose login session has ended or whose account is deleted.
/// `is_banned` is replaced by the live value: the claim is only as fresh as the token.
pub async fn authenticate(pool: &PgPool, token: &str) -> Result<Claims, StatusCode> {
    authenticate_as(pool, token, &[jwt::ACCESS]).await
}

/// The token kinds a route takes. A billing token opens nothing outside these paths.
fn accepted_kinds(path: &str) -> &'static [&'static str] {
    if path.starts_with("/v1/billing/") || path == "/v1/promos" || path == "/v1/promos/events" {
        &[jwt::ACCESS, jwt::BILLING]
    } else {
        &[jwt::ACCESS]
    }
}

async fn authenticate_as(pool: &PgPool, token: &str, kinds: &[&str]) -> Result<Claims, StatusCode> {
    let mut claims = jwt::validate_token_of(token, kinds).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let standing = crate::login_sessions::standing(pool, claims.sub, claims.sid).await.map_err(|e| {
        error!(error = %e, user_id = %claims.sub, "Failed to check login session");
        StatusCode::SERVICE_UNAVAILABLE
    })?;
    match standing {
        Some((banned, true)) => {
            claims.is_banned = banned;
            Ok(claims)
        }
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

pub async fn auth_middleware(State(pool): State<PgPool>, mut req: Request, next: Next) -> Result<Response, StatusCode> {
    let path = req.uri().path().to_owned();

    let header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Some(header) = header else {
        warn!(path = %path, "Unauthorized request missing authorization header");
        return Err(refuse(req, StatusCode::UNAUTHORIZED).await);
    };

    let Some(token) = header.strip_prefix("Bearer ") else {
        warn!(path = %path, "Unauthorized request with malformed authorization header");
        return Err(refuse(req, StatusCode::UNAUTHORIZED).await);
    };

    let claims = match authenticate_as(&pool, token, accepted_kinds(&path)).await {
        Ok(claims) => claims,
        Err(status) => {
            warn!(path = %path, %status, "Unauthorized request with invalid or ended access token");
            return Err(refuse(req, status).await);
        }
    };

    if claims.is_banned {
        let reason = "Your account has been suspended.".to_string();
        warn!(path = %path, user_id = %claims.sub, "Banned user attempted request");
        crate::body_drain::drain_body(req).await;
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "banned", "reason": reason})),
        )
            .into_response());
    }

    req.extensions_mut().insert(AuthUser(claims.sub));
    req.extensions_mut().insert(CurrentSession(claims.sid));
    req.extensions_mut().insert(AuthClaims(claims));
    Ok(next.run(req).await)
}

/// Middleware that gates a route to Pro-or-above users (including active trial).
pub async fn require_pro(
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = req.extensions().get::<AuthClaims>().cloned();
    match claims {
        Some(AuthClaims(c)) if c.is_pro_active() => Ok(next.run(req).await),
        Some(_) => {
            warn!(path = %req.uri().path(), "Pro feature accessed by free-tier user");
            Err(refuse(req, StatusCode::PAYMENT_REQUIRED).await)
        }
        None => Err(refuse(req, StatusCode::UNAUTHORIZED).await),
    }
}

/// Middleware that authenticates admin API calls via a shared secret header.
/// Reads ADMIN_SECRET env var; injects AdminEmail from X-Admin-Email header.
pub async fn require_admin_key(mut req: Request, next: Next) -> Result<Response, StatusCode> {
    let secret = settings::get(Setting::AdminSecret).unwrap_or_default();
    if secret.is_empty() {
        warn!("ADMIN_SECRET not set — rejecting admin request");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let provided = req
        .headers()
        .get("x-admin-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided != secret {
        warn!(path = %req.uri().path(), "Admin request with invalid X-Admin-Key");
        return Err(StatusCode::UNAUTHORIZED);
    }
    let email = req
        .headers()
        .get("x-admin-email")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    req.extensions_mut().insert(AdminEmail(email));
    Ok(next.run(req).await)
}

/// Middleware that gates a route to Teams-or-above users.
pub async fn require_teams(
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = req.extensions().get::<AuthClaims>().cloned();
    match claims {
        Some(AuthClaims(c)) if c.owns_teams_plan() => Ok(next.run(req).await),
        Some(_) => {
            warn!(path = %req.uri().path(), "Teams feature accessed by non-teams user");
            Err(StatusCode::PAYMENT_REQUIRED)
        }
        None => Err(StatusCode::UNAUTHORIZED),
    }
}

#[cfg(test)]
mod authz_tests {
    //! Enforcement tests for the request-gating middlewares. `require_admin_key`
    //! is the *entire* authorization surface for `routes::admin` (those handlers
    //! carry no inline checks), and `require_pro` / `require_teams` / the banned
    //! branch of `auth_middleware` gate large swaths of the API. Each is driven
    //! through a throwaway `Router` via `oneshot`. These are pure (no DB), so they
    //! run without `TEST_DATABASE_URL`.
    use super::*;
    use crate::test_support::{dead_pool, env_lock, EnvLockGuard};
    use axum::{
        body::Body,
        http::Request,
        middleware::{from_fn, from_fn_with_state},
        routing::get,
        Extension, Router,
    };
    use tower::ServiceExt;

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    async fn echo_admin(Extension(AdminEmail(email)): Extension<AdminEmail>) -> String {
        email
    }

    // A far-future expiry; the tier middlewares don't check exp, they read `tier`.
    fn claims(tier: &str, is_banned: bool) -> Claims {
        Claims {
            sub: Uuid::new_v4(),
            exp: 4_102_444_800,
            iat: 0,
            kind: "access".to_string(),
            tier: tier.to_string(),
            trial_ends_at: None,
            trial_used: false,
            is_admin: false,
            is_banned,
            email_verified: true,
            ver: 0,
            jti: None,
            billing_tier: None,
            seat_team: None,
            sid: None,
            billing_identity: None,
        }
    }

    // ── require_admin_key (the admin.rs gate) ─────────────────────────────────

    #[tokio::test]
    async fn require_admin_key_rejects_missing_key() {
        let _guard = EnvLockGuard(env_lock());
        std::env::set_var("ADMIN_SECRET", "sekret");
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_admin_key));

        let resp = app
            .oneshot(Request::builder().uri("/x").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn require_admin_key_rejects_wrong_key() {
        let _guard = EnvLockGuard(env_lock());
        std::env::set_var("ADMIN_SECRET", "sekret");
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_admin_key));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("x-admin-key", "wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn require_admin_key_service_unavailable_without_secret() {
        let _guard = EnvLockGuard(env_lock());
        std::env::remove_var("ADMIN_SECRET");
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_admin_key));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("x-admin-key", "anything")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn require_admin_key_allows_correct_key_and_injects_email() {
        let _guard = EnvLockGuard(env_lock());
        std::env::set_var("ADMIN_SECRET", "sekret");
        let app = Router::new()
            .route("/x", get(echo_admin))
            .layer(from_fn(require_admin_key));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("x-admin-key", "sekret")
                    .header("x-admin-email", "admin@voltius.app")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], b"admin@voltius.app");
    }

    // ── require_pro ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn require_pro_payment_required_for_free() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_pro));

        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        req.extensions_mut().insert(AuthClaims(claims("free", false)));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn require_pro_allows_pro() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_pro));

        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        req.extensions_mut().insert(AuthClaims(claims("pro", false)));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn status_for(layer_teams: bool, c: Claims) -> StatusCode {
        let route = Router::new().route("/x", get(ok_handler));
        let app = if layer_teams { route.layer(from_fn(require_teams)) } else { route.layer(from_fn(require_pro)) };
        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        req.extensions_mut().insert(AuthClaims(c));
        app.oneshot(req).await.unwrap().status()
    }

    fn seat_only() -> Claims {
        let mut c = claims("teams", false);
        c.billing_tier = Some("free".to_string());
        c
    }

    #[tokio::test]
    async fn require_pro_accepts_seat_member() {
        assert_eq!(status_for(false, seat_only()).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn require_teams_refuses_seat_only_member() {
        assert_eq!(status_for(true, seat_only()).await, StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn require_teams_accepts_old_token_without_billing_tier() {
        assert_eq!(status_for(true, claims("teams", false)).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn require_pro_unauthorized_without_claims() {
        // No auth_middleware upstream → no AuthClaims in extensions → 401, not 402.
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_pro));

        let resp = app
            .oneshot(Request::builder().uri("/x").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ── require_teams ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn require_teams_payment_required_for_pro() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_teams));

        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        // pro is above free but below teams — must still be rejected.
        req.extensions_mut().insert(AuthClaims(claims("pro", false)));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn require_teams_allows_business() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_teams));

        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        req.extensions_mut().insert(AuthClaims(claims("business", false)));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn require_teams_allows_teams_tier() {
        // Guards against a regression that drops the literal "teams" from the
        // owns_teams_plan match and 402s real Teams (non-business) subscribers.
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn(require_teams));

        let mut req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        req.extensions_mut().insert(AuthClaims(claims("teams", false)));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── auth_middleware (banned gate) ─────────────────────────────────────────

    #[tokio::test]
    async fn auth_middleware_rejects_missing_header() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(dead_pool().await, auth_middleware));

        let resp = app
            .oneshot(Request::builder().uri("/x").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_middleware_rejects_non_bearer_header() {
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(dead_pool().await, auth_middleware));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("authorization", "Token abc123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_middleware_rejects_invalid_token() {
        let _guard = EnvLockGuard(env_lock());
        crate::test_support::set_jwt_secret();
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(dead_pool().await, auth_middleware));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("authorization", "Bearer not.a.jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn auth_middleware_forbids_banned_user() {
        let _guard = EnvLockGuard(env_lock());
        crate::test_support::set_jwt_secret();
        let pool = crate::test_pool_or_skip!();
        let user = crate::test_support::seed_user(&pool).await;
        sqlx::query("UPDATE users SET is_banned = TRUE WHERE id = $1").bind(user).execute(&pool).await.unwrap();
        let token =
            jwt::create_access_token(user, jwt::PlanClaims::own("pro"), None, false, false, false, true, None).unwrap();
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(pool, auth_middleware));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn auth_middleware_allows_valid_user() {
        let _guard = EnvLockGuard(env_lock());
        crate::test_support::set_jwt_secret();
        let pool = crate::test_pool_or_skip!();
        let user = crate::test_support::seed_user(&pool).await;
        let token =
            jwt::create_access_token(user, jwt::PlanClaims::own("pro"), None, false, false, false, true, None).unwrap();
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(pool, auth_middleware));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn auth_middleware_fails_closed_when_the_session_cannot_be_checked() {
        let _guard = EnvLockGuard(env_lock());
        crate::test_support::set_jwt_secret();
        let token = jwt::create_access_token(
            Uuid::new_v4(),
            jwt::PlanClaims::own("pro"),
            None,
            false,
            false,
            false,
            true,
            Some(Uuid::new_v4()),
        )
        .unwrap();
        let app = Router::new()
            .route("/x", get(ok_handler))
            .layer(from_fn_with_state(dead_pool().await, auth_middleware));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
