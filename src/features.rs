//! Operator switches for self-hosted deployments.

use crate::settings::{self, Setting};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Extension,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features {
    pub registration: bool,
    pub team_invites: bool,
    pub handles_from_email: bool,
}

impl Features {
    pub fn from_env() -> Self {
        Self::from_lookup(&settings::get).unwrap_or_else(|e| panic!("{e}"))
    }

    /// The switches as `get` reports them; also checks a change before it is saved.
    pub fn from_lookup(get: &dyn Fn(Setting) -> Option<String>) -> Result<Self, String> {
        let flag = |setting: Setting, default: bool| {
            parse_flag(get(setting).as_deref(), default)
                .map_err(|v| format!("{}={v:?} is not a boolean (use true or false)", setting.key()))
        };
        Ok(Self {
            registration: flag(Setting::RegistrationEnabled, true)?,
            team_invites: flag(Setting::TeamInvitesEnabled, true)?,
            handles_from_email: flag(Setting::HandlesFromEmail, false)?,
        })
    }

    pub(crate) fn registration_open(&self) -> Result<(), crate::routes::ApiError> {
        if self.registration {
            return Ok(());
        }
        Err(crate::routes::ApiError::coded(StatusCode::FORBIDDEN, "REGISTRATION_DISABLED"))
    }

    pub(crate) fn team_invites_open(&self) -> Result<(), crate::routes::ApiError> {
        if self.team_invites {
            return Ok(());
        }
        Err(crate::routes::ApiError::coded(StatusCode::FORBIDDEN, "TEAM_INVITES_DISABLED"))
    }

    #[cfg(test)]
    pub fn open() -> Self {
        Self { registration: true, team_invites: true, handles_from_email: false }
    }
}

// A typo must not silently leave a feature the operator meant to close open.
fn parse_flag(value: Option<&str>, default: bool) -> Result<bool, String> {
    match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(default),
        Some("true") | Some("1") | Some("yes") | Some("on") => Ok(true),
        Some("false") | Some("0") | Some("no") | Some("off") => Ok(false),
        Some(other) => Err(other.to_string()),
    }
}

/// Puts the switches as they are now on each request, so a change saved in the dashboard applies
/// to the next request. `startup` stands in should they ever fail to parse, which saving prevents.
pub async fn current(State(startup): State<Features>, mut req: Request, next: Next) -> Response {
    let features = Features::from_lookup(&settings::get).unwrap_or_else(|e| {
        tracing::error!(error = %e, "Feature switches do not parse; keeping the ones from startup");
        startup
    });
    req.extensions_mut().insert(features);
    next.run(req).await
}

async fn deny_unless(enabled: bool, code: &'static str, req: Request, next: Next) -> Response {
    if enabled {
        return next.run(req).await;
    }
    crate::routes::coded_error(StatusCode::FORBIDDEN, code)
}

pub async fn require_team_invites(
    Extension(features): Extension<Features>,
    req: Request,
    next: Next,
) -> Response {
    match features.team_invites_open() {
        Ok(()) => next.run(req).await,
        Err(refusal) => refusal.into_response(),
    }
}

pub async fn require_handle_self_service(
    Extension(features): Extension<Features>,
    req: Request,
    next: Next,
) -> Response {
    deny_unless(!features.handles_from_email, "HANDLE_MANAGED", req, next).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware::from_fn, routing::post, Router};
    use tower::ServiceExt;

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    async fn register_handler(
        Extension(features): Extension<Features>,
    ) -> Result<StatusCode, crate::routes::ApiError> {
        features.registration_open()?;
        Ok(StatusCode::OK)
    }

    async fn call(features: Features) -> (StatusCode, StatusCode) {
        let app = Router::new()
            .route("/register", post(register_handler))
            .route("/invite", post(ok_handler).layer(from_fn(require_team_invites)))
            .layer(Extension(features));
        let mut statuses = Vec::new();
        for uri in ["/register", "/invite"] {
            let resp = app
                .clone()
                .oneshot(Request::post(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            statuses.push(resp.status());
        }
        (statuses[0], statuses[1])
    }

    #[tokio::test]
    async fn a_saved_switch_applies_to_the_next_request() {
        let app = Router::new()
            .route("/register", post(register_handler))
            .layer(axum::middleware::from_fn_with_state(Features::open(), current));
        let status = |app: Router| async move {
            app.oneshot(Request::post("/register").body(Body::empty()).unwrap()).await.unwrap().status()
        };
        assert_eq!(status(app.clone()).await, StatusCode::OK);
        let _saved = crate::settings::store::StoredForTest::set(&[(Setting::RegistrationEnabled, "false")]);
        assert_eq!(status(app).await, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_bad_value_names_its_setting() {
        let lookup = |s: Setting| (s == Setting::TeamInvitesEnabled).then(|| "maybe".to_string());
        assert_eq!(
            Features::from_lookup(&lookup),
            Err("TEAM_INVITES_ENABLED=\"maybe\" is not a boolean (use true or false)".to_string())
        );
    }

    #[test]
    fn unset_or_empty_takes_the_default() {
        assert_eq!(parse_flag(None, true), Ok(true));
        assert_eq!(parse_flag(Some(""), true), Ok(true));
        assert_eq!(parse_flag(None, false), Ok(false));
        assert_eq!(parse_flag(Some("  "), false), Ok(false));
        assert_eq!(parse_flag(Some(" TRUE "), false), Ok(true));
    }

    #[test]
    fn false_spellings_turn_it_off() {
        for v in ["false", "FALSE", "0", "no", "off"] {
            assert_eq!(parse_flag(Some(v), true), Ok(false), "{v}");
        }
    }

    #[test]
    fn unknown_value_is_rejected_not_defaulted() {
        assert_eq!(parse_flag(Some("disabled"), true), Err("disabled".to_string()));
    }

    #[tokio::test]
    async fn each_switch_closes_only_its_own_route() {
        let all = Features::open();
        assert_eq!(call(all).await, (StatusCode::OK, StatusCode::OK));
        assert_eq!(
            call(Features { registration: false, ..all }).await,
            (StatusCode::FORBIDDEN, StatusCode::OK)
        );
        assert_eq!(
            call(Features { team_invites: false, ..all }).await,
            (StatusCode::OK, StatusCode::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn refusal_names_the_disabled_feature() {
        let app = Router::new()
            .route("/register", post(register_handler))
            .layer(Extension(Features { registration: false, ..Features::open() }));
        let resp = app
            .oneshot(Request::post("/register").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!({ "error": "REGISTRATION_DISABLED" }));
    }

    #[tokio::test]
    async fn handle_lock_names_itself_and_only_when_switched_on() {
        async fn status(features: Features) -> (StatusCode, serde_json::Value) {
            let app = Router::new()
                .route("/handle", post(ok_handler))
                .layer(from_fn(require_handle_self_service))
                .layer(Extension(features));
            let resp = app.oneshot(Request::post("/handle").body(Body::empty()).unwrap()).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
        }
        assert_eq!(status(Features::open()).await.0, StatusCode::OK);
        assert_eq!(
            status(Features { handles_from_email: true, ..Features::open() }).await,
            (StatusCode::FORBIDDEN, serde_json::json!({ "error": "HANDLE_MANAGED" }))
        );
    }
}
