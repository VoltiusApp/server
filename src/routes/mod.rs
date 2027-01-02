pub mod account_deletion;
pub mod admin;
pub mod admin_settings;
pub mod admin_teams;
pub mod admin_terminal;
pub mod audit;
pub mod auth;
pub mod billing;
pub mod billing_downgrade;
pub mod billing_sign_in;
pub mod billing_upgrade;
pub mod client_version;
pub mod device_approvals;
pub mod external_auth;
pub mod health;
pub mod invitations;
pub mod member_identity_picks;
pub mod member_names;
pub mod meta;
pub mod metrics;
pub mod presence;
pub mod resend_webhook;
pub mod session_codes;
pub mod sync;
pub mod team_enrollment;
pub mod team_grants;
pub mod team_lock_policy;
pub mod team_policy;
pub mod team_sync;
pub mod team_objects;
pub mod team_object_prefs;
pub mod team_permission_preview;
pub mod team_ownership;
pub mod team_rule_sets;
pub mod team_sso;
pub mod teams;
pub mod terminal;
pub mod passkeys;
pub mod two_factor;
pub mod users;
pub mod waitlist;
pub mod webhooks;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};

/// The one 403 a client must be able to tell apart from every other refusal:
/// "verify your email" is a step the user can actually take. Shared by the
/// checkout gate and the handle-claim gate so the two cannot drift.
pub(crate) fn email_not_verified_response() -> Response {
    coded_error(StatusCode::FORBIDDEN, "EMAIL_NOT_VERIFIED")
}

/// Mail to the address bounced or is suppressed: resending cannot help, changing it can.
pub(crate) fn email_undeliverable_response() -> Response {
    coded_error(StatusCode::UNPROCESSABLE_ENTITY, "EMAIL_UNDELIVERABLE")
}

pub(crate) fn coded_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}

pub fn coded_error_with(status: StatusCode, code: &str, extra: serde_json::Value) -> Response {
    let mut body = serde_json::json!({ "error": code });
    if let serde_json::Value::Object(fields) = extra {
        for (k, v) in fields {
            body[k] = v;
        }
    }
    (status, Json(body)).into_response()
}

#[derive(Debug)]
pub(crate) struct ApiError(pub StatusCode, pub Option<&'static str>);

impl ApiError {
    pub(crate) fn coded(status: StatusCode, code: &'static str) -> Self {
        ApiError(status, Some(code))
    }
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        ApiError(status, None)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self.1 {
            Some(code) => coded_error(self.0, code),
            None => self.0.into_response(),
        }
    }
}
