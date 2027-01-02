//! Public metadata endpoint.
//!
//! Lets clients (desktop, admin dashboard) discover server-wide flags
//! without authenticating: whether the server is self-hosted (i.e. has no
//! Stripe configuration) and which operator switches are on.

use axum::{Extension, Json};
use serde::Serialize;

use crate::{external_auth::ExternalAuth, features::Features, passkeys::Passkeys, routes::team_objects, self_host, two_factor::SeedCipher};

#[derive(Serialize)]
pub struct MetaResponse {
    pub self_hosted: bool,
    pub billing_enabled: bool,
    pub registration_enabled: bool,
    pub team_invites_enabled: bool,
    pub identity_picks: bool,
    pub handles_from_email: bool,
    /// A client must not upload a type missing from this list; a server that omits the field predates it.
    pub team_secret_types: Vec<&'static str>,
    /// Whether accounts can enrol a second factor here; absent on servers that predate it.
    pub two_factor: bool,
    /// Whether a passkey can be a second factor here: needs a relying party and the portal.
    pub passkeys: bool,
    /// `PUT /v1/auth/wrapped-user-secrets` honours `expected_wrapped_user_secrets`; absent on servers that predate it.
    pub wrapped_secrets_cas: bool,
    /// Only Owners confer the Owner role, and `PUT /v1/teams/:id/billing-owner` exists.
    pub multi_owner: bool,
    pub permission_preview: bool,
    /// The server can send email; without it registration auto-verifies and enrolment tokens must require approval.
    pub email_delivery: bool,
    /// Providers people can sign in with here, in display order; absent on servers that predate it.
    pub external_sign_in: Vec<&'static str>,
    /// Whether those providers also open the web portal, for billing only; absent on servers that predate it.
    pub portal_sign_in: bool,
    /// What the operator calls the `oidc` provider; null when they left it unnamed.
    pub oidc_name: Option<String>,
    /// Whether teams can bring their own provider here; absent on servers that predate it.
    pub company_sign_in: bool,
}

pub async fn get_meta(
    Extension(features): Extension<Features>,
    Extension(cipher): Extension<SeedCipher>,
    Extension(passkeys): Extension<Passkeys>,
    Extension(external): Extension<ExternalAuth>,
) -> Json<MetaResponse> {
    Json(meta_response(&features, &cipher, &passkeys, &external, crate::email::delivery_configured()))
}

fn meta_response(
    features: &Features,
    cipher: &SeedCipher,
    passkeys: &Passkeys,
    external: &ExternalAuth,
    email_delivery: bool,
) -> MetaResponse {
    let self_hosted = self_host::is_self_hosted();
    MetaResponse {
        self_hosted,
        billing_enabled: !self_hosted,
        registration_enabled: features.registration,
        team_invites_enabled: features.team_invites,
        identity_picks: true,
        handles_from_email: features.handles_from_email,
        team_secret_types: team_objects::secret_types(),
        two_factor: cipher.available(),
        passkeys: passkeys.available(),
        wrapped_secrets_cas: true,
        multi_owner: true,
        permission_preview: true,
        email_delivery,
        external_sign_in: external.offered(),
        portal_sign_in: !self_hosted && !external.offered().is_empty(),
        oidc_name: external.oidc_name().map(str::to_string),
        company_sign_in: external.offers_companies(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn meta_advertises_identity_picks() {
        let Json(meta) = get_meta(Extension(Features::open()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        let body = serde_json::to_value(&meta).unwrap();
        assert_eq!(body["identity_picks"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn meta_advertises_the_team_secret_types_it_accepts() {
        let Json(meta) = get_meta(Extension(Features::open()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        let body = serde_json::to_value(&meta).unwrap();
        let types = body["team_secret_types"].as_array().unwrap();
        assert!(types.contains(&serde_json::json!("connection_knock_sequence")));
        assert!(types.contains(&serde_json::json!("connection_password")));
    }

    #[tokio::test]
    async fn meta_reports_the_handle_switch() {
        let Json(meta) = get_meta(Extension(Features { handles_from_email: true, ..Features::open() }), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        assert_eq!(serde_json::to_value(&meta).unwrap()["handles_from_email"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn meta_offers_two_factor_only_with_a_seed_key() {
        for (cipher, offered) in [(SeedCipher::for_tests(), true), (SeedCipher::absent(), false)] {
            let Json(meta) = get_meta(Extension(Features::open()), Extension(cipher), Extension(Passkeys::absent()), Extension(ExternalAuth::absent())).await;
            let body = serde_json::to_value(&meta).unwrap();
            assert_eq!(body["two_factor"], serde_json::json!(offered));
            assert_eq!(body["passkeys"], serde_json::json!(false));
        }
    }

    #[tokio::test]
    async fn meta_offers_passkeys_only_with_a_relying_party() {
        let Json(meta) =
            get_meta(Extension(Features::open()), Extension(SeedCipher::absent()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        assert_eq!(serde_json::to_value(&meta).unwrap()["passkeys"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn meta_lists_the_sign_in_providers() {
        for (external, listed, name) in [
            (ExternalAuth::absent(), vec![], None),
            (ExternalAuth::for_tests("http://unused"), vec!["oidc", "google", "github"], Some("Acme")),
        ] {
            let Json(meta) =
                get_meta(Extension(Features::open()), Extension(SeedCipher::absent()), Extension(Passkeys::absent()), Extension(external)).await;
            assert_eq!(serde_json::to_value(&meta).unwrap()["external_sign_in"], serde_json::json!(listed));
            assert_eq!(serde_json::to_value(&meta).unwrap()["oidc_name"], serde_json::json!(name));
        }
    }

    #[tokio::test]
    async fn meta_advertises_wrapped_secrets_cas() {
        let Json(meta) = get_meta(Extension(Features::open()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        assert_eq!(serde_json::to_value(&meta).unwrap()["wrapped_secrets_cas"], serde_json::json!(true));
    }

    #[test]
    fn meta_reports_email_delivery() {
        for configured in [true, false] {
            let meta = meta_response(&Features::open(), &SeedCipher::for_tests(), &Passkeys::for_tests(), &ExternalAuth::absent(), configured);
            assert_eq!(serde_json::to_value(&meta).unwrap()["email_delivery"], serde_json::json!(configured));
        }
    }

    #[tokio::test]
    async fn meta_advertises_multi_owner() {
        let Json(meta) = get_meta(Extension(Features::open()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        assert_eq!(serde_json::to_value(&meta).unwrap()["multi_owner"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn meta_advertises_permission_preview() {
        let Json(meta) = get_meta(Extension(Features::open()), Extension(SeedCipher::for_tests()), Extension(Passkeys::for_tests()), Extension(ExternalAuth::absent())).await;
        assert_eq!(serde_json::to_value(&meta).unwrap()["permission_preview"], serde_json::json!(true));
    }
}
