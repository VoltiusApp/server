use crate::settings::{self, Setting};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatTeamClaim {
    pub id: Uuid,
    pub trial: bool,
}

pub struct PlanClaims {
    pub tier: String,
    pub billing_tier: String,
    pub seat_team: Option<SeatTeamClaim>,
}

impl PlanClaims {
    #[cfg(test)]
    pub fn own(tier: &str) -> Self {
        Self { tier: tier.to_string(), billing_tier: tier.to_string(), seat_team: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub exp: i64,
    pub iat: i64,
    pub kind: String,
    pub tier: String,               // "free" | "pro" | "teams" | "business"
    pub trial_ends_at: Option<i64>, // unix timestamp, null when trial unused or expired
    pub trial_used: bool,
    pub is_admin: bool,
    pub is_banned: bool,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub ver: i32,
    /// Tells apart two pending sign-ins issued to one account within the same second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<Uuid>,
    /// The user's own plan; `tier` may be raised by a team seat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_team: Option<SeatTeamClaim>,
    /// The login session this token belongs to; absent on tokens issued before sessions existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<Uuid>,
    /// The linked provider account behind a pending billing sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_identity: Option<Uuid>,
}

impl Claims {
    pub fn billing_tier(&self) -> &str {
        self.billing_tier.as_deref().unwrap_or(&self.tier)
    }

    pub fn owns_teams_plan(&self) -> bool {
        matches!(self.billing_tier(), "teams" | "business")
    }

    pub fn is_pro_active(&self) -> bool {
        self.tier != "free"
    }
}

pub(crate) fn secret() -> Vec<u8> {
    settings::get(Setting::JwtSecret)
        .expect("JWT_SECRET must be set")
        .into_bytes()
}

fn sign<T: Serialize>(claims: &T) -> Result<String, jsonwebtoken::errors::Error> {
    encode(&Header::default(), claims, &EncodingKey::from_secret(&secret())?)
}

#[allow(clippy::too_many_arguments)]
pub fn create_access_token(
    user_id: Uuid,
    plan: PlanClaims,
    trial_ends_at: Option<i64>,
    trial_used: bool,
    is_admin: bool,
    is_banned: bool,
    email_verified: bool,
    sid: Option<Uuid>,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id,
        iat: now.timestamp(),
        exp: (now + Duration::hours(1)).timestamp(),
        kind: ACCESS.to_string(),
        tier: plan.tier,
        trial_ends_at,
        trial_used,
        is_admin,
        is_banned,
        email_verified,
        ver: 0,
        jti: None,
        billing_tier: Some(plan.billing_tier),
        seat_team: plan.seat_team,
        sid,
        billing_identity: None,
    };
    sign(&claims)
}

pub const ACCESS: &str = "access";
pub const PENDING_SECOND_FACTOR: &str = "2fa_pending";
/// Opens the billing routes only: what a provider sign-in without the password or recovery key is worth.
pub const BILLING: &str = "billing";
pub const PENDING_BILLING: &str = "billing_2fa_pending";

// Refresh and pending tokens carry no tier: it is re-read from the database when they are used.
fn bare_token(
    user_id: Uuid,
    kind: &str,
    lifetime: Duration,
    token_version: i32,
    jti: Option<Uuid>,
    sid: Option<Uuid>,
    billing_identity: Option<Uuid>,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id,
        iat: now.timestamp(),
        exp: (now + lifetime).timestamp(),
        kind: kind.to_string(),
        tier: "free".to_string(),
        trial_ends_at: None,
        trial_used: false,
        is_admin: false,
        is_banned: false,
        email_verified: false,
        ver: token_version,
        jti,
        billing_tier: None,
        seat_team: None,
        sid,
        billing_identity,
    };
    sign(&claims)
}

pub fn create_refresh_token(
    user_id: Uuid,
    token_version: i32,
    sid: Option<Uuid>,
) -> Result<String, jsonwebtoken::errors::Error> {
    bare_token(user_id, "refresh", crate::login_sessions::LIFETIME, token_version, None, sid, None)
}

/// With `billing_identity`, the second factor will open billing only.
pub fn create_pending_token(
    user_id: Uuid,
    token_version: i32,
    billing_identity: Option<Uuid>,
) -> Result<String, jsonwebtoken::errors::Error> {
    let kind = if billing_identity.is_some() { PENDING_BILLING } else { PENDING_SECOND_FACTOR };
    bare_token(user_id, kind, Duration::minutes(5), token_version, Some(Uuid::new_v4()), None, billing_identity)
}

pub fn create_billing_token(user_id: Uuid, token_version: i32, sid: Uuid) -> Result<String, jsonwebtoken::errors::Error> {
    bare_token(user_id, BILLING, crate::login_sessions::BILLING_LIFETIME, token_version, None, Some(sid), None)
}

pub fn validate_token(
    token: &str,
    expected_kind: &str,
) -> Result<Claims, jsonwebtoken::errors::Error> {
    validate_token_of(token, &[expected_kind])
}

pub fn validate_token_of(token: &str, expected_kinds: &[&str]) -> Result<Claims, jsonwebtoken::errors::Error> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(&secret())?,
        &Validation::default(),
    )?;
    if !expected_kinds.contains(&data.claims.kind.as_str()) {
        return Err(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidToken,
        ));
    }
    Ok(data.claims)
}

/// The `sub` of a token whose signature was not checked: for logs only, never for access.
pub fn unverified_subject(token: &str) -> Option<Uuid> {
    #[derive(Deserialize)]
    struct Subject {
        sub: Uuid,
    }
    jsonwebtoken::dangerous::insecure_decode_claims::<Subject>(token)
        .ok()
        .map(|claims| claims.sub)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    #[derive(Serialize)]
    struct LegacyClaims {
        sub: Uuid,
        exp: i64,
        iat: i64,
        kind: String,
        tier: String,
        trial_ends_at: Option<i64>,
        trial_used: bool,
        is_admin: bool,
        is_banned: bool,
    }

    pub(crate) fn legacy_token(user_id: Uuid, kind: &str, secret: &str) -> String {
        let now = Utc::now();
        encode(
            &Header::default(),
            &LegacyClaims {
                sub: user_id,
                iat: now.timestamp(),
                exp: (now + Duration::hours(1)).timestamp(),
                kind: kind.to_string(),
                tier: "pro".to_string(),
                trial_ends_at: None,
                trial_used: false,
                is_admin: false,
                is_banned: false,
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn access_token_includes_email_verified_claim() {
        // Serialize JWT_SECRET mutation against other env-touching tests (e.g. the
        // auth middleware tests set a different secret); the lock has no async here.
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();
        let user_id = Uuid::new_v4();

        let token = create_access_token(user_id, PlanClaims::own("pro"), None, false, false, false, true, None).unwrap();
        let claims = validate_token(&token, "access").unwrap();

        assert!(claims.email_verified);
        assert_eq!(claims.sub, user_id);
    }

    #[test]
    fn legacy_token_decodes_with_defaults_for_later_claims() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();
        let user_id = Uuid::new_v4();

        let claims = validate_token(&legacy_token(user_id, "access", crate::test_support::TEST_JWT_SECRET), "access").unwrap();

        assert!(!claims.email_verified);
        assert_eq!(claims.ver, 0);
        assert_eq!(claims.sub, user_id);
    }

    #[test]
    fn a_pending_token_passes_for_nothing_else() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();

        let token = create_pending_token(Uuid::new_v4(), 3, None).unwrap();

        assert_eq!(validate_token(&token, PENDING_SECOND_FACTOR).unwrap().ver, 3);
        assert!(validate_token(&token, "access").is_err());
        assert!(validate_token(&token, "refresh").is_err());
    }

    #[test]
    fn two_pending_tokens_for_one_account_never_match() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();
        let user = Uuid::new_v4();

        let pending = || create_pending_token(user, 3, None).unwrap();
        assert_ne!(pending(), pending());
    }

    #[test]
    fn refresh_token_carries_the_token_version() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();

        let token = create_refresh_token(Uuid::new_v4(), 7, None).unwrap();

        assert_eq!(validate_token(&token, "refresh").unwrap().ver, 7);
    }

    #[test]
    fn old_token_without_seat_claims_falls_back_to_tier() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();
        let claims = validate_token(&legacy_token(Uuid::new_v4(), "access", crate::test_support::TEST_JWT_SECRET), "access").unwrap();
        assert_eq!(claims.seat_team, None);
        assert_eq!(claims.billing_tier(), "pro");
    }

    #[test]
    fn seat_claims_round_trip() {
        let _guard = crate::test_support::env_lock();
        crate::test_support::set_jwt_secret();
        let seat = SeatTeamClaim { id: Uuid::new_v4(), trial: true };
        let token =
            create_access_token(
                Uuid::new_v4(),
                PlanClaims { tier: "teams".into(), billing_tier: "free".into(), seat_team: Some(seat.clone()) },
                None,
                false,
                false,
                false,
                true,
                None,
            )
            .unwrap();
        let claims = validate_token(&token, "access").unwrap();
        assert_eq!(claims.tier, "teams");
        assert_eq!(claims.billing_tier(), "free");
        assert_eq!(claims.seat_team, Some(seat));
        assert!(!claims.owns_teams_plan());
    }

    #[test]
    fn unverified_subject_reads_any_signature() {
        let user_id = Uuid::new_v4();
        let token = legacy_token(user_id, "refresh", "some-other-secret");
        assert_eq!(unverified_subject(&token), Some(user_id));
        assert_eq!(unverified_subject("not.a.jwt"), None);
    }
}
