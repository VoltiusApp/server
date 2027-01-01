//! Every setting the server reads, and the one place that reads it.
//!
//! Code asks for a [`Setting`] here instead of calling `std::env::var` itself; `clippy.toml`
//! rejects a direct read elsewhere. A value comes from the environment, or, for the settings in
//! [`EDITABLE`], from what an admin saved in the dashboard ([`store`]). A variable set to a
//! non-empty value in the environment always wins, so an install configured through `.env`
//! behaves as before and the hosted service stays on its environment.

pub mod store;

use serde::Serialize;
use std::str::FromStr;

macro_rules! settings {
    ($($name:ident => $key:literal,)*) => {
        /// A value the server reads from its configuration.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Setting {
            $($name,)*
        }

        impl Setting {
            #[cfg(test)]
            const ALL: &[Setting] = &[$(Setting::$name,)*];

            /// The environment variable that holds this setting.
            pub const fn key(self) -> &'static str {
                match self {
                    $(Setting::$name => $key,)*
                }
            }
        }
    };
}

settings! {
    // Process and database
    DatabaseUrl => "DATABASE_URL",
    DatabaseMaxConnections => "DATABASE_MAX_CONNECTIONS",
    Port => "PORT",
    InternalPort => "INTERNAL_PORT",
    InternalUrl => "INTERNAL_URL",
    Hostname => "HOSTNAME",
    ShutdownGraceSecs => "SHUTDOWN_GRACE_SECS",
    ReadyDrainDelaySecs => "READY_DRAIN_DELAY_SECS",
    AllowMultipleInstances => "ALLOW_MULTIPLE_INSTANCES",
    TrustedProxies => "TRUSTED_PROXIES",
    TrustedProxyIp => "TRUSTED_PROXY_IP",

    // Keys and secrets
    JwtSecret => "JWT_SECRET",
    TotpEncKey => "TOTP_ENC_KEY",
    WebauthnRpId => "WEBAUTHN_RP_ID",
    AdminSecret => "ADMIN_SECRET",

    // Sign-in providers
    OidcIssuerUrl => "OIDC_ISSUER_URL",
    OidcClientId => "OIDC_CLIENT_ID",
    OidcClientSecret => "OIDC_CLIENT_SECRET",
    OidcName => "OIDC_NAME",
    OidcCaFile => "OIDC_CA_FILE",
    GoogleClientId => "GOOGLE_CLIENT_ID",
    GoogleClientSecret => "GOOGLE_CLIENT_SECRET",
    GithubClientId => "GITHUB_CLIENT_ID",
    GithubClientSecret => "GITHUB_CLIENT_SECRET",

    // Features
    RegistrationEnabled => "REGISTRATION_ENABLED",
    TeamInvitesEnabled => "TEAM_INVITES_ENABLED",
    HandlesFromEmail => "HANDLES_FROM_EMAIL",

    // Email
    EmailProvider => "EMAIL_PROVIDER",
    SmtpHost => "SMTP_HOST",
    SmtpPort => "SMTP_PORT",
    SmtpSecurity => "SMTP_SECURITY",
    SmtpUsername => "SMTP_USERNAME",
    SmtpPassword => "SMTP_PASSWORD",
    SmtpFrom => "SMTP_FROM",
    SmtpTimeoutSecs => "SMTP_TIMEOUT_SECS",
    ResendApiKey => "RESEND_API_KEY",
    ResendFrom => "RESEND_FROM",
    ResendWebhookSecret => "RESEND_WEBHOOK_SECRET",

    // Rate limits
    AuthRateLimit => "AUTH_RATE_LIMIT",
    RegisterRateLimit => "REGISTER_RATE_LIMIT",
    SyncRateLimit => "SYNC_RATE_LIMIT",
    InviteRateLimit => "INVITE_RATE_LIMIT",
    WaitlistRateLimit => "WAITLIST_RATE_LIMIT",
    UserSearchRateLimit => "USER_SEARCH_RATE_LIMIT",
    StrangerKnockRateLimit => "STRANGER_KNOCK_RATE_LIMIT",
    RateLimitShortSource => "RATE_LIMIT_SHORT_SOURCE",

    // Retention and compatibility
    SyncBlobRetentionDays => "SYNC_BLOB_RETENTION_DAYS",
    VaultHistoryDays => "VAULT_HISTORY_DAYS",
    UserPurgeGraceDays => "USER_PURGE_GRACE_DAYS",
    TeamObjectsMinClientVersion => "TEAM_OBJECTS_MIN_CLIENT_VERSION",

    // URLs
    ServerPublicUrl => "SERVER_PUBLIC_URL",
    VoltiusAppUrl => "VOLTIUS_APP_URL",
    VoltiusMarketingUrl => "VOLTIUS_MARKETING_URL",
    ResendLogoUrl => "RESEND_LOGO_URL",
    CorsOrigins => "CORS_ORIGINS",

    // Billing (hosted service only)
    StripeSecretKey => "STRIPE_SECRET_KEY",
    StripeWebhookSecret => "STRIPE_WEBHOOK_SECRET",
    StripeApiBase => "STRIPE_API_BASE",
    BillingReturnUrl => "BILLING_RETURN_URL",
    BillingPriceProMonthly => "BILLING_PRICE_PRO_MONTHLY",
    BillingPriceProYearly => "BILLING_PRICE_PRO_YEARLY",
    BillingPriceTeamsMonthly => "BILLING_PRICE_TEAMS_MONTHLY",
    BillingPriceTeamsYearly => "BILLING_PRICE_TEAMS_YEARLY",
    BillingPriceBusinessMonthly => "BILLING_PRICE_BUSINESS_MONTHLY",
    BillingPriceBusinessYearly => "BILLING_PRICE_BUSINESS_YEARLY",
    BillingProductPro => "BILLING_PRODUCT_PRO",
    BillingProductTeams => "BILLING_PRODUCT_TEAMS",
    BillingProductBusiness => "BILLING_PRODUCT_BUSINESS",
    // Read only to refuse a start that would turn the hosted service into a self-hosted one.
    LemonsqueezyApiKey => "LEMONSQUEEZY_API_KEY",
}

/// Settings an admin can change in the dashboard. Each one takes effect without a restart: the
/// features are read per request, every email is sent with the transport built from the current
/// values, and every rate limiter reads its limit on each check.
pub const EDITABLE: &[Editable] = &[
    Editable { setting: Setting::RegistrationEnabled, group: Group::Features, kind: Kind::Flag },
    Editable { setting: Setting::TeamInvitesEnabled, group: Group::Features, kind: Kind::Flag },
    Editable { setting: Setting::HandlesFromEmail, group: Group::Features, kind: Kind::Flag },
    Editable { setting: Setting::EmailProvider, group: Group::Email, kind: Kind::Choice(&["resend", "smtp", "disabled"]) },
    Editable { setting: Setting::SmtpHost, group: Group::Email, kind: Kind::Text },
    Editable { setting: Setting::SmtpPort, group: Group::Email, kind: Kind::Number },
    Editable { setting: Setting::SmtpSecurity, group: Group::Email, kind: Kind::Choice(&["starttls", "tls", "none"]) },
    Editable { setting: Setting::SmtpUsername, group: Group::Email, kind: Kind::Text },
    Editable { setting: Setting::SmtpPassword, group: Group::Email, kind: Kind::Secret },
    Editable { setting: Setting::SmtpFrom, group: Group::Email, kind: Kind::Text },
    Editable { setting: Setting::SmtpTimeoutSecs, group: Group::Email, kind: Kind::Number },
    Editable { setting: Setting::ResendApiKey, group: Group::Email, kind: Kind::Secret },
    Editable { setting: Setting::ResendFrom, group: Group::Email, kind: Kind::Text },
    Editable { setting: Setting::AuthRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::RegisterRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::SyncRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::InviteRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::WaitlistRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::UserSearchRateLimit, group: Group::RateLimits, kind: Kind::Number },
    Editable { setting: Setting::StrangerKnockRateLimit, group: Group::RateLimits, kind: Kind::Number },
];

#[derive(Clone, Copy, Debug)]
pub struct Editable {
    pub setting: Setting,
    pub group: Group,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    Features,
    Email,
    RateLimits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Flag,
    Text,
    Number,
    Choice(&'static [&'static str]),
    /// Stored sealed and never returned, only whether one is set.
    Secret,
}

/// Where the value [`get`] returns comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Env,
    Database,
    Default,
}

impl Setting {
    pub fn editable(self) -> Option<&'static Editable> {
        EDITABLE.iter().find(|e| e.setting == self)
    }

    pub fn editable_by_key(key: &str) -> Option<&'static Editable> {
        EDITABLE.iter().find(|e| e.setting.key() == key)
    }

    pub fn in_group(self, group: Group) -> bool {
        self.editable().is_some_and(|e| e.group == group)
    }

    pub fn is_secret(self) -> bool {
        self.editable().is_some_and(|e| e.kind == Kind::Secret)
    }
}

/// The value, or `None` when it is unset or not valid UTF-8.
///
/// A non-empty environment variable wins. Otherwise a value saved in the dashboard is used, and
/// without one the environment's answer stands, empty string included, as it always did.
pub fn get(setting: Setting) -> Option<String> {
    resolve(setting, store::stored(setting))
}

/// What [`get`] would return were `saved` the dashboard's values, to check a change before saving it.
pub fn get_with(setting: Setting, saved: &store::Values) -> Option<String> {
    resolve(setting, saved.get(&setting).cloned())
}

fn resolve(setting: Setting, saved: Option<String>) -> Option<String> {
    let env = from_env(setting);
    if set_in_env(&env) {
        return env;
    }
    saved.or(env)
}

/// Where [`get`] takes its answer from.
pub fn source(setting: Setting) -> Source {
    if env_wins(setting) {
        Source::Env
    } else if store::stored(setting).is_some() {
        Source::Database
    } else {
        Source::Default
    }
}

/// The environment alone. Compose passes every variable it knows, unset ones as `""`, so only a
/// non-empty value counts as set.
pub fn env_wins(setting: Setting) -> bool {
    set_in_env(&from_env(setting))
}

fn set_in_env(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|v| !v.is_empty())
}

#[allow(clippy::disallowed_methods)] // the one sanctioned read
fn from_env(setting: Setting) -> Option<String> {
    std::env::var(setting.key()).ok()
}

/// The value parsed as `T`, or `None` when it is unset or does not parse.
pub fn parsed<T: FromStr>(setting: Setting) -> Option<T> {
    get(setting).and_then(|v| v.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{env_lock, swap_env, EnvLockGuard};

    #[test]
    fn every_setting_has_its_own_key() {
        let mut keys: Vec<_> = Setting::ALL.iter().map(|s| s.key()).collect();
        keys.sort_unstable();
        let before = keys.len();
        keys.dedup();
        assert_eq!(before, keys.len(), "two settings share a key");
    }

    #[test]
    fn a_non_empty_variable_wins_over_a_saved_value() {
        let _env = EnvLockGuard(env_lock());
        let key = Setting::SmtpHost.key();
        let saved_env = swap_env(key, None);
        let _stored = store::StoredForTest::set(&[(Setting::SmtpHost, "saved.example.org")]);

        assert_eq!(get(Setting::SmtpHost).as_deref(), Some("saved.example.org"));
        assert_eq!(source(Setting::SmtpHost), Source::Database);

        swap_env(key, Some(""));
        assert_eq!(get(Setting::SmtpHost).as_deref(), Some("saved.example.org"), "compose passes unset variables as empty");

        swap_env(key, Some("env.example.org"));
        assert_eq!(get(Setting::SmtpHost).as_deref(), Some("env.example.org"));
        assert_eq!(source(Setting::SmtpHost), Source::Env);
        assert!(env_wins(Setting::SmtpHost));

        swap_env(key, saved_env.as_deref());
    }

    #[test]
    fn reads_the_environment_as_is() {
        let _env = EnvLockGuard(env_lock());
        let key = Setting::SyncRateLimit.key();
        let saved = swap_env(key, None);
        assert_eq!(get(Setting::SyncRateLimit), None);
        assert_eq!(parsed::<usize>(Setting::SyncRateLimit), None);

        swap_env(key, Some(""));
        assert_eq!(get(Setting::SyncRateLimit).as_deref(), Some(""), "an empty value is not dropped here");
        assert_eq!(parsed::<usize>(Setting::SyncRateLimit), None);

        swap_env(key, Some(" 42 "));
        assert_eq!(get(Setting::SyncRateLimit).as_deref(), Some(" 42 "), "nor trimmed");
        assert_eq!(parsed::<usize>(Setting::SyncRateLimit), None);

        swap_env(key, Some("42"));
        assert_eq!(parsed::<usize>(Setting::SyncRateLimit), Some(42));

        swap_env(key, saved.as_deref());
    }
}
