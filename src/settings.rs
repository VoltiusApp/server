//! Every setting the server reads, and the one place that reads it.
//!
//! All values come from the environment today. Code asks for a [`Setting`] here instead of
//! calling `std::env::var` itself, so that a value stored in the database can later be added
//! behind [`get`] without touching the callers. `clippy.toml` rejects a direct read elsewhere.

use std::str::FromStr;

macro_rules! settings {
    ($($name:ident => $key:literal,)*) => {
        /// A value the server reads from its configuration.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    VoltiusAppUrl => "VOLTIUS_APP_URL",
    VoltiusMarketingUrl => "VOLTIUS_MARKETING_URL",
    ResendLogoUrl => "RESEND_LOGO_URL",
    CorsOrigins => "CORS_ORIGINS",

    // Billing (hosted service only)
    LemonsqueezyApiKey => "LEMONSQUEEZY_API_KEY",
    LemonsqueezyStoreId => "LEMONSQUEEZY_STORE_ID",
    LemonsqueezySigningSecret => "LEMONSQUEEZY_SIGNING_SECRET",
    LsTestMode => "LS_TEST_MODE",
    LsVariantProMonthly => "LS_VARIANT_PRO_MONTHLY",
    LsVariantProYearly => "LS_VARIANT_PRO_YEARLY",
    LsVariantTeamsMonthly => "LS_VARIANT_TEAMS_MONTHLY",
    LsVariantTeamsYearly => "LS_VARIANT_TEAMS_YEARLY",
    LsVariantBusinessMonthly => "LS_VARIANT_BUSINESS_MONTHLY",
    LsVariantBusinessYearly => "LS_VARIANT_BUSINESS_YEARLY",
}

/// The raw value, or `None` when it is unset or not valid UTF-8 (what `std::env::var(..).ok()` gives).
#[allow(clippy::disallowed_methods)] // the one sanctioned read
pub fn get(setting: Setting) -> Option<String> {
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
