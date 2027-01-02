//! The settings the admin dashboard can change: what each is set to and where that comes from,
//! and saving a change.
//!
//! A setting set in the environment is read-only here, though a saved value it hides can still be
//! cleared. A change is checked with the parsers the server uses at startup, against the values
//! it would produce together with everything else.
//!
//! New email settings have to deliver a test email to the signed-in admin before they are saved.
//! That proves the provider takes mail, so a typo cannot quietly stop verification and invite
//! mail. It does not keep someone holding `ADMIN_SECRET` from sending mail through a relay they
//! run: the server trusts `X-Admin-Email` as far as it trusts that key, and the audit log records
//! every change. What it does prevent is reading the saved SMTP password back by aiming the test
//! email at another server: sending the credentials anywhere new needs the password again.

use crate::auth::AdminEmail;
use crate::email::{self, Transport};
use crate::features::Features;
use crate::routes::admin::write_audit;
use crate::settings::store::{self, Cipher, Values, WriteError};
use crate::settings::{self, Group, Kind, Setting, Source, EDITABLE};
use crate::sync_notifier::SyncNotifier;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use std::collections::HashMap;
use std::time::Duration;
use tracing::{error, info};

const TEST_EMAIL_REASON: &str = "Sent because an admin saved new email settings in the Voltius admin dashboard.";

/// However long SMTP_TIMEOUT_SECS is, an admin's request does not wait longer for the test email.
const TEST_EMAIL_WITHIN: Duration = Duration::from_secs(30);

/// Where SMTP credentials go. Changing one while credentials are in use needs SMTP_PASSWORD again.
const SMTP_DESTINATION: &[Setting] =
    &[Setting::EmailProvider, Setting::SmtpHost, Setting::SmtpPort, Setting::SmtpSecurity, Setting::SmtpUsername];

#[derive(Debug, Serialize)]
pub struct SettingsView {
    /// Whether secrets can be saved: they need `TOTP_ENC_KEY`.
    secrets_available: bool,
    settings: Vec<SettingView>,
}

#[derive(Debug, Serialize)]
pub struct SettingView {
    key: &'static str,
    group: Group,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    options: Option<&'static [&'static str]>,
    source: Source,
    /// Never filled for a secret.
    value: Option<String>,
    /// Whether the setting has a value; all a secret reveals.
    set: bool,
    /// A saved value the environment overrides. It applies again once the variable is removed,
    /// unless it is cleared.
    shadowed: bool,
}

fn view(cipher: &Cipher) -> SettingsView {
    let settings = EDITABLE
        .iter()
        .map(|e| {
            let value = settings::get(e.setting).filter(|v| !v.is_empty());
            let (kind, options) = match e.kind {
                Kind::Flag => ("flag", None),
                Kind::Text => ("text", None),
                Kind::Number => ("number", None),
                Kind::Choice(options) => ("choice", Some(options)),
                Kind::Secret => ("secret", None),
            };
            SettingView {
                key: e.setting.key(),
                group: e.group,
                kind,
                options,
                source: settings::source(e.setting),
                set: value.is_some(),
                value: if e.kind == Kind::Secret { None } else { value },
                shadowed: settings::env_wins(e.setting) && store::stored(e.setting).is_some(),
            }
        })
        .collect();
    SettingsView { secrets_available: cipher.available(), settings }
}

pub async fn get_settings(Extension(cipher): Extension<Cipher>) -> Json<SettingsView> {
    Json(view(&cipher))
}

/// Keys to change. A value replaces the saved one, `null` or `""` removes it.
#[derive(Deserialize)]
pub struct UpdateSettings {
    values: HashMap<String, Option<String>>,
}

#[derive(Debug)]
pub struct Refusal {
    status: StatusCode,
    code: &'static str,
    key: Option<&'static str>,
    message: Option<String>,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str) -> Self {
        Refusal { status, code, key: None, message: None }
    }

    fn key(mut self, setting: Setting) -> Self {
        self.key = Some(setting.key());
        self
    }

    fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    fn internal(what: &'static str, e: impl std::fmt::Display) -> Self {
        error!(error = %e, what, "Saving settings failed");
        Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL")
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            return self.status.into_response();
        }
        let mut body = json!({ "error": self.code });
        if let Some(key) = self.key {
            body["key"] = json!(key);
        }
        if let Some(message) = self.message {
            body["message"] = json!(message);
        }
        (self.status, Json(body)).into_response()
    }
}

type Changes = Vec<(Setting, Option<String>)>;

fn parse_changes(body: UpdateSettings, cipher: &Cipher) -> Result<Changes, Refusal> {
    let mut changes = Vec::new();
    for (key, value) in body.values {
        let Some(editable) = Setting::editable_by_key(&key) else {
            return Err(Refusal::new(StatusCode::BAD_REQUEST, "SETTING_NOT_EDITABLE").message(key));
        };
        let setting = editable.setting;
        let value = value.filter(|v| !v.is_empty());
        if value.is_some() && settings::env_wins(setting) {
            return Err(Refusal::new(StatusCode::CONFLICT, "SETTING_FROM_ENV").key(setting));
        }
        if editable.kind == Kind::Secret && value.is_some() && !cipher.available() {
            return Err(Refusal::new(StatusCode::CONFLICT, "SECRETS_UNAVAILABLE").key(setting));
        }
        changes.push((setting, value));
    }
    changes.sort_by_key(|(setting, _)| EDITABLE.iter().position(|e| e.setting == *setting));
    Ok(changes)
}

/// The saved values with `changes` applied; changes that would not change anything are dropped.
fn apply(saved: &Values, changes: Changes) -> (Changes, Values) {
    let changes: Changes = changes.into_iter().filter(|(s, v)| saved.get(s) != v.as_ref()).collect();
    let mut next = saved.clone();
    for (setting, value) in &changes {
        match value {
            Some(value) => next.insert(*setting, value.clone()),
            None => next.remove(setting),
        };
    }
    (changes, next)
}

/// Checks each group a change touches with the parser the server reads it with.
/// `password_given` is read from the request before [`apply`], because typing the saved password
/// again is the usual way to confirm a move and would otherwise be dropped as a no-op.
async fn check(changes: &Changes, saved: &Values, next: &Values, password_given: bool, admin: &str) -> Result<(), Refusal> {
    let touches = |group: Group| changes.iter().any(|(s, _)| s.in_group(group));
    let after = |setting: Setting| settings::get_with(setting, next);
    let invalid = |e: String| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_SETTING").message(e);
    if touches(Group::Features) {
        Features::from_lookup(&after).map_err(invalid)?;
    }
    // Each limit stands alone, and only what is being saved is checked: an odd value in the
    // environment does not block saving another limit.
    for (setting, value) in changes {
        if let (Some(value), true) = (value, crate::rate_limit::is_configured(*setting)) {
            crate::rate_limit::check_configured(*setting, value).map_err(invalid)?;
        }
    }
    if !touches(Group::Email) {
        return Ok(());
    }
    let transport = Transport::validated_from_lookup(&after).map_err(invalid)?;
    if matches!(transport, Transport::Disabled) {
        return Ok(());
    }
    let has = |setting| after(setting).is_some_and(|v| !v.is_empty());
    let credentials = matches!(transport, Transport::Smtp(_)) && has(Setting::SmtpUsername) && has(Setting::SmtpPassword);
    let moved = SMTP_DESTINATION.iter().any(|s| settings::get_with(*s, saved) != after(*s));
    if credentials && moved && !password_given {
        let refusal = Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "SMTP_PASSWORD_REQUIRED").key(Setting::SmtpPassword);
        return Err(if settings::env_wins(Setting::SmtpPassword) {
            refusal.message("SMTP_PASSWORD is set in the environment, so the server it is sent to can only change there")
        } else {
            refusal
        });
    }
    if admin.parse::<lettre::message::Mailbox>().is_err() {
        return Err(Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "ADMIN_EMAIL_REQUIRED"));
    }
    let failed = |message: String| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "TEST_EMAIL_FAILED").message(message);
    match tokio::time::timeout(TEST_EMAIL_WITHIN, email::send_test_email(&transport, admin, TEST_EMAIL_REASON)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(failed(e.to_string())),
        Err(_) => Err(failed(format!("no answer within {} seconds", TEST_EMAIL_WITHIN.as_secs()))),
    }
}

async fn load_saved(pool: &PgPool, cipher: &Cipher) -> Result<Values, Refusal> {
    let mut conn = pool.acquire().await.map_err(|e| Refusal::internal("acquire", e))?;
    store::load(&mut conn, cipher).await.map_err(|e| Refusal::internal("load", e))
}

pub async fn update_settings(
    State(pool): State<PgPool>,
    Extension(cipher): Extension<Cipher>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(AdminEmail(admin)): Extension<AdminEmail>,
    Json(body): Json<UpdateSettings>,
) -> Result<Json<SettingsView>, Refusal> {
    let changes = parse_changes(body, &cipher)?;
    let saved = load_saved(&pool, &cipher).await?;
    let password_given = changes.iter().any(|(s, v)| *s == Setting::SmtpPassword && v.is_some());
    let (changes, next) = apply(&saved, changes);
    if changes.is_empty() {
        return Ok(Json(view(&cipher)));
    }
    // Checked, test email included, before the lock is taken, so a slow mail server holds no
    // connection and blocks no other save; the lock then makes sure nothing changed meanwhile.
    check(&changes, &saved, &next, password_given, &admin).await?;

    let mut tx = pool.begin().await.map_err(|e| Refusal::internal("begin", e))?;
    store::lock(&mut tx).await.map_err(|e| Refusal::internal("lock", e))?;
    if store::load(&mut tx, &cipher).await.map_err(|e| Refusal::internal("load", e))? != saved {
        return Err(Refusal::new(StatusCode::CONFLICT, "SETTINGS_CHANGED")
            .message("another admin saved settings meanwhile; reload them and try again"));
    }
    for (setting, value) in &changes {
        store::write(&mut tx, &cipher, &admin, *setting, value.as_deref()).await.map_err(|e| match e {
            WriteError::NoKey => Refusal::new(StatusCode::CONFLICT, "SECRETS_UNAVAILABLE").key(*setting),
            WriteError::Db(e) => Refusal::internal("write", e),
        })?;
    }
    tx.commit().await.map_err(|e| Refusal::internal("commit", e))?;

    for (setting, value) in &changes {
        let detail = if setting.is_secret() {
            json!({ "key": setting.key(), "secret": if value.is_some() { "changed" } else { "cleared" } })
        } else {
            json!({ "key": setting.key(), "old": saved.get(setting), "new": value })
        };
        write_audit(&pool, &admin, None, "update_setting", detail).await;
    }
    if let Err(e) = store::reload(&pool, &cipher).await {
        error!(error = %e, "Failed to reload settings after saving them");
    }
    notifier.notify_settings_changed();
    let keys: Vec<_> = changes.iter().map(|(s, _)| s.key()).collect();
    info!(admin = %admin, ?keys, "Admin saved settings");
    Ok(Json(view(&cipher)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::tests::{mock_smtp, Mock};
    use crate::settings::store::{settings_table_lock, StoredForTest};
    use crate::test_support::{env_lock, swap_env, EnvLockGuard};

    fn put(pairs: &[(&str, Option<&str>)]) -> Json<UpdateSettings> {
        Json(UpdateSettings {
            values: pairs.iter().map(|(k, v)| (k.to_string(), v.map(str::to_string))).collect(),
        })
    }

    async fn save(pool: &PgPool, cipher: Cipher, admin: &str, pairs: &[(&str, Option<&str>)]) -> Result<SettingsView, Refusal> {
        update_settings(
            State(pool.clone()),
            Extension(cipher),
            Extension(SyncNotifier::new()),
            Extension(AdminEmail(admin.to_string())),
            put(pairs),
        )
        .await
        .map(|Json(v)| v)
    }

    fn admin() -> String {
        format!("admin-{}@example.org", uuid::Uuid::new_v4())
    }

    fn entry<'a>(view: &'a SettingsView, key: &str) -> &'a SettingView {
        view.settings.iter().find(|s| s.key == key).unwrap()
    }

    async fn saved_keys(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT key FROM server_settings ORDER BY key").fetch_all(pool).await.unwrap()
    }

    async fn audit_details(pool: &PgPool, admin: &str) -> Vec<serde_json::Value> {
        sqlx::query_scalar("SELECT detail FROM admin_audit_log WHERE admin_email = $1 AND action = 'update_setting' ORDER BY created_at")
            .bind(admin)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn clean(pool: &PgPool) {
        sqlx::query("DELETE FROM server_settings").execute(pool).await.unwrap();
    }

    #[test]
    fn a_secret_shows_only_that_it_is_set() {
        let _env = EnvLockGuard(env_lock());
        let _stored = StoredForTest::set(&[(Setting::SmtpPassword, "hunter2"), (Setting::SmtpHost, "mail.example.org")]);
        let view = view(&Cipher::for_tests());
        let password = entry(&view, "SMTP_PASSWORD");
        assert_eq!((password.value.as_deref(), password.set, password.source), (None, true, Source::Database));
        assert!(!serde_json::to_string(&view).unwrap().contains("hunter2"));
        assert_eq!(entry(&view, "SMTP_HOST").value.as_deref(), Some("mail.example.org"));
        let resend = entry(&view, "RESEND_API_KEY");
        assert_eq!((resend.set, resend.source), (false, Source::Default));
        assert!(view.secrets_available);
        assert!(!super::view(&Cipher::absent()).secrets_available);

        let saved = swap_env("SMTP_PASSWORD", Some("from-env"));
        let view = super::view(&Cipher::for_tests());
        let password = entry(&view, "SMTP_PASSWORD");
        assert_eq!((password.value.as_deref(), password.set, password.source, password.shadowed), (None, true, Source::Env, true));
        assert!(!serde_json::to_string(&view).unwrap().contains("from-env"));
        swap_env("SMTP_PASSWORD", saved.as_deref());
    }

    #[test]
    fn only_editable_settings_and_none_from_the_environment_can_change() {
        let _env = EnvLockGuard(env_lock());
        let cipher = Cipher::for_tests();
        let refused = |pairs: &[(&str, Option<&str>)], cipher: &Cipher| {
            parse_changes(put(pairs).0, cipher).map(|_| ()).unwrap_err().code
        };
        assert_eq!(refused(&[("JWT_SECRET", Some("x"))], &cipher), "SETTING_NOT_EDITABLE");
        assert_eq!(refused(&[("VOLTIUS_APP_URL", Some("https://evil.example"))], &cipher), "SETTING_NOT_EDITABLE");
        assert_eq!(refused(&[("SMTP_PASSWORD", Some("x"))], &Cipher::absent()), "SECRETS_UNAVAILABLE");

        let saved = swap_env("REGISTRATION_ENABLED", Some("true"));
        assert_eq!(refused(&[("REGISTRATION_ENABLED", Some("false"))], &cipher), "SETTING_FROM_ENV");
        swap_env("REGISTRATION_ENABLED", Some(""));
        assert!(parse_changes(put(&[("REGISTRATION_ENABLED", Some("false"))]).0, &cipher).is_ok(), "an empty variable is not set");
        swap_env("REGISTRATION_ENABLED", Some("true"));
        assert!(parse_changes(put(&[("REGISTRATION_ENABLED", None)]).0, &cipher).is_ok(), "a hidden saved value can be cleared");
        swap_env("REGISTRATION_ENABLED", saved.as_deref());
        assert!(parse_changes(put(&[("SMTP_PASSWORD", None)]).0, &Cipher::absent()).is_ok(), "clearing needs no key");
    }

    #[tokio::test]
    async fn a_saved_switch_is_audited_and_takes_effect() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let _env = EnvLockGuard(env_lock());
        clean(&pool).await;
        let admin = admin();

        let view = save(&pool, Cipher::for_tests(), &admin, &[("REGISTRATION_ENABLED", Some("false"))]).await.unwrap();
        assert_eq!(entry(&view, "REGISTRATION_ENABLED").source, Source::Database);
        assert!(!Features::from_env().registration, "this instance applies it at once");
        assert_eq!(audit_details(&pool, &admin).await, vec![json!({ "key": "REGISTRATION_ENABLED", "old": null, "new": "false" })]);

        let refused = save(&pool, Cipher::for_tests(), &admin, &[("REGISTRATION_ENABLED", Some("maybe"))]).await.unwrap_err();
        assert_eq!((refused.status, refused.code), (StatusCode::UNPROCESSABLE_ENTITY, "INVALID_SETTING"));
        assert!(!Features::from_env().registration, "a refused change leaves the saved one");

        save(&pool, Cipher::for_tests(), &admin, &[("REGISTRATION_ENABLED", None)]).await.unwrap();
        assert!(Features::from_env().registration);
        assert!(saved_keys(&pool).await.is_empty());
        clean(&pool).await;
    }

    #[tokio::test]
    async fn a_rate_limit_must_be_a_whole_number_above_zero() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let _env = EnvLockGuard(env_lock());
        clean(&pool).await;
        let admin = admin();
        let saved_env = swap_env("AUTH_RATE_LIMIT", None);
        for bad in ["0", "lots"] {
            let refused = save(&pool, Cipher::for_tests(), &admin, &[("AUTH_RATE_LIMIT", Some(bad))]).await.unwrap_err();
            assert_eq!(refused.code, "INVALID_SETTING", "{bad}");
        }
        let odd = swap_env("SYNC_RATE_LIMIT", Some("not a number"));
        save(&pool, Cipher::for_tests(), &admin, &[("AUTH_RATE_LIMIT", Some("30"))]).await.unwrap();
        swap_env("SYNC_RATE_LIMIT", odd.as_deref());
        assert_eq!(crate::rate_limit::configured(Setting::AuthRateLimit), 30);
        swap_env("AUTH_RATE_LIMIT", saved_env.as_deref());
        assert_eq!(audit_details(&pool, &admin).await, vec![json!({ "key": "AUTH_RATE_LIMIT", "old": null, "new": "30" })]);
        clean(&pool).await;
    }

    #[tokio::test]
    async fn new_email_settings_are_saved_only_after_a_test_email_reached_the_admin() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let _env = EnvLockGuard(env_lock());
        clean(&pool).await;
        let admin = admin();

        let (port, server) = mock_smtp(Mock::Accept).await;
        let port = port.to_string();
        let smtp = [
            ("EMAIL_PROVIDER", Some("smtp")),
            ("SMTP_HOST", Some("127.0.0.1")),
            ("SMTP_PORT", Some(port.as_str())),
            ("SMTP_SECURITY", Some("none")),
            ("SMTP_FROM", Some("voltius@example.com")),
        ];
        save(&pool, Cipher::for_tests(), &admin, &smtp).await.unwrap();
        let transcript = tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("a test email before saving")
            .unwrap();
        assert!(transcript.contains(&format!("RCPT TO:<{admin}>")), "{transcript}");
        assert_eq!(saved_keys(&pool).await.len(), 5);

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
        let refused = save(&pool, Cipher::for_tests(), &admin, &[("SMTP_PORT", Some(closed.as_str()))]).await.unwrap_err();
        assert_eq!(refused.code, "TEST_EMAIL_FAILED");
        let port_row: String = sqlx::query_scalar("SELECT value FROM server_settings WHERE key = 'SMTP_PORT'").fetch_one(&pool).await.unwrap();
        assert_eq!(port_row, port, "the refused change was not saved");

        let refused = save(&pool, Cipher::for_tests(), "unknown", &[("SMTP_FROM", Some("other@example.com"))]).await.unwrap_err();
        assert_eq!(refused.code, "ADMIN_EMAIL_REQUIRED");
        clean(&pool).await;
    }

    #[tokio::test]
    async fn moving_smtp_credentials_to_another_server_needs_the_password_again() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let _env = EnvLockGuard(env_lock());
        clean(&pool).await;
        let admin = admin();
        // Both bound at once, so they cannot be the same port.
        let [port, other] = [(); 2]
            .map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .map(|listener| listener.local_addr().unwrap().port().to_string());
        let cipher = Cipher::for_tests();
        let mut conn = pool.acquire().await.unwrap();
        for (setting, value) in [
            (Setting::EmailProvider, "smtp"),
            (Setting::SmtpHost, "127.0.0.1"),
            (Setting::SmtpPort, port.as_str()),
            (Setting::SmtpSecurity, "starttls"),
            (Setting::SmtpUsername, "voltius"),
            (Setting::SmtpPassword, "hunter2"),
            (Setting::SmtpFrom, "voltius@example.com"),
        ] {
            store::write(&mut conn, &cipher, "seed", setting, Some(value)).await.unwrap();
        }
        drop(conn);

        for moved in [("SMTP_HOST", Some("smtp.attacker.example")), ("SMTP_PORT", Some(other.as_str())), ("SMTP_SECURITY", Some("tls")), ("SMTP_USERNAME", Some("other"))] {
            let refused = save(&pool, cipher.clone(), &admin, &[moved]).await.unwrap_err();
            assert_eq!((refused.code, refused.key), ("SMTP_PASSWORD_REQUIRED", Some("SMTP_PASSWORD")), "{moved:?}");
        }
        let with_password = save(&pool, cipher.clone(), &admin, &[("SMTP_PORT", Some(other.as_str())), ("SMTP_PASSWORD", Some("hunter3"))]).await;
        assert_eq!(with_password.unwrap_err().code, "TEST_EMAIL_FAILED", "past the guard, on to the test email");
        let same_password = save(&pool, cipher.clone(), &admin, &[("SMTP_PORT", Some(other.as_str())), ("SMTP_PASSWORD", Some("hunter2"))]).await;
        assert_eq!(same_password.unwrap_err().code, "TEST_EMAIL_FAILED", "the saved password typed again confirms the move");
        let same_server = save(&pool, cipher.clone(), &admin, &[("SMTP_FROM", Some("other@example.com"))]).await;
        assert_eq!(same_server.unwrap_err().code, "TEST_EMAIL_FAILED", "the same server needs no password");

        let saved = swap_env("SMTP_PASSWORD", Some("from-env"));
        let refused = save(&pool, cipher.clone(), &admin, &[("SMTP_PORT", Some(other.as_str()))]).await.unwrap_err();
        assert_eq!(refused.code, "SMTP_PASSWORD_REQUIRED");
        assert!(refused.message.unwrap().contains("environment"));
        swap_env("SMTP_PASSWORD", saved.as_deref());
        assert!(audit_details(&pool, &admin).await.is_empty(), "nothing was saved");
        clean(&pool).await;
    }

    #[tokio::test]
    async fn a_secret_is_sealed_at_rest_and_never_logged() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let _env = EnvLockGuard(env_lock());
        clean(&pool).await;
        let admin = admin();

        let view = save(
            &pool,
            Cipher::for_tests(),
            &admin,
            &[("EMAIL_PROVIDER", Some("disabled")), ("SMTP_USERNAME", Some("voltius")), ("SMTP_PASSWORD", Some("hunter2"))],
        )
        .await
        .unwrap();
        assert!(entry(&view, "SMTP_PASSWORD").set);
        assert_eq!(settings::get(Setting::SmtpPassword).as_deref(), Some("hunter2"));
        let row: (Option<String>, Option<Vec<u8>>) =
            sqlx::query_as("SELECT value, sealed FROM server_settings WHERE key = 'SMTP_PASSWORD'").fetch_one(&pool).await.unwrap();
        assert_eq!(row.0, None);
        assert!(!row.1.unwrap().windows(7).any(|w| w == b"hunter2"));
        let audit = audit_details(&pool, &admin).await;
        assert!(audit.contains(&json!({ "key": "SMTP_PASSWORD", "secret": "changed" })), "{audit:?}");
        assert!(!serde_json::to_string(&audit).unwrap().contains("hunter2"));
        clean(&pool).await;
        StoredForTest::set(&[]);
    }
}
