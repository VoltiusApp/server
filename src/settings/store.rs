//! Settings saved from the admin dashboard: the `server_settings` table and this process's copy of it.
//!
//! Postgres holds the values. Every instance keeps a copy so that [`super::get`] stays synchronous,
//! and reloads it whenever any instance saves (`SyncEvent::SettingsChanged` over `pg_notify`), when
//! its listener may have missed an event, and once a minute in case a reload failed. The copy is
//! never written to except by a reload, and reloads run one at a time, so an older read cannot
//! replace a newer one.
//!
//! Secrets are sealed with XChaCha20-Poly1305 under a key derived from `TOTP_ENC_KEY` with HKDF,
//! and bound to their setting's name, so a row copied onto another key does not open. Rotating
//! `TOTP_ENC_KEY` means saving the secrets again: a row that no longer opens is skipped with an
//! error in the log, and the setting falls back to its default until an admin sets it again.

use super::{Setting, EDITABLE};
use crate::sync_notifier::{SyncEvent, SyncNotifier};
use crate::two_factor::{open_bytes, seal_bytes};
use chacha20poly1305::{aead::KeyInit, XChaCha20Poly1305};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::{PgConnection, PgPool};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{debug, error, warn};

pub type Values = HashMap<Setting, String>;

const HKDF_INFO: &[u8] = b"voltius-settings-v1";

#[cfg(not(test))]
static LOADED: std::sync::LazyLock<std::sync::RwLock<Values>> = std::sync::LazyLock::new(Default::default);

// Each test runs on its own thread, so one test's saved settings never reach another's reads.
// That holds for `#[tokio::test]` as it is used here, on one thread; a test that saves settings
// must not use `flavor = "multi_thread"` or read them from `spawn_blocking`.
#[cfg(test)]
thread_local! {
    static LOADED: std::cell::RefCell<Values> = Default::default();
}

/// The value saved in the dashboard, if any.
pub(crate) fn stored(setting: Setting) -> Option<String> {
    #[cfg(not(test))]
    return LOADED.read().unwrap_or_else(|e| e.into_inner()).get(&setting).cloned();
    #[cfg(test)]
    LOADED.with(|loaded| loaded.borrow().get(&setting).cloned())
}

fn install(values: Values) {
    #[cfg(not(test))]
    {
        *LOADED.write().unwrap_or_else(|e| e.into_inner()) = values;
    }
    #[cfg(test)]
    LOADED.with(|loaded| *loaded.borrow_mut() = values);
}

/// Reads the table into this process's copy.
pub async fn reload(pool: &PgPool, cipher: &Cipher) -> Result<(), sqlx::Error> {
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE_AT_A_TIME.lock().await;
    let mut conn = pool.acquire().await?;
    install(load(&mut conn, cipher).await?);
    Ok(())
}

const RELOAD_EVERY: Duration = Duration::from_secs(60);

/// Reloads on every save by any instance, after anything that may have dropped one, and once a
/// minute. The first reload runs right after subscribing, so a save between the startup load and
/// the subscription is not missed.
pub fn spawn_reload(notifier: &SyncNotifier, pool: PgPool, cipher: Cipher) {
    let mut events = notifier.subscribe();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(RELOAD_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let why = tokio::select! {
                _ = every.tick() => "scheduled",
                event = events.recv() => match event {
                    Ok(SyncEvent::SettingsChanged) => "saved",
                    Ok(SyncEvent::ListenerLost) | Err(broadcast::error::RecvError::Lagged(_)) => "events missed",
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                },
            };
            match reload(&pool, &cipher).await {
                Ok(()) => debug!(why, "Reloaded saved settings"),
                Err(e) => error!(error = %e, why, "Failed to reload saved settings"),
            }
        }
    });
}

/// Every saved value of an editable setting, secrets opened.
pub async fn load(conn: &mut PgConnection, cipher: &Cipher) -> Result<Values, sqlx::Error> {
    let rows: Vec<(String, Option<String>, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT key, value, sealed FROM server_settings").fetch_all(&mut *conn).await?;
    let mut values = Values::new();
    for (key, value, sealed) in rows {
        let Some(editable) = Setting::editable_by_key(&key) else {
            warn!(key, "Ignoring a saved setting the dashboard cannot edit");
            continue;
        };
        let setting = editable.setting;
        let value = match (value, sealed) {
            (Some(value), _) => Some(value),
            (None, Some(sealed)) => {
                let opened = cipher.open(setting, &sealed);
                if opened.is_none() {
                    error!(key, "A saved secret does not open with the current TOTP_ENC_KEY; save it again");
                }
                opened
            }
            (None, None) => None,
        };
        if let Some(value) = value {
            values.insert(setting, value);
        }
    }
    Ok(values)
}

/// Serializes saves, so two admins cannot each validate a change against a state the other is replacing.
pub async fn lock(tx: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('server_settings'))").execute(&mut *tx).await?;
    Ok(())
}

/// Saves `value` for `setting`, or removes the saved value when it is `None`.
pub async fn write(
    tx: &mut PgConnection,
    cipher: &Cipher,
    admin: &str,
    setting: Setting,
    value: Option<&str>,
) -> Result<(), WriteError> {
    let Some(value) = value else {
        sqlx::query("DELETE FROM server_settings WHERE key = $1").bind(setting.key()).execute(&mut *tx).await?;
        return Ok(());
    };
    let (plain, sealed) = if setting.is_secret() {
        (None, Some(cipher.seal(setting, value).ok_or(WriteError::NoKey)?))
    } else {
        (Some(value), None)
    };
    sqlx::query(
        "INSERT INTO server_settings (key, value, sealed, updated_by) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, sealed = EXCLUDED.sealed, \
         updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(setting.key())
    .bind(plain)
    .bind(sealed)
    .bind(admin)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

#[derive(Debug)]
pub enum WriteError {
    /// A secret cannot be stored without `TOTP_ENC_KEY`.
    NoKey,
    Db(sqlx::Error),
}

impl From<sqlx::Error> for WriteError {
    fn from(e: sqlx::Error) -> Self {
        WriteError::Db(e)
    }
}

/// Whether a setting of this group has a saved value in this process's copy.
pub fn any_stored(group: super::Group) -> bool {
    EDITABLE.iter().any(|e| e.group == group && stored(e.setting).is_some())
}

/// Seals and opens saved secrets. Without `TOTP_ENC_KEY` there is no key and secrets cannot be saved.
#[derive(Clone)]
pub struct Cipher(Option<Arc<XChaCha20Poly1305>>);

impl Cipher {
    /// An invalid `TOTP_ENC_KEY` already stops the server at startup (`SeedCipher::from_env`).
    pub fn from_env() -> Self {
        Self::from_totp_key(super::get(Setting::TotpEncKey).as_deref())
    }

    fn from_totp_key(value: Option<&str>) -> Self {
        let key = crate::two_factor::decode_key(value).ok().flatten();
        Self(key.map(|key| Arc::new(XChaCha20Poly1305::new_from_slice(&hkdf_sha256(&key, HKDF_INFO)).expect("32 bytes"))))
    }

    pub fn available(&self) -> bool {
        self.0.is_some()
    }

    fn seal(&self, setting: Setting, value: &str) -> Option<Vec<u8>> {
        seal_bytes(self.0.as_ref()?, value.as_bytes(), setting.key().as_bytes())
    }

    fn open(&self, setting: Setting, sealed: &[u8]) -> Option<String> {
        String::from_utf8(open_bytes(self.0.as_ref()?, sealed, setting.key().as_bytes())?).ok()
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::from_totp_key(Some(&base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32])))
    }

    #[cfg(test)]
    pub fn absent() -> Self {
        Self(None)
    }
}

/// HKDF-SHA256 (RFC 5869) without a salt, for one 32-byte key: one HMAC to extract, one to expand.
/// Written out over the `hmac` this crate already uses; the `hkdf` crate's current release needs a
/// newer `sha2` than the rest of the server.
fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut extract = <Hmac<Sha256> as Mac>::new_from_slice(&[0u8; 32]).expect("hmac accepts any key length");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut expand = <Hmac<Sha256> as Mac>::new_from_slice(&prk).expect("hmac accepts any key length");
    expand.update(info);
    expand.update(&[1]);
    expand.finalize().into_bytes().into()
}

/// Fills this thread's copy for a test, and empties it again when dropped.
#[cfg(test)]
pub struct StoredForTest;

#[cfg(test)]
impl StoredForTest {
    pub fn set(values: &[(Setting, &str)]) -> Self {
        install(values.iter().map(|(s, v)| (*s, v.to_string())).collect());
        StoredForTest
    }
}

#[cfg(test)]
impl Drop for StoredForTest {
    fn drop(&mut self) {
        install(Values::new());
    }
}

/// Tests that write `server_settings` share one table.
#[cfg(test)]
pub(crate) async fn settings_table_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc_5869_test_case_3() {
        // IKM = 0x0b * 22, no salt, no info; the first 32 bytes of the 42-byte OKM.
        let okm = hkdf_sha256(&[0x0b; 22], b"");
        let expected = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d";
        let hex: String = okm.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
    }

    #[test]
    fn the_settings_key_is_not_the_totp_key() {
        let totp = [7u8; 32];
        assert_ne!(hkdf_sha256(&totp, HKDF_INFO), totp);
        assert_ne!(hkdf_sha256(&totp, HKDF_INFO), hkdf_sha256(&totp, b"voltius-settings-v2"));
    }

    #[test]
    fn a_sealed_secret_opens_only_for_its_own_setting_and_key() {
        let cipher = Cipher::for_tests();
        let sealed = cipher.seal(Setting::SmtpPassword, "hunter2").unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"hunter2"));
        assert_eq!(cipher.open(Setting::SmtpPassword, &sealed).as_deref(), Some("hunter2"));
        assert_eq!(cipher.open(Setting::ResendApiKey, &sealed), None, "bound to its setting");
        let other = Cipher::from_totp_key(Some(&base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [8u8; 32])));
        assert_eq!(other.open(Setting::SmtpPassword, &sealed), None);
        assert_eq!(Cipher::absent().seal(Setting::SmtpPassword, "x"), None);
        assert_ne!(cipher.seal(Setting::SmtpPassword, "hunter2").unwrap(), sealed, "fresh nonce");
    }

    #[tokio::test]
    async fn saved_values_round_trip_and_secrets_are_sealed_at_rest() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        let cipher = Cipher::for_tests();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("DELETE FROM server_settings").execute(&mut *tx).await.unwrap();
        write(&mut tx, &cipher, "admin@example.org", Setting::SmtpHost, Some("mail.example.org")).await.unwrap();
        write(&mut tx, &cipher, "admin@example.org", Setting::SmtpPassword, Some("hunter2")).await.unwrap();
        sqlx::query("INSERT INTO server_settings (key, value, updated_by) VALUES ('JWT_SECRET', 'nope', 'x')")
            .execute(&mut *tx)
            .await
            .unwrap();

        let raw: Vec<(String, Option<String>, Option<Vec<u8>>)> =
            sqlx::query_as("SELECT key, value, sealed FROM server_settings ORDER BY key").fetch_all(&mut *tx).await.unwrap();
        let password = raw.iter().find(|r| r.0 == "SMTP_PASSWORD").unwrap();
        assert_eq!(password.1, None);
        assert!(!password.2.as_ref().unwrap().windows(7).any(|w| w == b"hunter2"));

        let values = load(&mut tx, &cipher).await.unwrap();
        assert_eq!(values.get(&Setting::SmtpHost).map(String::as_str), Some("mail.example.org"));
        assert_eq!(values.get(&Setting::SmtpPassword).map(String::as_str), Some("hunter2"));
        assert!(!values.contains_key(&Setting::JwtSecret), "a row for a setting outside EDITABLE is ignored");
        assert!(!load(&mut tx, &Cipher::absent()).await.unwrap().contains_key(&Setting::SmtpPassword));

        assert!(matches!(
            write(&mut tx, &Cipher::absent(), "a", Setting::ResendApiKey, Some("re_x")).await,
            Err(WriteError::NoKey)
        ));
        write(&mut tx, &cipher, "admin@example.org", Setting::SmtpHost, None).await.unwrap();
        assert!(!load(&mut tx, &cipher).await.unwrap().contains_key(&Setting::SmtpHost));
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn a_settings_event_reloads_the_copy() {
        let pool = crate::test_pool_or_skip!();
        let _lock = settings_table_lock().await;
        sqlx::query("DELETE FROM server_settings").execute(&pool).await.unwrap();
        let notifier = SyncNotifier::new();
        spawn_reload(&notifier, pool.clone(), Cipher::for_tests());
        tokio::time::sleep(Duration::from_millis(300)).await;
        sqlx::query("INSERT INTO server_settings (key, value, updated_by) VALUES ('SMTP_HOST', 'reloaded.example.org', 'x')")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(stored(Setting::SmtpHost), None, "only the first, empty reload has run");
        notifier.notify_settings_changed();
        crate::test_support::eventually("the copy holds the saved value", || async {
            stored(Setting::SmtpHost).as_deref() == Some("reloaded.example.org")
        })
        .await;
        install(Values::new());
        sqlx::query("DELETE FROM server_settings").execute(&pool).await.unwrap();
    }
}
