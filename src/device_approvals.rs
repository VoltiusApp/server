//! A signed-in device hands a new one the key to the vault. The server only carries opaque messages:
//! commitment, answer, opening, then the sealed key. The devices check them, never the server.
//!
//! What the apps must do, since a malicious server is the threat:
//! - The new device commits to a fresh public key and a random nonce, and opens once, for one answer.
//! - The signed-in device answers only after a click, with a fresh key, and caps how often it does.
//! - It checks the opening against the commitment it saw before it answered, never a later copy.
//! - The digits and the sealing key cover the account, the request id and all three messages.
//! - The new device uses the key only after a confirmation number from the other device was typed in,
//!   otherwise the server could hand it a key of its own.
//! - A mismatch ends the attempt; nothing retries silently.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tokio::sync::broadcast::{error::RecvError, Receiver};
use uuid::Uuid;

use crate::enrollment::mint_secret;
use crate::external_auth::{db_failure, Identity};
use crate::login_sessions::{label, Device};
use crate::passkeys::digest;
use crate::routes::ApiError;
use crate::shutdown::Drain;
use crate::sync_notifier::{SyncEvent, SyncNotifier};

const APPROVAL_MINUTES: i32 = 5;
const MAX_MESSAGE: usize = 4096;
const WAIT_FOR: Duration = Duration::from_secs(20);

const STATE: &str = "CASE WHEN refused_at IS NOT NULL THEN 'refused' WHEN sealed IS NOT NULL THEN 'approved'
    WHEN opening IS NOT NULL THEN 'opened' WHEN answer IS NOT NULL THEN 'answered' ELSE 'waiting' END";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Stage {
    Waiting,
    Answered,
    Opened,
    Approved,
    Refused,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Opened {
    pub id: Uuid,
    #[sqlx(skip)]
    pub secret: String,
    pub expires_at: DateTime<Utc>,
}

/// What the new device sees.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Progress {
    pub state: Stage,
    pub answer: Option<String>,
    pub sealed: Option<String>,
}

/// What the account's signed-in devices see.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Request {
    pub id: Uuid,
    pub state: Stage,
    pub device_name: Option<String>,
    pub device_platform: Option<String>,
    /// Only until a device answers, which has to keep its own copy.
    pub commitment: Option<String>,
    /// Tells a device whether the answer that got in was its own.
    pub answer: Option<String>,
    pub opening: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

fn gone() -> ApiError {
    ApiError::coded(StatusCode::GONE, "DEVICE_APPROVAL_EXPIRED")
}

pub fn message(value: &str) -> Result<&str, ApiError> {
    let fits = !value.is_empty() && value.len() <= MAX_MESSAGE && value.bytes().all(|b| b.is_ascii_graphic());
    fits.then_some(value).ok_or_else(|| StatusCode::BAD_REQUEST.into())
}

/// The account a provider sign-in is linked to. One with the same email is not enough.
pub async fn linked_account(pool: &PgPool, identity: &Identity) -> Result<Uuid, ApiError> {
    sqlx::query_scalar(
        "SELECT u.id FROM users u JOIN user_external_identities i ON i.user_id = u.id
         WHERE i.provider = $1 AND i.subject = $2 AND NOT u.is_banned AND u.deleted_at IS NULL",
    )
    .bind(&identity.provider)
    .bind(&identity.subject)
    .fetch_optional(pool)
    .await
    .map_err(db_failure)?
    .ok_or_else(|| StatusCode::FORBIDDEN.into())
}

/// Opens a request, replacing the account's earlier one: only one is ever on screen.
pub async fn open(
    pool: &PgPool,
    notifier: &SyncNotifier,
    user_id: Uuid,
    commitment: &str,
    device: &Device,
) -> Result<Opened, ApiError> {
    let secret = mint_secret();
    let opened: Opened = sqlx::query_as(
        "INSERT INTO device_approvals (user_id, secret_hash, commitment, device_name, device_platform, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $6))
         ON CONFLICT (user_id) DO UPDATE SET
             id = gen_random_uuid(), secret_hash = EXCLUDED.secret_hash, commitment = EXCLUDED.commitment,
             device_name = EXCLUDED.device_name, device_platform = EXCLUDED.device_platform,
             answer = NULL, opening = NULL, sealed = NULL, refused_at = NULL,
             created_at = now(), expires_at = EXCLUDED.expires_at
         RETURNING id, expires_at",
    )
    .bind(user_id)
    .bind(digest(&secret))
    .bind(message(commitment)?)
    .bind(label(&device.name, 64))
    .bind(label(&device.platform, 32))
    .bind(APPROVAL_MINUTES)
    .fetch_one(pool)
    .await
    .map_err(db_failure)?;
    notifier.notify_device_approval_changed(user_id);
    Ok(Opened { secret, ..opened })
}

async fn progress(pool: &PgPool, id: Uuid, secret: &str) -> Result<(Uuid, Progress), ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        user_id: Uuid,
        #[sqlx(flatten)]
        progress: Progress,
    }
    let row: Row = sqlx::query_as(&format!(
        "SELECT user_id, {STATE} AS state, answer, sealed FROM device_approvals
         WHERE id = $1 AND secret_hash = $2 AND expires_at > now()"
    ))
    .bind(id)
    .bind(digest(secret))
    .fetch_optional(pool)
    .await
    .map_err(db_failure)?
    .ok_or_else(gone)?;
    Ok((row.user_id, row.progress))
}

/// Answers once the request has moved past `seen`, or after a while so the client asks again.
pub async fn wait(
    pool: &PgPool,
    notifier: &SyncNotifier,
    drain: &Drain,
    id: Uuid,
    secret: &str,
    seen: Stage,
) -> Result<Progress, ApiError> {
    let mut events = notifier.subscribe();
    let give_up = async {
        tokio::select! {
            () = tokio::time::sleep(WAIT_FOR) => {}
            () = drain.stopping() => {}
        }
    };
    tokio::pin!(give_up);
    loop {
        let (user_id, current) = progress(pool, id, secret).await?;
        if current.state != seen {
            return Ok(current);
        }
        tokio::select! {
            () = &mut give_up => return Ok(progress(pool, id, secret).await?.1),
            () = changed(&mut events, user_id) => {}
        }
    }
}

/// Resolves when this account's request may have changed, missed events included.
async fn changed(events: &mut Receiver<SyncEvent>, user_id: Uuid) {
    loop {
        match events.recv().await {
            Ok(SyncEvent::ListenerLost) | Err(RecvError::Lagged(_)) => return,
            Ok(event) if event.is_device_approval_change(user_id) => return,
            Ok(_) => {}
            Err(RecvError::Closed) => std::future::pending().await,
        }
    }
}

/// `account` steps come from any signed-in device, `secret` ones from the new device that opened the request.
pub enum Step<'a> {
    Answer { account: Uuid, answer: &'a str },
    Approve { account: Uuid, sealed: &'a str },
    Refuse { account: Uuid },
    Open { secret: &'a str, opening: &'a str },
    Cancel { secret: &'a str },
}

/// Steps only happen in order, and two devices answering at once can't both win.
/// Repeating the same step succeeds, for a client whose response got lost.
pub async fn advance(pool: &PgPool, notifier: &SyncNotifier, id: Uuid, step: Step<'_>) -> Result<(), ApiError> {
    const OF_ACCOUNT: &str = "user_id::text";
    const OF_NEW_DEVICE: &str = "secret_hash";
    const REFUSE: (&str, &str) = ("refused_at = now()", "sealed IS NULL");
    let (owner, holder, (change, after), value) = match step {
        Step::Answer { account, answer } => {
            (OF_ACCOUNT, account.to_string(), ("answer = $3", "(answer IS NULL OR answer = $3)"), Some(answer))
        }
        Step::Approve { account, sealed } => (
            OF_ACCOUNT,
            account.to_string(),
            ("sealed = $3", "opening IS NOT NULL AND (sealed IS NULL OR sealed = $3)"),
            Some(sealed),
        ),
        Step::Open { secret, opening } => (
            OF_NEW_DEVICE,
            digest(secret),
            ("opening = $3", "answer IS NOT NULL AND (opening IS NULL OR opening = $3)"),
            Some(opening),
        ),
        Step::Refuse { account } => (OF_ACCOUNT, account.to_string(), REFUSE, None),
        Step::Cancel { secret } => (OF_NEW_DEVICE, digest(secret), REFUSE, None),
    };
    let sql = format!(
        "UPDATE device_approvals SET {change}
         WHERE id = $1 AND {owner} = $2 AND expires_at > now() AND refused_at IS NULL AND {after}
         RETURNING user_id"
    );
    let mut query = sqlx::query_scalar::<_, Uuid>(&sql).bind(id).bind(holder);
    if let Some(value) = value {
        query = query.bind(message(value)?);
    }
    let user_id = query.fetch_optional(pool).await.map_err(db_failure)?.ok_or_else(gone)?;
    notifier.notify_device_approval_changed(user_id);
    Ok(())
}

/// Drops the account's open request. The caller notifies once its transaction is committed.
pub async fn withdraw(conn: &mut PgConnection, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM device_approvals WHERE user_id = $1").bind(user_id).execute(conn).await?;
    Ok(())
}

pub async fn pending(pool: &PgPool, user_id: Uuid) -> Result<Option<Request>, ApiError> {
    sqlx::query_as(&format!(
        "SELECT id, {STATE} AS state, device_name, device_platform,
                CASE WHEN answer IS NULL THEN commitment END AS commitment, answer, opening, created_at, expires_at
         FROM device_approvals
         WHERE user_id = $1 AND expires_at > now() AND refused_at IS NULL AND sealed IS NULL"
    ))
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(db_failure)
}

pub async fn sweep(pool: &PgPool) -> Result<(), sqlx::Error> {
    for table in ["device_approvals", "external_sign_ins"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE expires_at < now()")).execute(pool).await?;
    }
    crate::team_sso::sweep(pool).await
}
