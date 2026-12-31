//! A signed-in device hands a new one the key to the vault. The server only carries opaque messages:
//! commitment, answer, opening, then the sealed key. The devices check them, never the server.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;
use uuid::Uuid;

use crate::enrollment::mint_secret;
use crate::external_auth::{db_failure, Identity};
use crate::login_sessions::{label, Device};
use crate::passkeys::digest;
use crate::routes::ApiError;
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
    pub commitment: String,
    pub opening: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

fn gone() -> ApiError {
    ApiError::coded(StatusCode::GONE, "DEVICE_APPROVAL_EXPIRED")
}

fn message(value: &str) -> Result<&str, ApiError> {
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
    id: Uuid,
    secret: &str,
    seen: Stage,
) -> Result<Progress, ApiError> {
    let mut events = notifier.subscribe();
    let deadline = Instant::now() + WAIT_FOR;
    loop {
        let (user_id, progress) = progress(pool, id, secret).await?;
        if progress.state != seen {
            return Ok(progress);
        }
        loop {
            match tokio::time::timeout_at(deadline, events.recv()).await {
                Err(_) | Ok(Err(RecvError::Closed)) => return Ok(progress),
                Ok(Ok(SyncEvent::ListenerLost) | Err(RecvError::Lagged(_))) => break,
                Ok(Ok(event)) if event.is_device_approval_change(user_id) => break,
                Ok(Ok(_)) => {}
            }
        }
    }
}

/// Who may take a step: any device of the account, or the new device that holds the request's secret.
#[derive(Clone, Copy)]
pub enum Party<'a> {
    Account(Uuid),
    NewDevice(&'a str),
}

pub enum Step<'a> {
    Answer(&'a str),
    Open(&'a str),
    Approve(&'a str),
    Refuse,
}

/// Steps only happen in order and once, so two devices answering at the same time can't both win.
pub async fn advance(
    pool: &PgPool,
    notifier: &SyncNotifier,
    id: Uuid,
    party: Party<'_>,
    step: Step<'_>,
) -> Result<(), ApiError> {
    let (owner, holder) = match party {
        Party::Account(user_id) => ("user_id::text", user_id.to_string()),
        Party::NewDevice(secret) => ("secret_hash", digest(secret)),
    };
    let (change, after, value) = match step {
        Step::Answer(value) => ("answer = $3", "answer IS NULL", Some(value)),
        Step::Open(value) => ("opening = $3", "answer IS NOT NULL AND opening IS NULL", Some(value)),
        Step::Approve(value) => ("sealed = $3", "opening IS NOT NULL AND sealed IS NULL", Some(value)),
        Step::Refuse => ("refused_at = now()", "sealed IS NULL", None),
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

pub async fn pending(pool: &PgPool, user_id: Uuid) -> Result<Option<Request>, ApiError> {
    sqlx::query_as(&format!(
        "SELECT id, {STATE} AS state, device_name, device_platform, commitment, opening, created_at, expires_at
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
    Ok(())
}
