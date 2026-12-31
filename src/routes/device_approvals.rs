use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use sqlx::PgPool;
use tracing::info;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::device_approvals::{self, advance, Opened, Progress, Request, Stage, Step};
use crate::external_auth;
use crate::login_sessions::Device;
use crate::rate_limit::{check_budget, DeviceApprovalRateLimiter};
use crate::routes::ApiError;
use crate::shutdown::Drain;
use crate::sync_notifier::SyncNotifier;

#[derive(Deserialize)]
pub struct OpenRequest {
    /// From a finished provider sign-in that is linked to the account.
    pub ticket: String,
    pub commitment: String,
    #[serde(default)]
    pub device: Device,
}

pub async fn open(
    State(pool): State<PgPool>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(DeviceApprovalRateLimiter(limiter)): Extension<DeviceApprovalRateLimiter>,
    Json(body): Json<OpenRequest>,
) -> Result<(StatusCode, Json<Opened>), ApiError> {
    let identity = external_auth::read_ticket(&pool, &body.ticket).await?;
    let user_id = device_approvals::linked_account(&pool, &identity).await?;
    device_approvals::message(&body.commitment)?;
    check_budget(&limiter, user_id, "device_approval").await?;
    let opened = device_approvals::open(&pool, &notifier, user_id, &body.commitment, &body.device).await?;
    info!(user_id = %user_id, "A new device asked for approval");
    Ok((StatusCode::CREATED, Json(opened)))
}

#[derive(Deserialize)]
pub struct WaitRequest {
    pub secret: String,
    pub seen: Stage,
}

pub async fn wait(
    State(pool): State<PgPool>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(drain): Extension<Drain>,
    Path(id): Path<Uuid>,
    Json(body): Json<WaitRequest>,
) -> Result<Json<Progress>, ApiError> {
    device_approvals::wait(&pool, &notifier, &drain, id, &body.secret, body.seen).await.map(Json)
}

#[derive(Deserialize)]
pub struct RevealRequest {
    pub secret: String,
    pub opening: String,
}

pub async fn reveal(
    State(pool): State<PgPool>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(id): Path<Uuid>,
    Json(body): Json<RevealRequest>,
) -> Result<StatusCode, ApiError> {
    advance(&pool, &notifier, id, Step::Open { secret: &body.secret, opening: &body.opening }).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct CancelRequest {
    pub secret: String,
}

pub async fn cancel(
    State(pool): State<PgPool>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(id): Path<Uuid>,
    Json(body): Json<CancelRequest>,
) -> Result<StatusCode, ApiError> {
    advance(&pool, &notifier, id, Step::Cancel { secret: &body.secret }).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn pending(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<Option<Request>>, ApiError> {
    device_approvals::pending(&pool, auth.0).await.map(Json)
}

/// What a signed-in device says next.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Reply {
    Answer { answer: String },
    Approve { sealed: String },
    Refuse,
}

pub async fn reply(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(id): Path<Uuid>,
    Json(body): Json<Reply>,
) -> Result<StatusCode, ApiError> {
    let step = match &body {
        Reply::Answer { answer } => Step::Answer { account: auth.0, answer },
        Reply::Approve { sealed } => Step::Approve { account: auth.0, sealed },
        Reply::Refuse => Step::Refuse { account: auth.0 },
    };
    advance(&pool, &notifier, id, step).await?;
    match body {
        Reply::Answer { .. } => {}
        Reply::Approve { .. } => info!(user_id = %auth.0, "A new device was approved"),
        Reply::Refuse => info!(user_id = %auth.0, "A new device was refused"),
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_auth::seed_ticket;
    use crate::rate_limit::RateLimiter;
    use crate::test_pool_or_skip;
    use crate::test_support::{seed_user, started_notifier};
    use std::time::Duration;

    struct Case {
        pool: PgPool,
        notifier: SyncNotifier,
        drain: Drain,
        user: Uuid,
        ticket: String,
    }

    async fn case(pool: PgPool) -> Case {
        let user = seed_user(&pool).await;
        let ticket = seed_ticket(&pool, "someone@ext.test", true).await;
        let identity = external_auth::read_ticket(&pool, &ticket).await.unwrap();
        sqlx::query("INSERT INTO user_external_identities (user_id, provider, subject, email) VALUES ($1, $2, $3, $4)")
            .bind(user)
            .bind(&identity.provider)
            .bind(&identity.subject)
            .bind(&identity.email)
            .execute(&pool)
            .await
            .unwrap();
        Case { pool, notifier: SyncNotifier::new(), drain: Drain::new(), user, ticket }
    }

    impl Case {
        async fn open_within(&self, limiter: &RateLimiter<Uuid>) -> Result<Opened, ApiError> {
            let device = Device { name: Some("Lap\u{202E}top".into()), ..Default::default() };
            let body = OpenRequest { ticket: self.ticket.clone(), commitment: "commitment".into(), device };
            let limiter = DeviceApprovalRateLimiter(limiter.clone());
            open(State(self.pool.clone()), Extension(self.notifier.clone()), Extension(limiter), Json(body))
                .await
                .map(|(_, Json(opened))| opened)
        }

        async fn opened(&self) -> Opened {
            self.open_within(&RateLimiter::new(100, Duration::from_secs(60))).await.expect("open")
        }

        async fn pending(&self, user: Uuid) -> Option<Request> {
            pending(State(self.pool.clone()), Extension(AuthUser(user))).await.unwrap().0
        }

        async fn reply(&self, user: Uuid, id: Uuid, body: Reply) -> StatusCode {
            reply(State(self.pool.clone()), Extension(AuthUser(user)), Extension(self.notifier.clone()), Path(id), Json(body))
                .await
                .unwrap_or_else(|refused| refused.0)
        }

        async fn reveal(&self, id: Uuid, secret: &str) -> StatusCode {
            let body = RevealRequest { secret: secret.into(), opening: "opening".into() };
            reveal(State(self.pool.clone()), Extension(self.notifier.clone()), Path(id), Json(body))
                .await
                .unwrap_or_else(|refused| refused.0)
        }

        async fn wait(&self, id: Uuid, secret: &str, seen: Stage) -> Result<Progress, ApiError> {
            let body = WaitRequest { secret: secret.into(), seen };
            let (notifier, drain) = (Extension(self.notifier.clone()), Extension(self.drain.clone()));
            wait(State(self.pool.clone()), notifier, drain, Path(id), Json(body)).await.map(|Json(p)| p)
        }
    }

    fn answer() -> Reply {
        Reply::Answer { answer: "answer".into() }
    }

    fn approve() -> Reply {
        Reply::Approve { sealed: "sealed".into() }
    }

    #[tokio::test]
    async fn the_messages_travel_in_order_and_each_only_once() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, secret, .. } = case.opened().await;
        let shown = case.pending(case.user).await.expect("shown on the account's devices");
        assert_eq!((shown.state, shown.device_name.as_deref(), shown.commitment.as_deref()), (Stage::Waiting, Some("Laptop"), Some("commitment")));

        assert_eq!(case.reveal(id, &secret).await, StatusCode::GONE, "nothing to open before the answer");
        assert_eq!(case.reply(case.user, id, approve()).await, StatusCode::GONE);
        assert_eq!(case.reply(case.user, id, answer()).await, StatusCode::NO_CONTENT);
        assert_eq!(case.reply(case.user, id, answer()).await, StatusCode::NO_CONTENT, "a repeat after a lost response");
        let other = Reply::Answer { answer: "another-device".into() };
        assert_eq!(case.reply(case.user, id, other).await, StatusCode::GONE, "only one device answers");
        let answered = case.pending(case.user).await.unwrap();
        assert_eq!((answered.answer.as_deref(), answered.commitment), (Some("answer"), None));
        assert_eq!(case.reply(case.user, id, approve()).await, StatusCode::GONE, "not before the opening");
        assert_eq!(case.wait(id, &secret, Stage::Waiting).await.unwrap().answer.as_deref(), Some("answer"));

        assert_eq!(case.reveal(id, &secret).await, StatusCode::NO_CONTENT);
        assert_eq!(case.pending(case.user).await.unwrap().opening.as_deref(), Some("opening"));
        assert_eq!(case.reply(case.user, id, approve()).await, StatusCode::NO_CONTENT);
        let done = case.wait(id, &secret, Stage::Opened).await.unwrap();
        assert_eq!((done.state, done.sealed.as_deref()), (Stage::Approved, Some("sealed")));
        assert!(case.pending(case.user).await.is_none());
    }

    #[tokio::test]
    async fn waiting_ends_as_soon_as_a_device_replies() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, secret, .. } = case.opened().await;
        let replied = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            case.reply(case.user, id, Reply::Refuse).await
        };
        let both = async { tokio::join!(case.wait(id, &secret, Stage::Waiting), replied) };
        let (progress, _) = tokio::time::timeout(Duration::from_secs(10), both).await.expect("woken by the reply");
        assert_eq!(progress.unwrap().state, Stage::Refused);
        assert_eq!(case.reply(case.user, id, answer()).await, StatusCode::GONE, "a refusal is final");
    }

    /// What `act` does must end a wait that is already blocked, well before it gives up by itself.
    async fn ends_a_blocked_wait(case: &Case, waiting: &SyncNotifier, act: impl std::future::Future<Output = ()>) -> Result<Progress, ApiError> {
        let Opened { id, secret, .. } = case.opened().await;
        let act = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            act.await;
        };
        let waited = device_approvals::wait(&case.pool, waiting, &case.drain, id, &secret, Stage::Waiting);
        tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(waited, act) }).await.expect("woken").0
    }

    #[tokio::test]
    async fn a_blocked_wait_ends_on_shutdown_and_on_replacement() {
        let case = case(test_pool_or_skip!()).await;
        let replaced = ends_a_blocked_wait(&case, &case.notifier, async { drop(case.opened().await) }).await;
        assert_eq!(replaced.unwrap_err().0, StatusCode::GONE);
        let stopped = ends_a_blocked_wait(&case, &case.notifier, async { case.drain.begin() }).await;
        assert_eq!(stopped.unwrap().state, Stage::Waiting);
    }

    #[tokio::test]
    async fn a_reply_on_one_instance_ends_the_wait_on_another() {
        let pool = test_pool_or_skip!();
        let here = started_notifier(&pool).await;
        let there = started_notifier(&pool).await;
        let case = Case { notifier: there, ..case(pool).await };
        let refuse = async {
            let id = case.pending(case.user).await.unwrap().id;
            assert_eq!(case.reply(case.user, id, Reply::Refuse).await, StatusCode::NO_CONTENT);
        };
        assert_eq!(ends_a_blocked_wait(&case, &here, refuse).await.unwrap().state, Stage::Refused);
    }

    #[tokio::test]
    async fn two_devices_answering_at_once_cannot_both_win() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, .. } = case.opened().await;
        let answer = |value: &str| case.reply(case.user, id, Reply::Answer { answer: value.into() });
        let (one, two) = tokio::join!(answer("one"), answer("two"));
        assert_eq!([one, two].iter().filter(|status| **status == StatusCode::NO_CONTENT).count(), 1);
    }

    #[tokio::test]
    async fn removing_the_provider_withdraws_its_request() {
        let case = case(test_pool_or_skip!()).await;
        case.opened().await;
        assert!(crate::routes::external_auth::remove(&case.pool, case.user, "google").await.unwrap());
        assert!(case.pending(case.user).await.is_none());
        let limiter = RateLimiter::new(9, Duration::from_secs(60));
        assert_eq!(case.open_within(&limiter).await.err().unwrap().0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn strangers_see_and_change_nothing() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, .. } = case.opened().await;
        let stranger = seed_user(&case.pool).await;
        assert!(case.pending(stranger).await.is_none());
        assert_eq!(case.reply(stranger, id, answer()).await, StatusCode::GONE);
        assert_eq!(case.wait(id, "guess", Stage::Waiting).await.unwrap_err().0, StatusCode::GONE);
        assert_eq!(case.reveal(id, "guess").await, StatusCode::GONE);
    }

    #[tokio::test]
    async fn a_newer_request_replaces_the_one_before_and_the_new_device_can_cancel() {
        let case = case(test_pool_or_skip!()).await;
        let old = case.opened().await;
        assert_eq!(case.reply(case.user, old.id, answer()).await, StatusCode::NO_CONTENT);
        let new = case.opened().await;
        assert_eq!(case.wait(old.id, &old.secret, Stage::Waiting).await.unwrap_err().0, StatusCode::GONE);
        assert_eq!(case.pending(case.user).await.unwrap().state, Stage::Waiting);

        let body = CancelRequest { secret: new.secret };
        cancel(State(case.pool.clone()), Extension(case.notifier.clone()), Path(new.id), Json(body)).await.unwrap();
        assert!(case.pending(case.user).await.is_none());
    }

    #[tokio::test]
    async fn an_expired_request_is_gone_and_swept() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, secret, .. } = case.opened().await;
        sqlx::query("UPDATE device_approvals SET expires_at = now() - interval '1 second' WHERE id = $1")
            .bind(id)
            .execute(&case.pool)
            .await
            .unwrap();
        assert!(case.pending(case.user).await.is_none());
        assert_eq!(case.wait(id, &secret, Stage::Waiting).await.unwrap_err().0, StatusCode::GONE);
        device_approvals::sweep(&case.pool).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM device_approvals WHERE id = $1")
            .bind(id)
            .fetch_one(&case.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn only_a_linked_provider_can_ask_and_not_endlessly() {
        let case = case(test_pool_or_skip!()).await;
        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        assert!(case.open_within(&limiter).await.is_ok());
        assert_eq!(case.open_within(&limiter).await.err().unwrap().0, StatusCode::TOO_MANY_REQUESTS);

        let email = format!("{}@test.local", case.user);
        let unlinked = Case { ticket: seed_ticket(&case.pool, &email, true).await, ..case };
        assert_eq!(unlinked.open_within(&limiter).await.err().unwrap().0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_banned_account_cannot_ask() {
        let case = case(test_pool_or_skip!()).await;
        sqlx::query("UPDATE users SET is_banned = TRUE WHERE id = $1").bind(case.user).execute(&case.pool).await.unwrap();
        let limiter = RateLimiter::new(9, Duration::from_secs(60));
        assert_eq!(case.open_within(&limiter).await.err().unwrap().0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn messages_have_a_size_limit() {
        let case = case(test_pool_or_skip!()).await;
        let Opened { id, .. } = case.opened().await;
        for value in [String::new(), "x".repeat(5000), "not one word".into()] {
            assert_eq!(case.reply(case.user, id, Reply::Answer { answer: value }).await, StatusCode::BAD_REQUEST);
        }
    }
}
