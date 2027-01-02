use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Extension, Json, Router,
};
use chrono::{Duration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::auth::{AuthClaims, AuthUser};
use crate::sync_notifier::{SessionCommand, SyncNotifier};
use crate::instances::Instance;
use crate::shutdown::Drain;
use crate::terminal_relay::SocketIdentity;
use crate::terminal_manager::{DirectSocket, HostAway, Participant, SessionState, TerminalManager};
use std::collections::HashSet;
use std::sync::Arc;

// ─── Types ────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateSessionRequest {
    /// Vaults whose members can join (multi-vault support).
    /// Required for visibility="vault"; unused for visibility="invite_link"/"direct".
    #[serde(default)]
    pub vault_ids: Vec<Uuid>,
    pub connection_name: String,
    /// "vault" (default) | "invite_link" | "direct"
    pub visibility: Option<String>,
    /// Per-user wrapped session keys (E2EE) — used for vault sessions.
    #[serde(default)]
    pub participant_keys: Vec<ParticipantKeyEntry>,
    /// Raw session key bytes (base64). Sent only by older invite_link hosts;
    /// newer ones wrap the key per admitted guest through `/invitees`.
    pub session_key_bytes: Option<String>,
    /// Role filter — if non-empty, only members with one of these roles can join.
    /// Values: "owner" | "manager" | "editor" | "member". Empty = all roles.
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    /// Named teammates granted access individually (visibility "direct", or
    /// alongside a vault share). Each entry carries that user's wrapped key.
    #[serde(default)]
    pub invitees: Vec<ParticipantKeyEntry>,
    #[serde(default)]
    pub connection_object_id: Option<String>,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct ParticipantKeyEntry {
    pub user_id: Uuid,
    pub wrapped_key: String,
}

#[derive(Serialize)]
pub struct CreateSessionResponse {
    pub session_id: Uuid,
    /// Only set for invite_link sessions.
    pub invite_token: Option<String>,
}

#[derive(Serialize)]
pub struct ActiveSession {
    pub id: Uuid,
    /// `None` for an unaccepted stranger invitee — a mis-aimed invite must not
    /// leak what it was for until the recipient accepts.
    pub connection_name: Option<String>,
    pub host_user_id: Uuid,
    pub host_public_key: String,
    pub visibility: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub participant_count: i64,
    pub participants: Vec<Participant>,
    /// Team IDs (= vault IDs on the client) this session is shared with.
    /// Empty for invite_link sessions.
    pub vault_ids: Vec<Uuid>,
    /// Set when the caller reaches this session through an individual grant
    /// (#66) rather than a vault share — names who invited them.
    pub invited_by: Option<Uuid>,
    /// `invited_by`'s handle, resolved server-side from `users`. The knock UI
    /// renders this and nothing else: `list_active_sessions` deliberately
    /// redacts `participants` to empty for an unaccepted stranger.
    pub invited_by_handle: Option<String>,
    /// Everyone the host has individually invited (#66). Populated only when
    /// the caller is the host — a guest must not learn the guest list.
    pub invitee_ids: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct SessionKeyResponse {
    /// Set for vault sessions: wrapped with recipient's X25519 key.
    pub wrapped_key: Option<String>,
    /// Set only for an invite_link session whose host stored `session_key_bytes`.
    pub raw_key: Option<String>,
    pub host_public_key: String,
}

pub enum MyKey {
    Ready(SessionKeyResponse),
    /// The guest is admitted but the host has not wrapped the key for them yet.
    Pending,
}

impl IntoResponse for MyKey {
    fn into_response(self) -> axum::response::Response {
        match self {
            MyKey::Ready(key) => Json(key).into_response(),
            MyKey::Pending => (StatusCode::ACCEPTED, Json(serde_json::json!({ "pending": true }))).into_response(),
        }
    }
}

/// True when the two users are members of at least one team in common. Shares
/// `TEAMMATE_PAIR_SQL` with `search_users_inner`: `u.id` there is bound here via
/// a one-row derived table so the same predicate text serves both call shapes.
pub(crate) async fn shares_a_team(pool: &PgPool, a: Uuid, b: Uuid) -> Result<bool, StatusCode> {
    let sql = format!(
        "SELECT {pair} FROM (SELECT $1::uuid AS id) u",
        pair = crate::routes::teams::TEAMMATE_PAIR_SQL,
    );
    sqlx::query_scalar::<_, bool>(&sql)
        .bind(b)
        .bind(a)
        .fetch_one(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to check shared team membership");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GrantOutcome {
    Granted,
    /// The recipient blocked the sender or opted out. Reported as success and
    /// written as nothing: a sender must not be able to learn either fact, and a
    /// row that is never written cannot hold a guest seat.
    Suppressed,
}

/// Live block from `blocked_by` against `sender`.
async fn is_blocked(pool: &PgPool, blocked_by: Uuid, sender: Uuid) -> Result<bool, StatusCode> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM user_blocks \
          WHERE blocker_id = $1 AND blocked_id = $2 \
            AND (expires_at IS NULL OR expires_at > now()))",
    )
    .bind(blocked_by)
    .bind(sender)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to check user block");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// Whether a stranger knock may be delivered: the recipient's opt-in and the
/// absence of a live block.
///
/// Both reads always run, and the two booleans are combined only after the fact.
/// Written as `!opted_in || is_blocked(..).await?` the block query was skipped
/// for an opted-out recipient, so the three outcomes (granted / opted-out /
/// blocked) each cost a different number of round trips — measurable as latency,
/// and a sender is promised they can learn neither fact.
async fn stranger_knock_allowed(
    pool: &PgPool,
    recipient: Uuid,
    sender: Uuid,
) -> Result<bool, StatusCode> {
    let opted_in = sqlx::query_scalar::<_, bool>(
        "SELECT allow_stranger_invites FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(recipient)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to read invite preference");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .unwrap_or(false);
    let blocked = is_blocked(pool, recipient, sender).await?;
    Ok(opted_in && !blocked)
}

/// Grants one named user access to a session: the durable row, the wrapped key,
/// readmission after a removal, and the push. The single grant path — both
/// `create_session` with visibility "direct" and the invitees endpoint call it.
///
/// A teammate is granted unconditionally, as before. A stranger is granted
/// only on the recipient's terms — their opt-out, their block list, and a
/// per-sender knock budget — and a refusal on those terms is reported back as
/// `Suppressed`, identical to success, so a blocked sender can never learn it.
pub(crate) async fn grant_invitee(
    pool: &PgPool,
    notifier: &SyncNotifier,
    knocks: &crate::rate_limit::KnockRateLimiter,
    session_id: Uuid,
    host_user_id: Uuid,
    user_id: Uuid,
    wrapped_key: &str,
) -> Result<GrantOutcome, StatusCode> {
    // The guest asked to join through the link, so this is no knock: no consent
    // checks, no invitee row (that would outlive a revoked grant), no push.
    let link_guest = crate::session_grants::holds_link_grant(pool, session_id, user_id)
        .await
        .map_err(|e| {
            error!(error = %e, session_id = %session_id, "Failed to check link guest");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if link_guest {
        store_session_key(pool, session_id, user_id, wrapped_key).await?;
        notifier.session_command(session_id, SessionCommand::KeyReady { user: user_id });
        return Ok(GrantOutcome::Granted);
    }

    let is_teammate = user_id == host_user_id || shares_a_team(pool, host_user_id, user_id).await?;

    // A stranger knock is allowed, but on the recipient's terms: their opt-out,
    // their block list, and a per-sender budget. Teammates keep today's path
    // untouched, budget included.
    if !is_teammate {
        if !knocks.0.check(host_user_id).await {
            warn!(host = %host_user_id, "Knock rate limit exceeded");
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if !stranger_knock_allowed(pool, user_id, host_user_id).await? {
            info!(target: "knock", sender = %host_user_id, recipient = %user_id, outcome = "suppressed", "Stranger knock suppressed");
            // No grant row, ever — that silence is the whole point. This is the
            // one place that writes here: it exists only so the host's own
            // invitee list can't tell a block/opt-out apart from a real grant.
            sqlx::query(
                "INSERT INTO suppressed_invites (session_id, user_id, invited_by) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(session_id)
            .bind(user_id)
            .bind(host_user_id)
            .execute(pool)
            .await
            .map_err(|e| {
                error!(error = %e, session_id = %session_id, "Failed to record suppressed invite");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
            return Ok(GrantOutcome::Suppressed);
        }
        info!(target: "knock", sender = %host_user_id, recipient = %user_id, outcome = "granted", "Stranger knock");
    }

    let invitee_insert = sqlx::query(
        "INSERT INTO terminal_session_invitees (session_id, user_id, invited_by, accepted_at) \
         VALUES ($1, $2, $3, CASE WHEN $4 THEN now() ELSE NULL END) ON CONFLICT DO NOTHING",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(host_user_id)
    .bind(is_teammate)
    .execute(pool)
    .await
    .map_err(|e| {
        error!(error = %e, session_id = %session_id, "Failed to insert session invitee");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    store_session_key(pool, session_id, user_id, wrapped_key).await?;

    sqlx::query("DELETE FROM terminal_session_removed WHERE session_id = $1 AND user_id = $2")
        .bind(session_id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(|e| {
            error!(error = %e, session_id = %session_id, "Failed to readmit a removed invitee");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    notifier.session_command(session_id, SessionCommand::Readmit { user: user_id });

    // Only push on a genuinely new grant — the ON CONFLICT above means a repeat
    // invite of someone already granted must not re-knock them.
    if invitee_insert.rows_affected() > 0 {
        notifier.notify_session_shared(user_id, session_id, host_user_id);
    }
    Ok(GrantOutcome::Granted)
}

/// Refreshed rather than skipped: a recipient whose X25519 keypair changed
/// after an earlier grant can no longer open the stored wrapping.
async fn store_session_key(pool: &PgPool, session_id: Uuid, user_id: Uuid, wrapped_key: &str) -> Result<(), StatusCode> {
    sqlx::query(
        "INSERT INTO terminal_session_keys (session_id, user_id, wrapped_key) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (session_id, user_id) DO UPDATE SET wrapped_key = EXCLUDED.wrapped_key",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(wrapped_key)
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| {
        error!(error = %e, session_id = %session_id, "Failed to store invitee session key");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// Tables keyed by `(session_id, user_id)` that ride along whenever
/// `terminal_session_invitees` is cleared for a grant: the wrapped key and the
/// suppressed-knock row. Both revoke paths delete from `terminal_session_invitees`
/// with their own shape (a plain pair delete here, a set-scoped delete with a
/// teammate check in the bulk path below) but must clear these two identically —
/// drive both from this list so a future table can't drift out of one of them.
const GRANT_SIDE_TABLES: &[&str] = &["terminal_session_keys", "suppressed_invites"];

/// Deletes `table`'s row for one `(session_id, user_id)` pair.
async fn delete_grant_side_row(
    pool: &PgPool,
    table: &str,
    session_id: Uuid,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(&format!("DELETE FROM {table} WHERE session_id = $1 AND user_id = $2"))
        .bind(session_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Deletes `table`'s rows for a batch of `(session_id, user_id)` pairs in one round trip.
async fn delete_grant_side_rows(
    pool: &PgPool,
    table: &str,
    session_ids: &[Uuid],
    user_ids: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query(&format!(
        "DELETE FROM {table} t \
          USING UNNEST($1::uuid[], $2::uuid[]) AS revoked(session_id, user_id) \
          WHERE t.session_id = revoked.session_id AND t.user_id = revoked.user_id"
    ))
    .bind(session_ids)
    .bind(user_ids)
    .execute(pool)
    .await?;
    Ok(())
}

/// Undoes `grant_invitee` for every grant a `departed` user is no longer
/// qualified for after leaving a team — both grants they hold and grants they
/// issued, since the admission guard tests the inviter/invitee *pair*. Clears
/// the durable row, the wrapped key (`GET .../key` would otherwise still hand it
/// out) and the suppressed-knock row (else the seat it fakes-occupies never frees
/// up), then makes every affected live socket re-run admission so one that lost
/// access is dropped.
// Kept as its own bulk-statement shape rather than looping `revoke_one_grant`
// per pair: the filtered `NOT EXISTS` DELETE below computes the whole revoked
// set in one round trip, and a departed member can hold or have issued many
// grants — looping would turn one statement into 3N and re-derive the same
// teammate check per row.
pub(crate) async fn revoke_grants_for_departed_members(
    pool: &PgPool,
    notifier: &SyncNotifier,
    departed: &[Uuid],
) -> Result<(), sqlx::Error> {
    let revoked: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "DELETE FROM terminal_session_invitees tsi \
          WHERE (tsi.user_id = ANY($1) OR tsi.invited_by = ANY($1)) \
            AND NOT EXISTS ( \
              SELECT 1 FROM team_members a \
                JOIN team_members b ON a.team_id = b.team_id \
               WHERE a.user_id = tsi.invited_by AND b.user_id = tsi.user_id) \
          RETURNING tsi.session_id, tsi.user_id",
    )
    .bind(departed)
    .fetch_all(pool)
    .await?;

    if !revoked.is_empty() {
        let (session_ids, user_ids): (Vec<Uuid>, Vec<Uuid>) = revoked.iter().copied().unzip();
        for table in GRANT_SIDE_TABLES {
            delete_grant_side_rows(pool, table, &session_ids, &user_ids).await?;
        }
    }

    // Vault-share participants hold no grant row; leaving the team is their revoke.
    let attached: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT session_id FROM terminal_session_participants WHERE user_id = ANY($1)")
            .bind(departed)
            .fetch_all(pool)
            .await?;
    let affected: std::collections::HashSet<Uuid> =
        revoked.into_iter().map(|(session_id, _)| session_id).chain(attached).collect();
    for session_id in affected {
        notifier.session_command(session_id, SessionCommand::Recheck);
    }
    Ok(())
}

/// The single-pair form of `revoke_grants_for_departed_members`: durable row,
/// wrapped key and the suppressed-knock row, then a recheck of live sockets.
/// A stale `suppressed_invites` row occupies a guest seat that
/// `visible_sessions` reports back to the host as still-invited.
pub(crate) async fn revoke_one_grant(
    pool: &PgPool,
    notifier: &SyncNotifier,
    session_id: Uuid,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
        .bind(session_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    for table in GRANT_SIDE_TABLES {
        delete_grant_side_row(pool, table, session_id, user_id).await?;
    }
    notifier.session_command(session_id, SessionCommand::Recheck);
    Ok(())
}

pub(crate) async fn decline_invite_inner(
    pool: &PgPool,
    notifier: &SyncNotifier,
    session_id: Uuid,
    user_id: Uuid,
    permanent: bool,
) -> Result<(), StatusCode> {
    let inviter: Option<Uuid> = sqlx::query_scalar(
        "SELECT invited_by FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to read invite before decline");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .flatten();

    revoke_one_grant(pool, notifier, session_id, user_id)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to revoke declined invite");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Declining blocks by default: the abuse shape is one sender knocking
    // repeatedly at one target, and making the victim hunt for a setting after
    // each knock is the wrong default.
    if let Some(inviter) = inviter {
        let expires = if permanent {
            None
        } else {
            Some(Utc::now() + Duration::days(7))
        };
        sqlx::query(
            "INSERT INTO user_blocks (blocker_id, blocked_id, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (blocker_id, blocked_id) DO UPDATE SET expires_at = EXCLUDED.expires_at, created_at = now()",
        )
        .bind(user_id)
        .bind(inviter)
        .bind(expires)
        .execute(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to write block on decline");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }
    Ok(())
}

pub(crate) async fn uninvite_inner(
    pool: &PgPool,
    notifier: &SyncNotifier,
    session_id: Uuid,
    caller: Uuid,
    target: Uuid,
) -> Result<(), StatusCode> {
    require_active_session_host(pool, session_id, caller).await?;
    revoke_one_grant(pool, notifier, session_id, target)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to un-invite");
            StatusCode::INTERNAL_SERVER_ERROR
        })
}

/// Concurrent-session cap for a host billed on their own plan — `invite_link`
/// and `direct` sessions, which have no vault owner to bill against.
/// `None` means the tier may not host at all.
fn host_tier_session_limit(tier: &str) -> Option<i64> {
    match tier {
        "business" => Some(20),
        "teams" => Some(5),
        "pro" => Some(1),
        _ => None,
    }
}

async fn guest_cap_for(pool: &PgPool, vault_owner_id: Option<Uuid>, host_user_id: Uuid) -> usize {
    let tier = match vault_owner_id {
        Some(owner) => crate::entitlement::effective_tier_for_user(pool, owner).await,
        None => crate::entitlement::benefit_tier_for_user(pool, host_user_id).await,
    };
    match tier.as_str() {
        "business" => 50,
        "teams" => 10,
        "pro" => 1,
        _ => 0,
    }
}

/// The highest-tier owner across `vault_ids`, with that tier; it sets the session's guest cap.
async fn vault_owner(pool: &PgPool, vault_ids: &[Uuid]) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT t.owner_id, u.subscription_tier \
         FROM teams t JOIN users u ON u.id = t.owner_id \
         WHERE t.id = ANY($1) \
         ORDER BY CASE u.subscription_tier \
           WHEN 'business' THEN 0 WHEN 'teams' THEN 1 ELSE 2 END \
         LIMIT 1",
    )
    .bind(vault_ids)
    .fetch_optional(pool)
    .await
}

/// A vault session's host must hold Start terminal session in every vault it is shared into.
async fn may_host_in_vaults(pool: &PgPool, vault_ids: &[Uuid], user_id: Uuid) -> Result<bool, StatusCode> {
    for &team_id in vault_ids {
        if !crate::permissions::has_team_permission(pool, team_id, user_id, crate::permissions::PERM_START_TERMINAL_SESSION).await? {
            return Ok(false);
        }
    }
    Ok(!vault_ids.is_empty())
}

// ─── Create terminal session ──────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub async fn create_session(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(auth_claims): Extension<AuthClaims>,
    Extension(manager): Extension<TerminalManager>,
    Extension(notifier): Extension<crate::sync_notifier::SyncNotifier>,
    Extension(knocks): Extension<crate::rate_limit::KnockRateLimiter>,
    Extension(instance): Extension<std::sync::Arc<crate::instances::Instance>>,
    Json(body): Json<CreateSessionRequest>,
) -> Result<(StatusCode, Json<CreateSessionResponse>), StatusCode> {
    let visibility = body.visibility.as_deref().unwrap_or("vault").to_string();

    let mut vault_owner_id: Option<Uuid> = None;

    // For vault sessions: verify the host is a member of at least one vault
    if visibility == "vault" {
        if body.vault_ids.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let waits_for_company = !crate::team_sso::closed_teams(&pool, auth.0, &body.vault_ids).await?.is_empty();
        if waits_for_company || !may_host_in_vaults(&pool, &body.vault_ids, auth.0).await? {
            warn!(user_id = %auth.0, "Not allowed to start a terminal session in these vaults");
            return Err(StatusCode::FORBIDDEN);
        }

        let (owner_id, owner_tier) = vault_owner(&pool, &body.vault_ids)
            .await
            .ok()
            .flatten()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        vault_owner_id = Some(owner_id);

        let session_limit: i64 = match owner_tier.as_str() {
            "business" => 20,
            "teams"    => 5,
            _          => return Err(StatusCode::PAYMENT_REQUIRED),
        };

        let active_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(DISTINCT ts.id) \
             FROM terminal_sessions ts \
             JOIN terminal_session_vaults tsv ON tsv.session_id = ts.id \
             JOIN teams t ON t.id = tsv.team_id \
             WHERE t.owner_id = $1 AND ts.ended_at IS NULL",
        )
        .bind(owner_id)
        .fetch_one(&pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        if active_count >= session_limit {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    } else {
        // invite_link and direct visibility: gate on the host's own JWT tier
        if visibility == "direct" && body.invitees.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }

        let session_limit = host_tier_session_limit(auth_claims.0.tier.as_str())
            .ok_or(StatusCode::PAYMENT_REQUIRED)?;

        let active_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM terminal_sessions \
             WHERE host_user_id = $1 AND ended_at IS NULL",
        )
        .bind(auth.0)
        .fetch_one(&pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        if active_count >= session_limit {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }

    // Generate invite token for invite_link sessions
    let invite_token: Option<String> = if visibility == "invite_link" {
        Some(crate::session_grants::new_token_secret())
    } else {
        None
    };

    let host_public_key = sqlx::query_scalar::<_, String>("SELECT public_key FROM users WHERE id = $1")
        .bind(auth.0)
        .fetch_one(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to get host public key");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Insert session record and its legacy join grant together: if the grant
    // insert fails, the session row must not survive carrying a token that
    // can never resolve.
    let mut tx = pool.begin().await.map_err(|e| {
        error!(error = %e, "Failed to start session creation transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let session_id = sqlx::query_scalar::<_, Uuid>(
        r#"INSERT INTO terminal_sessions
           (host_user_id, connection_name, visibility, session_key_bytes, allowed_roles, invite_token, connection_object_id,
            owner_instance, host_public_key)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING id"#,
    )
    .bind(auth.0)
    .bind(&body.connection_name)
    .bind(&visibility)
    .bind(&body.session_key_bytes)
    .bind(&body.allowed_roles)
    .bind(&invite_token)
    .bind(&body.connection_object_id)
    .bind(instance.id())
    .bind(&host_public_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to insert terminal session");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if let Some(token) = &invite_token {
        crate::session_grants::insert_grant(
            &mut *tx, session_id, "legacy_token", token, None, auth.0, None,
        )
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to insert legacy join grant");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }

    tx.commit().await.map_err(|e| {
        error!(error = %e, "Failed to commit session creation transaction");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Insert vault associations
    for vault_id in &body.vault_ids {
        sqlx::query(
            "INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(session_id)
        .bind(vault_id)
        .execute(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, session_id = %session_id, vault_id = %vault_id, "Failed to insert session vault");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }

    // Insert wrapped keys for vault participants (E2EE)
    for entry in &body.participant_keys {
        sqlx::query(
            "INSERT INTO terminal_session_keys (session_id, user_id, wrapped_key) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(session_id)
        .bind(entry.user_id)
        .bind(&entry.wrapped_key)
        .execute(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, session_id = %session_id, "Failed to insert session key");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    }

    // In memory before anyone learns the id, so no socket can claim and rebuild it first.
    let state = SessionState::new(
        auth.0,
        visibility.clone(),
        body.vault_ids.clone(),
        body.allowed_roles.clone(),
        vault_owner_id,
        HashSet::new(),
    );
    manager.adopt(session_id, state).await;

    // Notified last: a recipient acting on the push before its wrapped key row
    // lands gets a 404 from get_my_session_key.
    if !body.vault_ids.is_empty() {
        let mut members = Vec::new();
        crate::sync_notifier::notify_team_members(&pool, &body.vault_ids, Some(auth.0), |m| members.push(m)).await;
        for recipient in members {
            if may_see_session(&pool, recipient, session_id).await {
                notifier.notify_session_shared(recipient, session_id, auth.0);
            }
        }
    }

    // Named invitees: after the in-memory session state exists and last, so a
    // recipient acting on the push never finds the session missing or gets a
    // 404 from get_my_session_key before their wrapped key row lands.
    for entry in &body.invitees {
        if let Err(e) = grant_invitee(
            &pool,
            &notifier,
            &knocks,
            session_id,
            auth.0,
            entry.user_id,
            &entry.wrapped_key,
        )
        .await
        {
            // A partially-granted session must not linger as "active": it would
            // count against the host's own concurrency limit forever, and the
            // client never learned its id to end it itself. If the UPDATE fails,
            // the owner's periodic reconcile ends the row it no longer holds.
            // Not mark_session_ended + announce: nobody was told about this
            // session yet, so there is nothing to fan out.
            manager.sessions.lock().await.remove(&session_id);
            if let Err(update_err) =
                sqlx::query("UPDATE terminal_sessions SET ended_at = now(), session_key_bytes = NULL WHERE id = $1")
                    .bind(session_id)
                    .execute(&pool)
                    .await
            {
                error!(
                    error = %update_err,
                    session_id = %session_id,
                    "Failed to end orphaned session after a failed grant; the reconcile will end it"
                );
            }
            return Err(e);
        }
    }

    info!(session_id = %session_id, visibility = %visibility, vault_count = body.vault_ids.len(), "Terminal session created");
    Ok((StatusCode::CREATED, Json(CreateSessionResponse { session_id, invite_token })))
}

// ─── List active sessions (vault sessions the user is part of) ────────────────

#[derive(sqlx::FromRow)]
struct VisibleSessionRow {
    id: Uuid,
    /// `None` for an unaccepted stranger invitee (see the CASE in `listed_sessions`).
    connection_name: Option<String>,
    host_user_id: Uuid,
    visibility: String,
    created_at: chrono::DateTime<Utc>,
    vault_ids: Vec<Uuid>,
    connection_object_id: Option<String>,
    invited_by: Option<Uuid>,
    /// `invited_by`'s handle, read from `users`.
    invited_by_handle: Option<String>,
    invitee_ids: Vec<Uuid>,
    vault_candidate_ids: Vec<Uuid>,
    host_public_key: Option<String>,
}

async fn listed_sessions(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<VisibleSessionRow>, StatusCode> {
    sqlx::query_as::<_, VisibleSessionRow>(
        r#"
        SELECT
            ts.id,
            -- An unaccepted stranger invitee must not learn what they were
            -- invited to; the host and any teammate always see the name.
            -- The teammate arm deliberately comes before the invite-status
            -- check below, so a teammate sees the name even while their own
            -- individual invite row is still unaccepted.
            CASE
              WHEN ts.host_user_id = $1 THEN ts.connection_name
              -- Teammate pair test, inlined: TEAMMATE_PAIR_SQL (teams.rs) hardcodes
              -- `$2`/`u.id`, and this query has no `u`-aliased row — see that constant's doc.
              WHEN EXISTS (SELECT 1 FROM team_members a JOIN team_members b ON a.team_id = b.team_id
                            WHERE a.user_id = $1 AND b.user_id = ts.host_user_id) THEN ts.connection_name
              WHEN EXISTS (SELECT 1 FROM terminal_session_invitees tsi2
                            WHERE tsi2.session_id = ts.id AND tsi2.user_id = $1
                              AND tsi2.accepted_at IS NULL) THEN NULL
              ELSE ts.connection_name
            END AS connection_name,
            ts.host_user_id,
            ts.visibility,
            ts.created_at,
            ts.connection_object_id,
            COALESCE(
                (SELECT array_agg(tsv.team_id) FROM terminal_session_vaults tsv WHERE tsv.session_id = ts.id),
                ARRAY[]::uuid[]
            ) AS vault_ids,
            (SELECT tsi.invited_by FROM terminal_session_invitees tsi
              WHERE tsi.session_id = ts.id AND tsi.user_id = $1) AS invited_by,
            -- The inviter's handle, for the caller's own grant only. A knock is
            -- the one surface a stranger reads before consenting, so its identity
            -- must come from `users` — same resolution the participant list uses,
            -- closing the impersonation vector a client-supplied name would open.
            (SELECT u.handle FROM terminal_session_invitees tsi
               JOIN users u ON u.id = tsi.invited_by
              WHERE tsi.session_id = ts.id AND tsi.user_id = $1) AS invited_by_handle,
            -- Suppressed knocks are unioned in here, and only here: the host must see
            -- a blocked/opted-out stranger exactly as an ordinary pending invite, or
            -- the missing id would tell them what the silent block exists to hide.
            CASE WHEN ts.host_user_id = $1 THEN
              COALESCE(
                (SELECT array_agg(uid) FROM (
                  SELECT tsi3.user_id AS uid FROM terminal_session_invitees tsi3 WHERE tsi3.session_id = ts.id
                  UNION
                  SELECT si.user_id FROM suppressed_invites si WHERE si.session_id = ts.id
                ) all_invitee_ids),
                ARRAY[]::uuid[]
              )
            ELSE ARRAY[]::uuid[] END AS invitee_ids,
            COALESCE(vc.ids, ARRAY[]::uuid[]) AS vault_candidate_ids,
            COALESCE(ts.host_public_key, (SELECT hu.public_key FROM users hu WHERE hu.id = ts.host_user_id)) AS host_public_key
        FROM terminal_sessions ts
        LEFT JOIN LATERAL (
            SELECT array_agg(tsv.team_id) AS ids
            FROM terminal_session_vaults tsv
            JOIN team_members tm ON tm.team_id = tsv.team_id AND tm.user_id = $1
            WHERE tsv.session_id = ts.id
              AND (
                array_length(ts.allowed_roles, 1) IS NULL
                OR cardinality(ts.allowed_roles) = 0
                OR EXISTS (
                  SELECT 1
                  FROM team_member_roles tmr
                  JOIN team_roles tr ON tr.id = tmr.role_id
                  WHERE tmr.team_id = tsv.team_id
                    AND tmr.user_id = $1
                    AND tr.name = ANY(ts.allowed_roles)
                )
              )
        ) vc ON TRUE
        WHERE ts.ended_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM terminal_session_removed r WHERE r.session_id = ts.id AND r.user_id = $1)
          AND (
            (ts.host_user_id = $1 AND ts.visibility IN ('vault', 'direct'))
            OR EXISTS (SELECT 1 FROM terminal_session_invitees tsi
                        WHERE tsi.session_id = ts.id AND tsi.user_id = $1)
            OR (ts.visibility = 'vault' AND vc.ids IS NOT NULL)
          )
        ORDER BY ts.created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list active sessions");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// Sessions `user_id` may see: their own, ones they hold an individual grant
/// (#66) on, and vault sessions shared with a team they belong to (respecting
/// the role filter if set). Invite-link sessions are reachable only via the
/// link, never listed here.
async fn visible_sessions(pool: &PgPool, user_id: Uuid) -> Result<Vec<VisibleSessionRow>, StatusCode> {
    let rows = listed_sessions(pool, user_id).await?;
    let mut authz = AuthzCache::new();
    let candidates: Vec<Uuid> = rows.iter().flat_map(|row| row.vault_candidate_ids.iter().copied()).collect();
    let closed = crate::team_sso::closed_teams(pool, user_id, &candidates).await?;
    let mut may_view: std::collections::HashMap<Uuid, bool> = closed.into_iter().map(|team_id| (team_id, false)).collect();
    let mut kept = Vec::with_capacity(rows.len());
    for row in rows {
        if row.host_user_id != user_id && row.invited_by.is_none() {
            let mut granted = false;
            for &team_id in &row.vault_candidate_ids {
                let ok = match may_view.get(&team_id) {
                    Some(&ok) => ok,
                    None => {
                        let ok = crate::permissions::has_team_permission(
                            pool,
                            team_id,
                            user_id,
                            crate::permissions::PERM_VIEW_TERMINAL_SESSIONS,
                        )
                        .await?;
                        may_view.insert(team_id, ok);
                        ok
                    }
                };
                if ok {
                    granted = true;
                    break;
                }
            }
            if !granted {
                continue;
            }
        }
        let object_id = row.connection_object_id.as_deref();
        if !host_hidden_from(pool, user_id, row.id, row.host_user_id, row.invited_by.is_some(), object_id, &mut authz).await? {
            kept.push(row);
        }
    }
    Ok(kept)
}

/// Whether the session list would show `session_id` to `user_id`.
async fn may_see_session(pool: &PgPool, user_id: Uuid, session_id: Uuid) -> bool {
    visible_sessions(pool, user_id).await.is_ok_and(|rows| rows.iter().any(|r| r.id == session_id))
}

type AuthzCache = std::collections::HashMap<Uuid, Option<crate::object_authz::ObjectAuthz>>;

/// A teammate who is neither host nor invitee needs `View` on the session's host in one of its vaults.
async fn host_hidden_from(
    pool: &PgPool,
    user_id: Uuid,
    session_id: Uuid,
    host_user_id: Uuid,
    invited: bool,
    connection_object_id: Option<&str>,
    authz: &mut AuthzCache,
) -> Result<bool, StatusCode> {
    if host_user_id == user_id || invited {
        return Ok(false);
    }
    object_hidden_from(pool, user_id, session_id, connection_object_id, authz).await
}

/// Every vault the session is shared into waits for this member's company sign-in.
async fn vaults_closed_to(pool: &PgPool, session_id: Uuid, user_id: Uuid) -> Result<bool, StatusCode> {
    let vaults: Vec<Uuid> = sqlx::query_scalar("SELECT team_id FROM terminal_session_vaults WHERE session_id = $1")
        .bind(session_id)
        .fetch_all(pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to list a session's vaults");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(!vaults.is_empty() && crate::team_sso::closed_teams(pool, user_id, &vaults).await?.len() == vaults.len())
}

/// Without `View` on the shared host in any of the session's vaults.
async fn object_hidden_from(
    pool: &PgPool,
    user_id: Uuid,
    session_id: Uuid,
    connection_object_id: Option<&str>,
    authz: &mut AuthzCache,
) -> Result<bool, StatusCode> {
    let Some(object_id) = connection_object_id else {
        return Ok(false);
    };
    let owners: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT tvo.team_id, tvo.rule_set_id FROM team_vault_objects tvo \
           JOIN terminal_session_vaults tsv ON tsv.team_id = tvo.team_id \
          WHERE tsv.session_id = $1 AND tvo.object_id = $2",
    )
    .bind(session_id)
    .bind(object_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to resolve shared host visibility");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    if owners.is_empty() {
        return Ok(false);
    }
    for (team_id, set) in owners {
        let entry = match authz.entry(team_id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(crate::object_authz::ObjectAuthz::load(pool, team_id, user_id).await?)
            }
        };
        if entry.as_ref().is_some_and(|a| a.can(set, crate::permissions::PERM_VIEW)) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub async fn list_active_sessions(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
) -> Result<Json<Vec<ActiveSession>>, StatusCode> {
    let rows = visible_sessions(&pool, auth.0).await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let attached: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT p.session_id, p.user_id, u.handle FROM terminal_session_participants p \
           JOIN users u ON u.id = p.user_id \
          WHERE p.session_id = ANY($1) ORDER BY p.joined_at",
    )
    .bind(&ids)
    .fetch_all(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to list session participants");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let mut by_session: std::collections::HashMap<Uuid, Vec<Participant>> = Default::default();
    for (session_id, user_id, handle) in attached {
        by_session.entry(session_id).or_default().push(Participant::new(user_id, handle));
    }

    let result = rows
        .into_iter()
        .map(|row| {
            // A redacted `connection_name` marks an unaccepted stranger, and the
            // rest of this row is just as identifying: participant display names
            // and a headcount say who is already in the room. D7 promises such a
            // recipient learns a handle and nothing else. `host_public_key` stays
            // — it is inert and plausibly needed before joining.
            let participants = if row.connection_name.is_none() {
                Vec::new()
            } else {
                by_session.remove(&row.id).unwrap_or_default()
            };
            ActiveSession {
                id: row.id,
                connection_name: row.connection_name,
                host_user_id: row.host_user_id,
                host_public_key: row.host_public_key.unwrap_or_default(),
                visibility: row.visibility,
                created_at: row.created_at,
                participant_count: participants.len() as i64,
                participants,
                vault_ids: row.vault_ids,
                invited_by: row.invited_by,
                invited_by_handle: row.invited_by_handle,
                invitee_ids: row.invitee_ids,
            }
        })
        .collect();

    Ok(Json(result))
}

// ─── Get my session key ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct GetKeyQuery {
    pub invite_token: Option<String>,
}

pub async fn get_my_session_key(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Path(session_id): Path<Uuid>,
    Query(query): Query<GetKeyQuery>,
) -> Result<MyKey, StatusCode> {
    // First try a wrapped key entry (vault sessions with per-user E2EE wrapping)
    let wrapped = sqlx::query_as::<_, (String, String, Uuid, Option<String>, bool)>(
        r#"
        SELECT tsk.wrapped_key, u.public_key, ts.host_user_id, ts.connection_object_id,
               EXISTS (SELECT 1 FROM terminal_session_invitees tsi WHERE tsi.session_id = ts.id AND tsi.user_id = $2)
        FROM terminal_session_keys tsk
        JOIN terminal_sessions ts ON ts.id = tsk.session_id
        JOIN users u ON u.id = ts.host_user_id
        WHERE tsk.session_id = $1 AND tsk.user_id = $2
          AND ts.ended_at IS NULL
        "#,
    )
    .bind(session_id)
    .bind(auth.0)
    .fetch_optional(&pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to get wrapped session key");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if let Some((wrapped_key, host_public_key, host_user_id, connection_object_id, invited)) = wrapped {
        let object_id = connection_object_id.as_deref();
        let as_member = host_user_id != auth.0 && !invited;
        if as_member && vaults_closed_to(&pool, session_id, auth.0).await?
            || host_hidden_from(&pool, auth.0, session_id, host_user_id, invited, object_id, &mut AuthzCache::new()).await?
        {
            return Err(StatusCode::NOT_FOUND);
        }
        return Ok(MyKey::Ready(SessionKeyResponse {
            wrapped_key: Some(wrapped_key),
            raw_key: None,
            host_public_key,
        }));
    }

    // Invite link session: session must exist first (404), then the token
    // must resolve to a live grant (403) — preserves the pre-grant status
    // code contract for unknown/ended sessions vs. a bad credential.
    if let Some(token) = &query.invite_token {
        let row = sqlx::query_as::<_, (Option<String>, String)>(
            r#"
            SELECT ts.session_key_bytes, u.public_key
            FROM terminal_sessions ts
            JOIN users u ON u.id = ts.host_user_id
            WHERE ts.id = $1 AND ts.visibility = 'invite_link' AND ts.ended_at IS NULL
            "#,
        )
        .bind(session_id)
        .fetch_optional(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to get invite_link session key");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::NOT_FOUND)?;

        if !crate::session_grants::resolve_join_grant(&pool, session_id, token).await {
            return Err(StatusCode::FORBIDDEN);
        }

        let (session_key_bytes, host_public_key) = row;
        return Ok(match session_key_bytes {
            Some(raw_key) => MyKey::Ready(SessionKeyResponse {
                wrapped_key: None,
                raw_key: Some(raw_key),
                host_public_key,
            }),
            None => MyKey::Pending,
        });
    }

    Err(StatusCode::NOT_FOUND)
}

/// Confirms `caller` is the host of a still-active session, or fails with the
/// status the caller should return: `NOT_FOUND` if the session doesn't exist
/// or has already ended, `FORBIDDEN` if `caller` isn't its host. Shared by
/// `end_session` and `invite_to_session` — both gate on exactly this check.
pub(crate) async fn require_active_session_host(
    pool: &PgPool,
    session_id: Uuid,
    caller: Uuid,
) -> Result<(), StatusCode> {
    let host_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT host_user_id FROM terminal_sessions WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        error!(error = %e, "Failed to get session host");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    if host_id != caller {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(())
}

// ─── End session ─────────────────────────────────────────────────────────────

/// Everyone who should be told this session ended: team members of its vaults
/// plus individually invited users, minus the host.
async fn session_end_recipients(
    pool: &PgPool,
    session_id: Uuid,
    host_user_id: Uuid,
) -> Result<Vec<Uuid>, StatusCode> {
    let team_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT team_id FROM terminal_session_vaults WHERE session_id = $1")
            .bind(session_id)
            .fetch_all(pool)
            .await
            .map_err(|e| {
                error!(error = %e, "Failed to load session vault teams");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

    let mut recipients = std::collections::HashSet::new();
    crate::sync_notifier::notify_team_members(pool, &team_ids, Some(host_user_id), |member_id| {
        recipients.insert(member_id);
    })
    .await;

    let invitee_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM terminal_session_invitees WHERE session_id = $1")
            .bind(session_id)
            .fetch_all(pool)
            .await
            .map_err(|e| {
                error!(error = %e, "Failed to load session invitees");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    recipients.extend(invitee_ids);
    recipients.remove(&host_user_id);

    Ok(recipients.into_iter().collect())
}

/// Fan `session_ended` out to `session_end_recipients`. Callers with no
/// `Result` channel of their own (host disconnect, not `end_session`'s HTTP
/// response) can call this and just move on; the load failure is logged by
/// `session_end_recipients` itself.
async fn fan_out_session_ended(
    pool: &PgPool,
    notifier: &crate::sync_notifier::SyncNotifier,
    session_id: Uuid,
    host_user_id: Uuid,
) {
    let Ok(recipients) = session_end_recipients(pool, session_id, host_user_id).await else {
        return;
    };

    // Recipients must be loaded above, before these deletes: they clear the very
    // rows `session_end_recipients` reads invitees from, so deleting first
    // would fan the "session ended" push out to nobody.
    //
    // Every one of these holds per-user session state whose `ON DELETE CASCADE`
    // a soft end (`ended_at = now()`) never fires, so each must be cleared
    // explicitly. The side tables come from `GRANT_SIDE_TABLES` rather than a
    // second hardcoded list — that is the whole point of the constant, and a
    // stale `suppressed_invites` row is exactly the social-graph record D9
    // refused to create.
    for table in ["terminal_session_invitees", "terminal_session_link_guests", "terminal_session_participants"]
        .iter()
        .chain(GRANT_SIDE_TABLES)
    {
        if let Err(e) = sqlx::query(&format!("DELETE FROM {table} WHERE session_id = $1"))
            .bind(session_id)
            .execute(pool)
            .await
        {
            error!(error = %e, session_id = %session_id, table, "Failed to clear session grant rows");
        }
    }

    for recipient in recipients {
        notifier.notify_session_ended(recipient, session_id);
    }
}

pub async fn end_session(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(session_id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    require_active_session_host(&pool, session_id, auth.0).await?;
    end_active_session(&pool, &notifier, session_id, auth.0).await?;
    info!(session_id = %session_id, "Terminal session ended");
    Ok(StatusCode::NO_CONTENT)
}

/// Marks a running session ended and drops a public session's key bytes.
/// Returns false when it had already ended, so two enders racing (host
/// disconnect against an explicit end) announce it once.
async fn mark_session_ended(pool: &PgPool, session_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE terminal_sessions SET ended_at = now(), session_key_bytes = NULL \
         WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(session_id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Has the owner drop the session's live state (attached sockets get
/// `session_ended`) and tells everyone who could see it.
async fn announce_session_ended(pool: &PgPool, notifier: &SyncNotifier, session_id: Uuid, host_user_id: Uuid) {
    notifier.session_command(session_id, SessionCommand::End);
    fan_out_session_ended(pool, notifier, session_id, host_user_id).await;
}

/// Ends a running session; the caller checks who may. The host's end and the
/// admin API go through here. Returns false when the session had already ended.
pub(crate) async fn end_active_session(
    pool: &PgPool,
    notifier: &SyncNotifier,
    session_id: Uuid,
    host_user_id: Uuid,
) -> Result<bool, StatusCode> {
    let ended = mark_session_ended(pool, session_id).await.map_err(|e| {
        error!(error = %e, "Failed to end session in DB");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    if ended {
        announce_session_ended(pool, notifier, session_id, host_user_id).await;
    }
    Ok(ended)
}

// ─── Invite a teammate directly ────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct InviteToSessionRequest {
    pub user_id: Uuid,
    pub wrapped_key: String,
}

pub async fn invite_to_session(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Extension(knocks): Extension<crate::rate_limit::KnockRateLimiter>,
    Path(session_id): Path<Uuid>,
    Json(body): Json<InviteToSessionRequest>,
) -> Result<StatusCode, StatusCode> {
    require_active_session_host(&pool, session_id, auth.0).await?;

    // Granted or Suppressed both return 204: the sender must not be able to
    // tell a block/opt-out apart from an ordinary successful invite.
    grant_invitee(
        &pool,
        &notifier,
        &knocks,
        session_id,
        auth.0,
        body.user_id,
        &body.wrapped_key,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DeclineQuery {
    /// "permanent" writes a never-expiring block; anything else (including
    /// absent) blocks for 7 days — decline blocks by default, silently.
    pub block: Option<String>,
}

/// The invitee's own path — must be registered before `/invitees/:user_id`
/// so the literal "me" wins the match instead of failing to parse as a UUID.
pub async fn decline_invite(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path(session_id): Path<Uuid>,
    Query(query): Query<DeclineQuery>,
) -> Result<StatusCode, StatusCode> {
    let permanent = query.block.as_deref() == Some("permanent");
    decline_invite_inner(&pool, &notifier, session_id, auth.0, permanent).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The host withdrawing their own invite — not a block, so it must never
/// touch `user_blocks`.
pub async fn uninvite(
    State(pool): State<PgPool>,
    Extension(auth): Extension<AuthUser>,
    Extension(notifier): Extension<SyncNotifier>,
    Path((session_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    uninvite_inner(&pool, &notifier, session_id, auth.0, user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ─── WebSocket handler ────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct WsQuery {
    pub token: String,
    /// Accepted and discarded. Pre-0.26 clients still append
    /// `&display_name=<email>`; a struct without the field would make serde
    /// reject their upgrade. Never read this. Delete it in 0.27.
    #[allow(dead_code)]
    pub display_name: Option<String>,
    /// Required when joining invite_link sessions
    pub invite_token: Option<String>,
    /// `1` from apps that reconnect after a restart instead of ending the session.
    pub resume: Option<String>,
}

/// Resolves the name shown on participant lists. Reads `users.handle` by the
/// authenticated user id, so the value cannot be influenced by the caller.
/// Falls back to the user id — matching the previous behaviour for a caller
/// that sent nothing — rather than refusing an upgrade over a missing row.
pub(crate) async fn resolve_participant_handle(pool: &PgPool, user_id: Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT handle FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| user_id.to_string())
}

pub(crate) async fn ws_handler(
    ws: WebSocketUpgrade,
    Path(session_id): Path<Uuid>,
    Query(query): Query<WsQuery>,
    Extension(owner): Extension<SessionOwner>,
) -> impl IntoResponse {
    let pool = &owner.pool;
    let (user_id, login_session) = match crate::auth::authenticate(pool, &query.token).await {
        Ok(claims) => (claims.sub, claims.sid),
        Err(status) => {
            warn!(session_id = %session_id, %status, "WS upgrade rejected: invalid token");
            return status.into_response();
        }
    };

    let who = SocketIdentity {
        session_id,
        user_id,
        handle: resolve_participant_handle(pool, user_id).await,
        login_session,
        invite_token: query.invite_token,
        resume: query.resume.as_deref() == Some("1"),
    };
    upgrade(ws, who, owner, Arrival::Direct)
}

/// The owner's end of a relay: the edge already authenticated the client and signed who it is.
pub(crate) async fn attach_handler(
    ws: WebSocketUpgrade,
    Path(session_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Extension(owner): Extension<SessionOwner>,
) -> axum::response::Response {
    let identity = headers.get(crate::terminal_relay::RELAY_HEADER).and_then(|v| v.to_str().ok());
    let Some(who) = identity.and_then(|token| crate::terminal_relay::verify(token, session_id, Utc::now().timestamp())) else {
        warn!(session_id = %session_id, "Relay attach refused: missing or invalid identity");
        return StatusCode::UNAUTHORIZED.into_response();
    };
    upgrade(ws, who, owner, Arrival::Relayed)
}

fn upgrade(ws: WebSocketUpgrade, who: SocketIdentity, owner: SessionOwner, arrival: Arrival) -> axum::response::Response {
    let drain = owner.drain.clone();
    ws.read_buffer_size(READ_BUFFER_BYTES).on_upgrade(move |socket| drain.track(handle_socket(socket, who, owner, arrival)))
}

pub(crate) fn ws_routes(owner: SessionOwner) -> Router<PgPool> {
    Router::new().route("/v1/terminal-sessions/{id}/ws", get(ws_handler)).layer(Extension(owner))
}

pub(crate) fn internal_routes(owner: SessionOwner) -> Router<PgPool> {
    Router::new().route("/internal/terminal/{id}/attach", get(attach_handler)).layer(Extension(owner))
}

// Token claims carry `is_banned` from issue time, so a ban needs this read.
async fn account_in_good_standing(pool: &PgPool, user_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND NOT is_banned AND deleted_at IS NULL)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn is_authorized_participant(
    pool: &PgPool,
    session_id: Uuid,
    user_id: Uuid,
    host_user_id: Uuid,
    visibility: &str,
    vault_ids: &[Uuid],
    allowed_roles: &[String],
    presented_token: Option<&str>,
) -> bool {
    if !account_in_good_standing(pool, user_id).await {
        return false;
    }
    if user_id == host_user_id {
        return visibility != "vault"
            || (may_host_in_vaults(pool, vault_ids, user_id).await.unwrap_or(false)
                && sees_session_host(pool, session_id, user_id).await);
    }
    if holds_row(pool, "terminal_session_invitees", session_id, user_id).await.unwrap_or(false) {
        return true;
    }
    if visibility == "invite_link" {
        let Some(presented) = presented_token else {
            return false;
        };
        return crate::session_grants::resolve_join_grant(pool, session_id, presented).await;
    }
    // Vault session: user must be a member of one of the session's vaults,
    // satisfy the role filter (if any), and have JOIN_TERMINAL_SESSION permission.
    if vault_ids.is_empty() {
        return false;
    }
    let is_member = if allowed_roles.is_empty() {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = ANY($1) AND user_id = $2)",
        )
        .bind(vault_ids)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap_or(false)
    } else {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(\
              SELECT 1 FROM team_members tm \
              JOIN team_member_roles tmr ON tmr.team_id = tm.team_id AND tmr.user_id = tm.user_id \
              JOIN team_roles tr ON tr.id = tmr.role_id \
              WHERE tm.team_id = ANY($1) AND tm.user_id = $2 AND tr.name = ANY($3)\
            )",
        )
        .bind(vault_ids)
        .bind(user_id)
        .bind(allowed_roles)
        .fetch_one(pool)
        .await
        .unwrap_or(false)
    };
    if !is_member
        || !crate::permissions::has_any_team_permission(
            pool,
            vault_ids,
            user_id,
            crate::permissions::PERM_JOIN_TERMINAL_SESSION,
        )
        .await
        .unwrap_or(false)
    {
        return false;
    }
    sees_session_host(pool, session_id, user_id).await
}

async fn holds_row(pool: &PgPool, table: &str, session_id: Uuid, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE session_id = $1 AND user_id = $2)"))
        .bind(session_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
}

async fn sees_session_host(pool: &PgPool, session_id: Uuid, user_id: Uuid) -> bool {
    let Ok(object_id) = sqlx::query_scalar::<_, Option<String>>(
        "SELECT connection_object_id FROM terminal_sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    else {
        return false;
    };
    object_hidden_from(pool, user_id, session_id, object_id.as_deref(), &mut AuthzCache::new()).await == Ok(false)
}

/// Stamps first admission. `accepted_at IS NULL` in the predicate makes a
/// re-join idempotent — the timestamp is "when they first said yes", and the
/// redaction above reads it.
pub(crate) async fn stamp_acceptance(pool: &PgPool, session_id: Uuid, user_id: Uuid) {
    if let Err(e) = sqlx::query(
        "UPDATE terminal_session_invitees SET accepted_at = now() \
          WHERE session_id = $1 AND user_id = $2 AND accepted_at IS NULL",
    )
    .bind(session_id)
    .bind(user_id)
    .execute(pool)
    .await
    {
        warn!(error = %e, session_id = %session_id, "Failed to stamp invitee acceptance");
    }
}

struct Admission {
    authorized: bool,
    removed: bool,
    host_user_id: Uuid,
    vault_owner_id: Option<Uuid>,
}

/// `None` when the session is no longer live. Only `joining` asks for a fresh company sign-in: running out of it
/// must not throw anyone out mid-work, and a host passed that check when the session started.
async fn check_admission(
    pool: &PgPool,
    manager: &TerminalManager,
    session_id: Uuid,
    user_id: Uuid,
    invite_token: Option<&str>,
    joining: bool,
) -> Option<Admission> {
    let (mut vault_ids, visibility, allowed_roles, host_user_id, vault_owner_id, cached_removal) = {
        let sessions = manager.sessions.lock().await;
        let s = sessions.get(&session_id)?;
        (
            s.vault_ids.clone(),
            s.visibility.clone(),
            s.allowed_roles.clone(),
            s.host_user_id,
            s.vault_owner_id,
            s.removed.contains(&user_id),
        )
    };
    let stored_removal = holds_row(pool, "terminal_session_removed", session_id, user_id).await;
    let removed = cached_removal || matches!(stored_removal, Ok(true));
    if joining && user_id != host_user_id {
        match crate::team_sso::closed_teams(pool, user_id, &vault_ids).await {
            Ok(closed) => vault_ids.retain(|id| !closed.contains(id)),
            Err(_) => vault_ids.clear(),
        }
    }
    let authorized = !removed && stored_removal.is_ok() && is_authorized_participant(
        pool,
        session_id,
        user_id,
        host_user_id,
        &visibility,
        &vault_ids,
        &allowed_roles,
        invite_token,
    )
    .await;
    Some(Admission { authorized, removed, host_user_id, vault_owner_id })
}

const ACCESS_REVOKED_FRAME: &str = r#"{"type":"session_ended","reason":"access_revoked"}"#;
const REMOVED_FRAME: &str = r#"{"type":"session_ended","reason":"removed"}"#;
const SERVER_RESTART_FRAME: &str = r#"{"type":"session_ended","reason":"server_restart"}"#;

const HOST_AWAY_FRAME: &str = r#"{"type":"host_away"}"#;
const HOST_BACK_FRAME: &str = r#"{"type":"host_back"}"#;
const SNAPSHOT_REQUEST_FRAME: &str = r#"{"type":"snapshot_request"}"#;
const PING_EVERY: std::time::Duration = std::time::Duration::from_secs(20);
// The relay answers the owner's pings itself, so only frames from the client prove it is alive.
pub(crate) const SILENCE_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
/// Held by every open socket. The default of 128 KiB is meant for bulk traffic, not for keystrokes.
pub(crate) const READ_BUFFER_BYTES: usize = 8 * 1024;
const CLOSE_GONE: u16 = 4404;
const CLOSE_REFUSED: u16 = 4403;

pub(crate) async fn end_socket<S: futures_util::Sink<Message> + Unpin>(sender: &mut S, frame: Option<&str>, close_code: Option<u16>) {
    if let Some(frame) = frame {
        let _ = sender.send(Message::Text(frame.into())).await;
    }
    let close = close_code.map(|code| axum::extract::ws::CloseFrame { code, reason: "".into() });
    let _ = sender.send(Message::Close(close)).await;
}

/// What a draining server sends: apps that resume only need the close, older ones are told the session ended.
pub(crate) async fn bid_restart<S: futures_util::Sink<Message> + Unpin>(sender: &mut S, resume: bool) {
    end_socket(sender, (!resume).then_some(SERVER_RESTART_FRAME), Some(axum::extract::ws::close_code::RESTART)).await;
}

#[derive(Clone)]
pub(crate) struct SessionOwner {
    pub pool: PgPool,
    pub manager: TerminalManager,
    pub notifier: SyncNotifier,
    pub drain: Drain,
    pub instance: Arc<Instance>,
}

impl SessionOwner {
    fn draining(&self) -> bool {
        self.instance.is_draining() || self.drain.is_stopping()
    }

    #[cfg(test)]
    pub(crate) fn for_test(pool: &PgPool, manager: &TerminalManager, notifier: &SyncNotifier) -> Self {
        Self {
            pool: pool.clone(),
            manager: manager.clone(),
            notifier: notifier.clone(),
            drain: Drain::new(),
            instance: Instance::renewed(None),
        }
    }
}

enum Claim {
    Held,
    Retry,
    Gone,
    Elsewhere { owner: Uuid, internal_url: String },
}

/// Takes over a live session no live instance holds and rebuilds its state.
async fn claim_session(owner: &SessionOwner, session_id: Uuid) -> Result<Claim, sqlx::Error> {
    let manager = &owner.manager;
    if manager.sessions.lock().await.contains_key(&session_id) {
        return Ok(Claim::Held);
    }
    if owner.draining() {
        return Ok(Claim::Retry);
    }
    let claiming = manager.claims.lock().await;
    if manager.sessions.lock().await.contains_key(&session_id) {
        return Ok(Claim::Held);
    }
    let me = owner.instance.id();
    let claimed: Option<(Uuid, String, Vec<String>, f64)> = sqlx::query_as(&format!(
        "UPDATE terminal_sessions ts SET owner_instance = $2, host_gone_at = COALESCE(ts.host_gone_at, now()) \
         WHERE ts.id = $1 AND ts.ended_at IS NULL \
           AND (ts.owner_instance IS NULL OR ts.owner_instance = $2 OR NOT {}) \
         RETURNING ts.host_user_id, ts.visibility, ts.allowed_roles, \
           EXTRACT(EPOCH FROM ts.host_gone_at + make_interval(secs => $3) - now())::float8",
        crate::instances::holds_fresh_lease("ts.owner_instance")
    ))
    .bind(session_id)
    .bind(me)
    .bind(manager.host_grace.as_secs_f64())
    .fetch_optional(&owner.pool)
    .await?;
    let Some((host, visibility, allowed_roles, grace_left)) = claimed else {
        return unclaimable(&owner.pool, session_id).await;
    };

    let state = match rebuild_state(&owner.pool, session_id, me, host, visibility, allowed_roles).await {
        Ok(state) => state,
        Err(e) => {
            release_session(owner, session_id).await;
            return Err(e);
        }
    };
    let away = Uuid::new_v4();
    let rebuilt = SessionState { host_away: Some(HostAway { id: away, announced: false }), needs_snapshot: true, ..state };
    let adopted = manager.adopt(session_id, rebuilt).await;
    drop(claiming);
    if !adopted {
        return Ok(Claim::Held);
    }
    if !still_ours(owner, session_id).await {
        return Ok(Claim::Gone);
    }
    spawn_host_grace(owner, session_id, away, std::time::Duration::from_secs_f64(grace_left.max(0.0)));
    info!(session_id = %session_id, "Session claimed from a server that is gone");
    Ok(Claim::Held)
}

/// A draining owner still holds the session, but its sockets are about to move: the app should retry.
async fn unclaimable(pool: &PgPool, session_id: Uuid) -> Result<Claim, sqlx::Error> {
    let owner: Option<(Uuid, bool, String)> = sqlx::query_as(
        "SELECT i.id, i.draining, i.internal_url FROM terminal_sessions ts JOIN server_instances i ON i.id = ts.owner_instance \
         WHERE ts.id = $1 AND ts.ended_at IS NULL AND i.lease_until >= now()",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await?;
    Ok(match owner {
        Some((_, true, _)) => Claim::Retry,
        Some((owner, false, internal_url)) => Claim::Elsewhere { owner, internal_url },
        None => Claim::Gone,
    })
}

/// Ends the state a claim built if an end or another claim took the row meanwhile.
async fn still_ours(owner: &SessionOwner, session_id: Uuid) -> bool {
    let ours = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM terminal_sessions WHERE id = $1 AND ended_at IS NULL AND owner_instance = $2)",
    )
    .bind(session_id)
    .bind(owner.instance.id())
    .fetch_one(&owner.pool)
    .await;
    if let Ok(false) = ours {
        owner.manager.apply(session_id, SessionCommand::End).await;
        return false;
    }
    true
}

async fn rebuild_state(
    pool: &PgPool,
    session_id: Uuid,
    me: Uuid,
    host: Uuid,
    visibility: String,
    allowed_roles: Vec<String>,
) -> Result<SessionState, sqlx::Error> {
    let vault_ids: Vec<Uuid> = sqlx::query_scalar("SELECT team_id FROM terminal_session_vaults WHERE session_id = $1")
        .bind(session_id)
        .fetch_all(pool)
        .await?;
    let removed: HashSet<Uuid> = sqlx::query_scalar("SELECT user_id FROM terminal_session_removed WHERE session_id = $1")
        .bind(session_id)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect();
    let vault_owner_id = match visibility.as_str() {
        "vault" => vault_owner(pool, &vault_ids).await?.map(|(id, _)| id),
        _ => None,
    };
    sqlx::query("DELETE FROM terminal_session_participants WHERE session_id = $1 AND instance_id <> $2")
        .bind(session_id)
        .bind(me)
        .execute(pool)
        .await?;
    Ok(SessionState::new(host, visibility, vault_ids, allowed_roles, vault_owner_id, removed))
}

/// Hands the session to whichever instance its next socket reaches; the grace clock keeps running.
async fn release_session(owner: &SessionOwner, session_id: Uuid) {
    if let Err(e) = sqlx::query(
        "UPDATE terminal_sessions SET owner_instance = NULL, host_gone_at = COALESCE(host_gone_at, now()) \
         WHERE id = $1 AND owner_instance = $2",
    )
    .bind(session_id)
    .bind(owner.instance.id())
    .execute(&owner.pool)
    .await
    {
        error!(error = %e, session_id = %session_id, "Failed to release a session; it becomes claimable once this server's lease expires");
    } else {
        info!(session_id = %session_id, "Session released for the next server");
    }
    owner.manager.sessions.lock().await.remove(&session_id);
}

/// Writes whether the host is away as memory has it at the time of the write, one write per session at a time.
async fn sync_host_gone(owner: &SessionOwner, session_id: Uuid) {
    let writes = owner.manager.sessions.lock().await.get(&session_id).map(|s| s.host_gone_writes.clone());
    let Some(writes) = writes else { return };
    let _writing = writes.lock().await;
    let away = owner.manager.sessions.lock().await.get(&session_id).map(|s| s.host_away.is_some());
    let Some(away) = away else { return };
    if let Err(e) = sqlx::query(
        "UPDATE terminal_sessions SET host_gone_at = CASE WHEN $3 THEN COALESCE(host_gone_at, now()) END \
         WHERE id = $1 AND owner_instance = $2",
    )
    .bind(session_id)
    .bind(owner.instance.id())
    .bind(away)
    .execute(&owner.pool)
    .await
    {
        warn!(error = %e, session_id = %session_id, away, "Failed to record whether the session host is away");
    }
}

/// Ends the session unless its host returns within the grace; on drain, releases it instead.
fn spawn_host_grace(owner: &SessionOwner, session_id: Uuid, away: Uuid, after: std::time::Duration) {
    let owner = owner.clone();
    let stopping = owner.drain.stopping();
    let drain = owner.drain.clone();
    tokio::spawn(drain.track(async move {
        let draining = tokio::select! {
            () = tokio::time::sleep(after) => false,
            () = stopping => true,
        };
        let waiting = owner.manager.sessions.lock().await.get(&session_id).and_then(|s| {
            s.host_away.as_ref().is_some_and(|a| a.id == away).then_some(s.host_user_id)
        });
        let Some(host) = waiting else { return };
        if draining {
            release_session(&owner, session_id).await;
        } else {
            info!(session_id = %session_id, "Session ended: host did not return");
            end_hosted_session(&owner, session_id, host).await;
        }
    }));
}

/// Unlike an explicit end, a failed UPDATE is logged and the live state still goes.
async fn end_hosted_session(owner: &SessionOwner, session_id: Uuid, host: Uuid) {
    let marked = mark_session_ended(&owner.pool, session_id).await;
    if let Err(e) = &marked {
        error!(error = %e, session_id = %session_id, "Failed to mark session ended on host disconnect");
    }
    owner.manager.apply(session_id, SessionCommand::End).await;
    if !matches!(marked, Ok(false)) {
        announce_session_ended(&owner.pool, &owner.notifier, session_id, host).await;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Arrival {
    Direct,
    Relayed,
}

async fn handle_socket(mut socket: WebSocket, who: SocketIdentity, owner: SessionOwner, arrival: Arrival) {
    let (session_id, user_id) = (who.session_id, who.user_id);
    let refused = match claim_session(&owner, session_id).await {
        Ok(Claim::Held) => None,
        Ok(Claim::Elsewhere { owner: held_by, internal_url }) if arrival == Arrival::Direct => {
            if internal_url != owner.instance.internal_url() {
                return crate::terminal_relay::relay(socket, who, &internal_url, held_by, &owner.drain).await;
            }
            warn!(session_id = %session_id, instance = %owner.instance.id(), owner = %held_by, %internal_url,
                "Session owner has this server's internal address; not relaying to itself");
            Some(axum::extract::ws::close_code::RESTART)
        }
        // A relayed socket never relays onward: the app retries through the load balancer.
        Ok(Claim::Retry | Claim::Elsewhere { .. }) => Some(axum::extract::ws::close_code::RESTART),
        Ok(Claim::Gone) => Some(CLOSE_GONE),
        Err(e) => {
            error!(error = %e, session_id = %session_id, "Failed to claim a session");
            Some(axum::extract::ws::close_code::ERROR)
        }
    };
    if let Some(code) = refused {
        warn!(session_id = %session_id, user_id = %user_id, code, "WS: session not served here");
        end_socket(&mut socket, None, Some(code)).await;
        return;
    }
    let SocketIdentity { handle, login_session, invite_token, resume, .. } = who;
    let SessionOwner { pool, manager, notifier, .. } = owner.clone();
    let stopping = owner.drain.stopping();
    let conn = Uuid::new_v4();
    // Subscribed before admission so a revoke racing this join still triggers a recheck.
    let access_rx = manager.sessions.lock().await.get(&session_id).map(|s| s.access_changed.subscribe());
    let (Some(mut access_rx), Some(Admission { authorized, host_user_id, vault_owner_id, .. })) = (
        access_rx,
        check_admission(&pool, &manager, session_id, user_id, invite_token.as_deref(), true).await,
    ) else {
        warn!(session_id = %session_id, user_id = %user_id, "WS: session not found");
        end_socket(&mut socket, None, Some(CLOSE_GONE)).await;
        return;
    };

    if !authorized {
        warn!(session_id = %session_id, user_id = %user_id, "WS: unauthorized user rejected");
        end_socket(&mut socket, None, Some(CLOSE_REFUSED)).await;
        return;
    }
    let mut removal_rx = access_rx.clone();

    stamp_acceptance(&pool, session_id, user_id).await;

    let (mut ws_sender, mut ws_receiver) = socket.split();

    // Participant cap: guests only (host is always allowed). A rejoin replaces the user's own entry.
    if user_id != host_user_id {
        let guest_cap = guest_cap_for(&pool, vault_owner_id, host_user_id).await;

        let current_guests = {
            let sessions = manager.sessions.lock().await;
            sessions.get(&session_id).map(|s| {
                s.participants.keys().filter(|p| **p != host_user_id && **p != user_id).count()
            }).unwrap_or(0)
        };

        if current_guests >= guest_cap {
            warn!(session_id = %session_id, user_id = %user_id, guest_cap, "Participant cap reached");
            end_socket(&mut ws_sender, None, Some(CLOSE_REFUSED)).await;
            return;
        }
    }

    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::unbounded_channel();
    let joined = {
        let mut sessions = manager.sessions.lock().await;
        match sessions.get_mut(&session_id) {
            None => Err(CLOSE_GONE),
            Some(state) if state.removed.contains(&user_id) => Err(CLOSE_REFUSED),
            Some(state) => Ok(join_session(state, user_id, &handle, direct_tx, resume, conn)),
        }
    };
    let (tx, opening, host_back) = match joined {
        Ok(joined) => joined,
        Err(code) => {
            end_socket(&mut ws_sender, None, Some(code)).await;
            return;
        }
    };
    if host_back {
        sync_host_gone(&owner, session_id).await;
        info!(session_id = %session_id, "Session host returned");
    }

    // Subscribe before anything else so live messages buffer while we replay history.
    let mut rx = tx.subscribe();
    record_participant(&pool, session_id, user_id, owner.instance.id()).await;

    // Grab history snapshot under the lock, then release before any async sends.
    let history_snapshot: Vec<String> = {
        let sessions = manager.sessions.lock().await;
        sessions
            .get(&session_id)
            .map(|s| s.output_history.iter().cloned().collect())
            .unwrap_or_default()
    };

    // Replay terminal history so the new joiner sees what happened before they joined.
    for msg in opening.into_iter().chain(history_snapshot) {
        if ws_sender.send(Message::Text(msg.into())).await.is_err() {
            cleanup_participant(&owner, session_id, user_id, &tx, conn).await;
            return;
        }
    }

    let joined_msg = serde_json::json!({
        "type": "participant_joined",
        "user_id": user_id,
        "handle": handle,
        // ALIAS for pre-0.26 clients. Delete in 0.27.
        "display_name": handle,
    })
    .to_string();
    let _ = tx.send(joined_msg);

    if let Some(token) = invite_token.as_deref().filter(|_| user_id != host_user_id) {
        request_key_for_link_guest(&pool, &manager, session_id, user_id, host_user_id, token).await;
    }

    info!(session_id = %session_id, user_id = %user_id, "WS participant joined");

    let mut send_task = {
        let pool = pool.clone();
        let manager = manager.clone();
        let signed_out = notifier.signed_out(pool.clone(), user_id, login_session);
        tokio::spawn(async move {
            tokio::pin!(stopping);
            tokio::pin!(signed_out);
            let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
            loop {
                tokio::select! {
                    biased;
                    () = &mut stopping => {
                        bid_restart(&mut ws_sender, resume).await;
                        break;
                    }
                    () = &mut signed_out => {
                        info!(session_id = %session_id, user_id = %user_id, "WS participant signed out");
                        end_socket(&mut ws_sender, Some(ACCESS_REVOKED_FRAME), None).await;
                        break;
                    }
                    Ok(()) = access_rx.changed() => {
                        let admission =
                            check_admission(&pool, &manager, session_id, user_id, invite_token.as_deref(), false).await;
                        if let Some(Admission { authorized: false, removed, .. }) = admission {
                            info!(session_id = %session_id, user_id = %user_id, removed, "WS participant lost access");
                            end_socket(&mut ws_sender, Some(if removed { REMOVED_FRAME } else { ACCESS_REVOKED_FRAME }), None).await;
                            break;
                        }
                    }
                    _ = ping.tick() => {
                        if ws_sender.send(Message::Ping(Default::default())).await.is_err() {
                            break;
                        }
                    }
                    Some(frame) = direct_rx.recv() => {
                        if ws_sender.send(Message::Text(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    msg = rx.recv() => match msg {
                        Ok(msg) => {
                            if ws_sender.send(Message::Text(msg.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(session_id = %session_id, user_id = %user_id, lagged = n, "WS broadcast lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        })
    };

    let mut heard = tokio::time::Instant::now();
    loop {
        let msg = tokio::select! {
            msg = tokio::time::timeout_at(heard + SILENCE_LIMIT, ws_receiver.next()) => match msg {
                Ok(msg) => {
                    heard = tokio::time::Instant::now();
                    msg
                }
                Err(_) => {
                    info!(session_id = %session_id, user_id = %user_id, "WS participant silent; dropping");
                    break;
                }
            },
            _ = &mut send_task => break,
            Ok(()) = removal_rx.changed() => {
                if manager.sessions.lock().await.get(&session_id).is_some_and(|s| s.removed.contains(&user_id)) {
                    // Lets the send half tell them why before the socket drops.
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut send_task).await;
                    break;
                }
                continue;
            }
        };
        let Some(Ok(msg)) = msg else { break };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Close(_) => break,
            Message::Ping(p) => {
                let _ = p;
                continue;
            }
            _ => continue,
        };

        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };

        let msg_type = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");

        match msg_type {
            "output" | "input" | "snapshot" => {
                let is_output = msg_type != "input";
                // Held across the send so a revoke cannot land between the check and the relay.
                let mut sessions = manager.sessions.lock().await;
                let Some(state) = sessions.get_mut(&session_id) else { continue };
                let allowed_sender = if is_output { state.host_user_id } else { state.control_holder };
                if user_id != allowed_sender || state.removed.contains(&user_id) {
                    continue;
                }

                let relay = serde_json::json!({
                    "type": if is_output { "output" } else { "input" },
                    "from": user_id,
                    "data": parsed.get("data"),
                })
                .to_string();
                if msg_type == "snapshot" {
                    state.output_history.clear();
                    state.needs_snapshot = false;
                }

                // Keep a rolling history of output messages for late-join replay.
                // Input messages are not replayed — only rendered output matters.
                if is_output {
                    if state.output_history.len() >= crate::terminal_manager::OUTPUT_HISTORY_MAX {
                        state.output_history.pop_front();
                    }
                    state.output_history.push_back(relay.clone());
                }

                let _ = tx.send(relay);
            }

            "request_control" => {
                let mut sessions = manager.sessions.lock().await;
                if let Some(state) = sessions.get_mut(&session_id) {
                    if state.control_holder != user_id && !state.removed.contains(&user_id) {
                        state.pending_control_request = Some(user_id);
                        state.broadcast_control();
                    }
                }
            }

            "grant_control" => {
                let mut sessions = manager.sessions.lock().await;
                if let Some(state) = sessions.get_mut(&session_id) {
                    if state.host_user_id == user_id {
                        if let Some(target) = target_user(&parsed).filter(|t| state.participants.contains_key(t)) {
                            state.control_holder = target;
                            state.pending_control_request = None;
                            state.broadcast_control();
                        }
                    }
                }
            }

            "revoke_control" => {
                let mut sessions = manager.sessions.lock().await;
                if let Some(state) = sessions.get_mut(&session_id) {
                    if state.host_user_id == user_id {
                        state.control_holder = state.host_user_id;
                        state.pending_control_request = None;
                        state.broadcast_control();
                    }
                }
            }

            "release_control" => {
                let mut sessions = manager.sessions.lock().await;
                if let Some(state) = sessions.get_mut(&session_id) {
                    if state.control_holder == user_id && state.host_user_id != user_id {
                        state.control_holder = state.host_user_id;
                        state.broadcast_control();
                    }
                }
            }

            "remove_participant" => {
                if let Some(target) = target_user(&parsed) {
                    if let Err(e) = remove_participant(&pool, &manager, &notifier, session_id, user_id, target).await {
                        error!(error = %e, session_id = %session_id, "Failed to withdraw a removed participant's grant");
                    }
                }
            }

            _ => {}
        }
    }

    send_task.abort();
    cleanup_participant(&owner, session_id, user_id, &tx, conn).await;
    info!(session_id = %session_id, user_id = %user_id, "WS participant left");
}

/// Adds the socket's user to the session: the channel, the participant list and control frames, and whether a waited-for host is back.
fn join_session(
    state: &mut SessionState,
    user_id: Uuid,
    handle: &str,
    direct_tx: tokio::sync::mpsc::UnboundedSender<String>,
    resume: bool,
    conn: Uuid,
) -> (tokio::sync::broadcast::Sender<String>, [String; 2], bool) {
    state.participants.insert(user_id, Participant::new(user_id, handle.to_string()));
    state.direct.insert(user_id, DirectSocket { conn, tx: direct_tx });
    let host = state.host_user_id;
    let mut host_back = false;
    if user_id == host {
        state.host_resumes = resume;
        if let Some(away) = state.host_away.take() {
            host_back = true;
            if away.announced {
                let _ = state.tx.send(HOST_BACK_FRAME.to_string());
            }
        }
    }
    let guests_attached = state.participants.keys().any(|p| *p != host);
    let behind = state.needs_snapshot || state.output_history.is_empty();
    if state.host_resumes && behind && guests_attached && state.participants.contains_key(&host) {
        state.send_to(host, SNAPSHOT_REQUEST_FRAME.to_string());
    }

    let participant_list: Vec<&Participant> = state.participants.values().collect();
    let list_json = serde_json::json!({
        "type": "participant_list",
        "participants": participant_list
    })
    .to_string();
    (state.tx.clone(), [list_json, state.control_frame()], host_back)
}

pub(crate) async fn record_participant(pool: &PgPool, session_id: Uuid, user_id: Uuid, instance_id: Uuid) {
    if let Err(e) = sqlx::query(
        "INSERT INTO terminal_session_participants (session_id, user_id, instance_id) VALUES ($1, $2, $3) \
         ON CONFLICT (session_id, user_id) DO UPDATE SET instance_id = EXCLUDED.instance_id, joined_at = now()",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(instance_id)
    .execute(pool)
    .await
    {
        warn!(error = %e, session_id = %session_id, "Failed to record a session participant");
    }
}

/// Asks the host's client to wrap the session key for a guest the link admitted.
async fn request_key_for_link_guest(
    pool: &PgPool,
    manager: &TerminalManager,
    session_id: Uuid,
    user_id: Uuid,
    host_user_id: Uuid,
    token: &str,
) {
    match crate::session_grants::record_link_guest(pool, session_id, user_id, token).await {
        Ok(true) => {
            let frame = serde_json::json!({ "type": "key_request", "user_id": user_id }).to_string();
            if let Some(state) = manager.sessions.lock().await.get(&session_id) {
                state.send_to(host_user_id, frame);
            }
        }
        Ok(false) => {}
        Err(e) => error!(error = %e, session_id = %session_id, "Failed to record link guest"),
    }
}

fn target_user(frame: &serde_json::Value) -> Option<Uuid> {
    frame.get("target_user_id")?.as_str()?.parse().ok()
}

/// Host only, never the host themself. The socket drops at once; the grant goes
/// after, so a failed DELETE still leaves them out of this session.
pub(crate) async fn remove_participant(
    pool: &PgPool,
    manager: &TerminalManager,
    notifier: &SyncNotifier,
    session_id: Uuid,
    caller: Uuid,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    let hosted = manager.sessions.lock().await.get(&session_id).is_some_and(|s| s.host_user_id == caller);
    if !hosted || target == caller {
        return Ok(());
    }
    // Written before the recheck below so that admission, which reads the table, sees it.
    let stored = sqlx::query("INSERT INTO terminal_session_removed (session_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(session_id)
        .bind(target)
        .execute(pool)
        .await;
    if let Some(state) = manager.sessions.lock().await.get_mut(&session_id) {
        state.removed.insert(target);
        state.release_control_of(target);
        state.recheck_access();
    }
    let revoked = revoke_one_grant(pool, notifier, session_id, target).await;
    stored.map(drop).and(revoked)
}

enum Departure {
    Guest,
    EndsSession,
    Releases,
    HostAway(Uuid),
    StaleSocket,
}

async fn cleanup_participant(
    owner: &SessionOwner,
    session_id: Uuid,
    user_id: Uuid,
    tx: &tokio::sync::broadcast::Sender<String>,
    conn: Uuid,
) {
    let departure = {
        let mut sessions = owner.manager.sessions.lock().await;
        match sessions.get_mut(&session_id) {
            Some(state) if state.host_user_id == user_id && !state.host_resumes => Departure::EndsSession,
            Some(state) if !state.holds_socket(user_id, conn) => Departure::StaleSocket,
            Some(state) if state.host_user_id == user_id => {
                if owner.drain.is_stopping() {
                    Departure::Releases
                } else {
                    let away = Uuid::new_v4();
                    state.detach(user_id);
                    state.host_away = Some(HostAway { id: away, announced: true });
                    state.needs_snapshot = true;
                    let _ = state.tx.send(HOST_AWAY_FRAME.to_string());
                    Departure::HostAway(away)
                }
            }
            Some(state) => {
                state.detach(user_id);
                state.release_control_of(user_id);
                Departure::Guest
            }
            None => Departure::Guest,
        }
    };

    match departure {
        Departure::EndsSession => {
            end_hosted_session(owner, session_id, user_id).await;
            info!(session_id = %session_id, "Session ended: host disconnected");
        }
        Departure::Releases => release_session(owner, session_id).await,
        Departure::HostAway(away) => {
            sync_host_gone(owner, session_id).await;
            delete_participant_row(&owner.pool, session_id, user_id).await;
            spawn_host_grace(owner, session_id, away, owner.manager.host_grace);
            info!(session_id = %session_id, "Session host away; waiting for them to return");
        }
        Departure::StaleSocket => {}
        Departure::Guest => {
            delete_participant_row(&owner.pool, session_id, user_id).await;
            let left_msg = serde_json::json!({
                "type": "participant_left",
                "user_id": user_id,
            })
            .to_string();
            let _ = tx.send(left_msg);
        }
    }
}

async fn delete_participant_row(pool: &PgPool, session_id: Uuid, user_id: Uuid) {
    if let Err(e) = sqlx::query("DELETE FROM terminal_session_participants WHERE session_id = $1 AND user_id = $2")
        .bind(session_id)
        .bind(user_id)
        .execute(pool)
        .await
    {
        warn!(error = %e, session_id = %session_id, "Failed to remove a session participant");
    }
}

#[cfg(test)]
mod authz_tests {
    use super::*;
    use crate::auth::jwt::Claims;
    use crate::auth::{AuthClaims, AuthUser};
    use crate::permissions::PERM_CONNECT;
    use crate::rate_limit::RateLimiter;
    use crate::sync_notifier::SyncNotifier;
    use crate::terminal_manager::TerminalManager;
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, default_knock_limiter as knocks, member_with_role, seed_team, seed_user};
    use axum::extract::State;
    use axum::{Extension, Json};
    use std::time::Duration;

    pub(super) fn claims_for(user: uuid::Uuid) -> AuthClaims {
        AuthClaims(Claims {
            sub: user,
            exp: 0,
            iat: 0,
            kind: "access".to_string(),
            tier: "business".to_string(),
            trial_ends_at: None,
            trial_used: false,
            is_admin: false,
            is_banned: false,
            email_verified: true,
            ver: 0,
            jti: None,
            billing_tier: None,
            seat_team: None,
            sid: None,
            billing_identity: None,
        })
    }

    // `CreateSessionRequest` derives only `Deserialize` — no `Default` — so every
    // field is enumerated explicitly here.
    fn session_request(
        vault_ids: Vec<uuid::Uuid>,
        visibility: &str,
        invitees: Vec<ParticipantKeyEntry>,
    ) -> CreateSessionRequest {
        CreateSessionRequest {
            vault_ids,
            connection_name: "box".to_string(),
            visibility: Some(visibility.to_string()),
            participant_keys: Vec::new(),
            session_key_bytes: None,
            allowed_roles: Vec::new(),
            invitees,
            connection_object_id: None,
        }
    }

    fn vault_session_request(vault_ids: Vec<uuid::Uuid>) -> CreateSessionRequest {
        session_request(vault_ids, "vault", Vec::new())
    }

    pub(super) fn direct_session_request(invitees: Vec<ParticipantKeyEntry>) -> CreateSessionRequest {
        session_request(Vec::new(), "direct", invitees)
    }

    async fn shared_to(pool: &PgPool, req: CreateSessionRequest, host: Uuid) -> Vec<Uuid> {
        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();
        let _ = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(TerminalManager::new()),
            Extension(notifier),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(req),
        )
        .await
        .expect("create session");
        std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e {
                crate::sync_notifier::SyncEvent::SessionShared { recipient, .. } => Some(recipient),
                _ => None,
            })
            .collect()
    }

    async fn team_with_host_viewer_and_blind(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
        let owner = seed_user(pool).await;
        crate::test_support::set_user_tier(pool, owner, "teams").await;
        let team = seed_team(pool, owner).await;
        let host = member_with_role(pool, team, crate::permissions::PERM_START_TERMINAL_SESSION).await;
        let viewer = member_with_role(pool, team, crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;
        let blind = member_with_role(pool, team, PERM_CONNECT).await;
        (team, host, viewer, blind)
    }

    #[tokio::test]
    async fn sharing_a_vault_session_notifies_only_members_who_may_view_sessions() {
        let pool = test_pool_or_skip!();
        let (team, host, viewer, _blind) = team_with_host_viewer_and_blind(&pool).await;

        assert_eq!(shared_to(&pool, vault_session_request(vec![team]), host).await, vec![viewer]);
    }

    #[tokio::test]
    async fn sharing_a_session_on_a_hidden_host_does_not_notify_who_cannot_see_it() {
        let pool = test_pool_or_skip!();
        let (team, host, viewer, _blind) = team_with_host_viewer_and_blind(&pool).await;
        crate::test_support::seed_team_object(&pool, team, host, "h-hidden", "connection").await;
        let set = crate::test_support::seed_rule_set(
            &pool,
            team,
            host,
            &[("member", Some(viewer), 0, crate::permissions::PERM_VIEW)],
        )
        .await;
        crate::test_support::point_object(&pool, team, "h-hidden", Some(set)).await;
        let mut req = vault_session_request(vec![team]);
        req.connection_object_id = Some("h-hidden".into());

        assert!(shared_to(&pool, req, host).await.is_empty());
    }

    #[tokio::test]
    async fn create_session_forbidden_for_non_member_of_vault() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let outsider = seed_user(&pool).await; // not a member of `team`

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(outsider)),
            Extension(claims_for(outsider)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(vault_session_request(vec![team])),
        )
        .await;

        // `Ok` is `(StatusCode, Json<CreateSessionResponse>)`, which isn't `Debug`
        // (`CreateSessionResponse` derives only `Serialize`) — `unwrap_err()`
        // doesn't compile here, so match on the `Err` variant directly.
        assert!(matches!(res, Err(axum::http::StatusCode::FORBIDDEN)));
    }

    #[tokio::test]
    async fn create_session_forbidden_when_one_vault_is_not_the_hosts() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let own_team = seed_team(&pool, owner).await;
        let caller = member_with_role(&pool, own_team, crate::permissions::PERM_START_TERMINAL_SESSION).await;
        let foreign_team = seed_team(&pool, owner).await;

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(claims_for(caller)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(vault_session_request(vec![own_team, foreign_team])),
        )
        .await;

        assert!(matches!(res, Err(axum::http::StatusCode::FORBIDDEN)));
    }

    #[tokio::test]
    async fn create_session_forbidden_without_start_permission() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        // Member of the vault but only CONNECT — not START_TERMINAL_SESSION.
        let caller = member_with_role(&pool, team, PERM_CONNECT).await;

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(caller)),
            Extension(claims_for(caller)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(vault_session_request(vec![team])),
        )
        .await;

        assert!(matches!(res, Err(axum::http::StatusCode::FORBIDDEN)));
    }

    #[tokio::test]
    async fn create_session_direct_grants_invitee_and_populates_in_memory_state() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;

        let manager = TerminalManager::new();
        let entry = ParticipantKeyEntry {
            user_id: mate,
            wrapped_key: "wrapped".to_string(),
        };

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(manager.clone()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(direct_session_request(vec![entry])),
        )
        .await;

        let (status, Json(body)) = res.expect("direct session with an invitee must be created");
        assert_eq!(status, axum::http::StatusCode::CREATED);

        assert!(manager.sessions.lock().await.contains_key(&body.session_id), "session must be in memory");

        let grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2",
        )
        .bind(body.session_id)
        .bind(mate)
        .fetch_one(&pool)
        .await
        .unwrap();
        let keys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2",
        )
        .bind(body.session_id)
        .bind(mate)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((grants, keys), (1, 1));
    }

    #[tokio::test]
    async fn create_session_direct_rejects_empty_invitees() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(direct_session_request(Vec::new())),
        )
        .await;

        assert!(matches!(res, Err(axum::http::StatusCode::BAD_REQUEST)));
    }

    #[tokio::test]
    async fn create_session_direct_tears_down_the_session_when_a_grant_fails() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let stranger = seed_user(&pool).await; // no shared team with `host`
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;

        let manager = TerminalManager::new();
        let entries = vec![
            ParticipantKeyEntry { user_id: mate, wrapped_key: "wrapped".to_string() },
            ParticipantKeyEntry { user_id: stranger, wrapped_key: "wrapped".to_string() },
        ];

        // Zero budget: the stranger knock is what fails this grant, since a
        // stranger is no longer forbidden outright.
        let exhausted = crate::rate_limit::KnockRateLimiter(RateLimiter::new(0, Duration::from_secs(3600)));
        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(manager.clone()),
            Extension(SyncNotifier::new()),
            Extension(exhausted),
            Extension(crate::instances::Instance::renewed(None)),
            Json(direct_session_request(entries)),
        )
        .await;

        assert!(matches!(res, Err(axum::http::StatusCode::TOO_MANY_REQUESTS)));

        // The session must not linger as "active": ended_at set, and gone from
        // in-memory state (or `SELECT COUNT ... WHERE ended_at IS NULL` would
        // keep counting it against the host's own concurrency limit forever).
        let ended_at: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT ended_at FROM terminal_sessions WHERE host_user_id = $1",
        )
        .bind(host)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(ended_at.is_some(), "the orphaned session must be ended, not left live");

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_sessions WHERE host_user_id = $1 AND ended_at IS NULL",
        )
        .bind(host)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_count, 0);
        assert!(manager.sessions.lock().await.is_empty());
    }

    #[tokio::test]
    async fn end_session_forbidden_for_non_host() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        // Seed a live terminal session hosted by `host`. `terminal_sessions` has
        // no `vault_ids` column (that lives in `terminal_session_vaults`); the
        // only NOT-NULL columns without a default are `host_user_id` and
        // `connection_name` — `visibility`/`allowed_roles`/`created_at` all
        // default. `end_session` only reads `host_user_id`, so no vault
        // association is needed for this test.
        let session_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO terminal_sessions (id, host_user_id, connection_name)
             VALUES ($1, $2, 'box')",
        )
        .bind(session_id)
        .bind(host)
        .execute(&pool)
        .await
        .expect("seed terminal session");

        let attacker = seed_user(&pool).await;

        let res = end_session(
            State(pool.clone()),
            Extension(AuthUser(attacker)),
            Extension(SyncNotifier::new()),
            axum::extract::Path(session_id),
        )
        .await;

        assert_eq!(res.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn creating_an_invite_link_session_also_mints_a_legacy_grant() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;

        let res = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(session_request(Vec::new(), "invite_link", Vec::new())),
        )
        .await
        .expect("invite_link session creates");

        let (_, Json(body)) = res;
        let token = body.invite_token.expect("invite_link sessions carry a token");

        let grant_kind: String = sqlx::query_scalar(
            "SELECT kind FROM terminal_session_grants WHERE session_id = $1",
        )
        .bind(body.session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(grant_kind, "legacy_token");

        assert!(
            crate::session_grants::resolve_join_grant(&pool, body.session_id, &token).await,
            "the token an old client already holds must keep resolving"
        );
    }

    #[tokio::test]
    async fn the_creating_instance_owns_the_session_and_stores_the_host_key() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let instance = crate::instances::Instance::renewed(None);

        let (_, Json(body)) = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(instance.clone()),
            Json(session_request(Vec::new(), "invite_link", Vec::new())),
        )
        .await
        .expect("invite_link session creates");

        let (owner, key): (Option<Uuid>, Option<String>) =
            sqlx::query_as("SELECT owner_instance, host_public_key FROM terminal_sessions WHERE id = $1")
                .bind(body.session_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(owner, Some(instance.id()));
        assert_eq!(key.as_deref(), Some("test-pubkey"));
    }
}

#[cfg(test)]
mod tests {
    use super::authz_tests::{claims_for, direct_session_request};
    use super::*;
    use crate::rate_limit::RateLimiter;
    use crate::sync_notifier::SyncNotifier;
    use crate::terminal_manager::BROADCAST_CAPACITY;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        add_member, assign_role, default_knock_limiter as knocks, seed_role, seed_session,
        seed_team, seed_user, set_member_overrides,
    };
    use std::time::Duration;

    fn harness() -> (crate::sync_notifier::SyncNotifier, TerminalManager) {
        (
            crate::sync_notifier::SyncNotifier::new(),
            TerminalManager::new(),
        )
    }

    async fn mk_stranger(pool: &PgPool) -> Uuid {
        seed_user(pool).await
    }

    /// A direct session with a host and a user who shares no team — a stranger.
    async fn direct_session_with_stranger(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
        let host = seed_user(pool).await;
        let stranger = mk_stranger(pool).await;
        let session_id = seed_session(pool, host, "direct").await;
        (host, stranger, session_id)
    }

    /// A direct session with a host and a user who shares a team — a teammate.
    async fn direct_session_with_teammate(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
        let host = seed_user(pool).await;
        let mate = seed_user(pool).await;
        let team = seed_team(pool, host).await;
        add_member(pool, team, host).await;
        add_member(pool, team, mate).await;
        let session_id = seed_session(pool, host, "direct").await;
        (host, mate, session_id)
    }

    #[test]
    fn host_tier_session_limits_match_the_shipped_gate() {
        assert_eq!(host_tier_session_limit("business"), Some(20));
        assert_eq!(host_tier_session_limit("teams"), Some(5));
        assert_eq!(host_tier_session_limit("pro"), Some(1));
        assert_eq!(host_tier_session_limit("free"), None);
    }

    #[tokio::test]
    async fn shares_a_team_is_true_only_for_a_common_team() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let stranger = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;

        assert!(shares_a_team(&pool, host, mate).await.unwrap());
        assert!(!shares_a_team(&pool, host, stranger).await.unwrap());
    }

    #[tokio::test]
    async fn grant_invitee_is_idempotent_and_inserts_both_rows() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;

        let notifier = SyncNotifier::new();
        for _ in 0..2 {
            grant_invitee(
                &pool,
                &notifier,
                &knocks(),
                session_id,
                host,
                mate,
                "wrapped",
            )
            .await
            .expect("grant");
        }

        let grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(mate)
        .fetch_one(&pool)
        .await
        .unwrap();
        let keys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(mate)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((grants, keys), (1, 1));
    }

    #[tokio::test]
    async fn grant_invitee_refreshes_a_stale_wrapped_key() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();

        // The recipient rotates their keypair between the two grants, so the
        // first wrapping can no longer be opened; the re-invite must replace it.
        grant_invitee(
            &pool,
            &notifier,
            &knocks(),
            session_id,
            host,
            mate,
            "wrapped-to-the-old-key",
        )
        .await
        .expect("first grant");
        grant_invitee(
            &pool,
            &notifier,
            &knocks(),
            session_id,
            host,
            mate,
            "wrapped-to-the-current-key",
        )
        .await
        .expect("second grant");

        let stored: Vec<String> = sqlx::query_scalar(
            "SELECT wrapped_key FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(mate)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(stored, vec!["wrapped-to-the-current-key".to_string()]);
    }

    #[tokio::test]
    async fn grant_invitee_pushes_only_on_the_first_grant() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;

        let notifier = SyncNotifier::new();
        let mut events = notifier.subscribe();
        for _ in 0..2 {
            grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
                .await
                .expect("grant");
        }

        let mut shared_count = 0;
        while let Ok(event) = events.try_recv() {
            if matches!(event, crate::sync_notifier::SyncEvent::SessionShared { recipient, .. } if recipient == mate) {
                shared_count += 1;
            }
        }
        assert_eq!(shared_count, 1, "a repeat grant of the same invitee must not re-push");
    }

    #[tokio::test]
    async fn grant_invitee_suppresses_a_knock_to_an_opted_out_stranger() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let stranger = seed_user(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();
        let session_id = seed_session(&pool, host, "direct").await;

        let notifier = SyncNotifier::new();
        let outcome = grant_invitee(
            &pool,
            &notifier,
            &knocks(),
            session_id,
            host,
            stranger,
            "wrapped",
        )
        .await
        .expect("suppression must look exactly like success to the sender");
        assert_eq!(outcome, GrantOutcome::Suppressed);

        let grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(grants, 0);
    }

    #[tokio::test]
    async fn ws_authorizes_an_invitee_of_a_vaultless_session() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        assert!(is_authorized_participant(&pool, session_id, mate, host, "direct", &[], &[], None).await);
        let stranger = seed_user(&pool).await;
        assert!(!is_authorized_participant(&pool, session_id, stranger, host, "direct", &[], &[], None).await);
    }

    #[tokio::test]
    async fn list_query_excludes_an_invite_link_session_for_its_own_host() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        seed_session(&pool, host, "invite_link").await;

        let for_host = visible_sessions(&pool, host).await.unwrap();
        assert!(for_host.is_empty(), "invite_link sessions are reachable only via the link, never listed");
    }

    #[tokio::test]
    async fn list_query_returns_a_direct_session_only_for_host_and_invitee() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let stranger = seed_user(&pool).await;
        let notifier = SyncNotifier::new();
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        let for_mate = visible_sessions(&pool, mate).await.unwrap();
        assert_eq!(for_mate.len(), 1);
        assert_eq!(for_mate[0].id, session_id);
        assert_eq!(for_mate[0].invited_by, Some(host), "invited_by names the host");

        let for_host = visible_sessions(&pool, host).await.unwrap();
        assert_eq!(for_host.len(), 1);
        assert_eq!(for_host[0].invited_by, None, "the host is not their own invitee");

        assert!(visible_sessions(&pool, stranger).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn list_query_reveals_invitee_ids_only_to_the_host() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        let for_host = visible_sessions(&pool, host).await.unwrap();
        assert_eq!(for_host[0].invitee_ids, vec![mate], "the host sees who they invited");

        let for_mate = visible_sessions(&pool, mate).await.unwrap();
        assert!(for_mate[0].invitee_ids.is_empty(), "an invitee must not learn the guest list");
    }

    #[tokio::test]
    async fn a_stranger_sees_no_session_name_until_accepted() {
        let pool = test_pool_or_skip!();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ($1, $2, $3)")
            .bind(session_id).bind(stranger).bind(host).execute(&pool).await.unwrap();

        let rows = visible_sessions(&pool, stranger).await.unwrap();
        let row = rows.iter().find(|r| r.id == session_id).expect("the knock must be visible");
        assert!(row.connection_name.is_none(), "a mis-aimed invite leaks a handle, never a hostname");

        sqlx::query("UPDATE terminal_session_invitees SET accepted_at = now() WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).execute(&pool).await.unwrap();
        let rows = visible_sessions(&pool, stranger).await.unwrap();
        assert!(rows.iter().find(|r| r.id == session_id).unwrap().connection_name.is_some());
    }

    #[tokio::test]
    async fn a_teammate_and_the_host_always_see_the_name() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ($1, $2, $3)")
            .bind(session_id).bind(mate).bind(host).execute(&pool).await.unwrap();

        assert!(visible_sessions(&pool, mate).await.unwrap()
            .iter().find(|r| r.id == session_id).unwrap().connection_name.is_some());
        assert!(visible_sessions(&pool, host).await.unwrap()
            .iter().find(|r| r.id == session_id).unwrap().connection_name.is_some());
    }

    #[tokio::test]
    async fn vault_session_visibility_honours_view_terminal_sessions_overrides() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;
        let role = seed_role(&pool, team, "viewer", crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;

        let denied = seed_user(&pool).await;
        add_member(&pool, team, denied).await;
        assign_role(&pool, team, denied, role).await;
        set_member_overrides(&pool, team, denied, 0, crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;

        let teammate = seed_user(&pool).await;
        add_member(&pool, team, teammate).await;
        assign_role(&pool, team, teammate, role).await;

        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "vault").await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(session_id)
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();

        assert!(
            visible_sessions(&pool, denied).await.unwrap().iter().all(|r| r.id != session_id),
            "a deny override on VIEW_TERMINAL_SESSIONS must hide the vault session"
        );
        assert!(
            visible_sessions(&pool, teammate).await.unwrap().iter().any(|r| r.id == session_id),
            "a teammate without the override still sees it via their role"
        );
    }

    #[tokio::test]
    async fn vault_session_visibility_honours_a_roleless_allow_override() {
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        let team = seed_team(&pool, owner).await;

        let contractor = seed_user(&pool).await;
        add_member(&pool, team, contractor).await;
        set_member_overrides(&pool, team, contractor, crate::permissions::PERM_VIEW_TERMINAL_SESSIONS, 0).await;

        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "vault").await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(session_id)
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();

        assert!(
            visible_sessions(&pool, contractor).await.unwrap().iter().any(|r| r.id == session_id),
            "an allow override must grant visibility even with no role rows"
        );
    }

    #[tokio::test]
    async fn admission_stamps_acceptance_once() {
        let pool = test_pool_or_skip!();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ($1, $2, $3)")
            .bind(session_id).bind(stranger).bind(host).execute(&pool).await.unwrap();

        stamp_acceptance(&pool, session_id, stranger).await;
        let first: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT accepted_at FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert!(first.is_some());

        stamp_acceptance(&pool, session_id, stranger).await;
        let second: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT accepted_at FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert_eq!(first, second, "re-joining must not move the acceptance timestamp");
    }

    #[tokio::test]
    async fn end_session_recipients_include_invitees_of_a_vaultless_session() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        let recipients = session_end_recipients(&pool, session_id, host).await.unwrap();
        assert_eq!(recipients, vec![mate]);
    }

    #[tokio::test]
    async fn host_disconnect_on_a_vaultless_session_retracts_the_invitees_knock() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        // Subscribe after the grant so its `SessionShared` push isn't mistaken
        // for the `SessionEnded` push under test.
        let mut events = notifier.subscribe();
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        // Simulates the host's WebSocket closing (app quit) rather than a
        // "Stop sharing" click — the path that used to leave `mate` knocking
        // on a session that no longer exists.
        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, host, &tx, Uuid::nil()).await;

        let pushed: Vec<(Uuid, Uuid)> = std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e {
                crate::sync_notifier::SyncEvent::SessionEnded { recipient, session_id } => Some((recipient, session_id)),
                _ => None,
            })
            .collect();
        assert_eq!(pushed, vec![(mate, session_id)], "the invitee, not the host, is told");
    }

    #[tokio::test]
    async fn host_disconnect_marks_the_session_ended_in_the_db() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "direct").await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, host, &tx, Uuid::nil()).await;

        let ended_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT ended_at FROM terminal_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(ended_at.is_some(), "host disconnect must mark the session ended");
        assert!(manager.sessions.lock().await.get(&session_id).is_none());
    }

    #[tokio::test]
    async fn a_host_leaving_a_session_already_ended_announces_nothing_again() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped").await.unwrap();
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();
        let mut events = notifier.subscribe();
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, host, &tx, Uuid::nil()).await;

        assert!(manager.sessions.lock().await.get(&session_id).is_none());
        assert!(
            std::iter::from_fn(|| events.try_recv().ok())
                .all(|e| !matches!(e, crate::sync_notifier::SyncEvent::SessionEnded { .. })),
            "the end that already happened announced it"
        );
    }

    #[tokio::test]
    async fn an_http_end_during_the_grace_fans_out_once() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();
        let manager = TerminalManager { host_grace: Duration::from_millis(200), ..TerminalManager::new() };
        manager.insert_test_session(session_id, host).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped").await.unwrap();
        let (conn, _frames) = manager.attach_test_socket(session_id, host).await;
        if let Some(state) = manager.sessions.lock().await.get_mut(&session_id) {
            state.host_resumes = true;
        }
        let mut events = notifier.subscribe();
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, host, &tx, conn).await;
        assert!(end_active_session(&pool, &notifier, session_id, host).await.unwrap());
        tokio::time::sleep(Duration::from_millis(500)).await;

        let told = std::iter::from_fn(|| events.try_recv().ok())
            .filter(|e| matches!(e, crate::sync_notifier::SyncEvent::SessionEnded { recipient, .. } if *recipient == mate))
            .count();
        assert_eq!(told, 1, "the grace timer must not end it a second time");
    }

    #[tokio::test]
    async fn a_claim_that_lost_its_row_ends_what_it_built() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "direct").await;
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        let mut attached = manager.sessions.lock().await[&session_id].tx.subscribe();

        assert!(!still_ours(&SessionOwner::for_test(&pool, &manager, &notifier), session_id).await);

        assert!(!manager.sessions.lock().await.contains_key(&session_id));
        assert_eq!(attached.try_recv().unwrap(), r#"{"type":"session_ended"}"#, "a socket that joined meanwhile is told");
    }

    #[tokio::test]
    async fn the_host_gone_clock_follows_memory_whatever_order_writes_land() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "direct").await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        let owner = SessionOwner::for_test(&pool, &manager, &notifier);
        crate::test_support::set_owner(&pool, session_id, Some(owner.instance.id())).await;
        sqlx::query("UPDATE terminal_sessions SET host_gone_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();

        sync_host_gone(&owner, session_id).await;
        assert!(!crate::test_support::session_row(&pool, session_id).await.host_gone, "a late away write is undone");

        if let Some(state) = manager.sessions.lock().await.get_mut(&session_id) {
            state.host_away = Some(HostAway { id: Uuid::new_v4(), announced: true });
        }
        sync_host_gone(&owner, session_id).await;
        assert!(crate::test_support::session_row(&pool, session_id).await.host_gone);
    }

    #[tokio::test]
    async fn a_failed_removal_row_still_withdraws_the_grant() {
        let pool = test_pool_or_skip!();
        let (host, mate) = (seed_user(&pool).await, seed_user(&pool).await);
        let (notifier, manager) = test_notifier_and_manager(Uuid::new_v4(), host).await;
        let session_id = *manager.sessions.lock().await.keys().next().unwrap();
        let mut events = notifier.subscribe();

        let removed = remove_participant(&pool, &manager, &notifier, session_id, host, mate).await;

        assert!(removed.is_err(), "the removal row has no session row to reference");
        assert!(manager.sessions.lock().await[&session_id].removed.contains(&mate));
        assert!(
            std::iter::from_fn(|| events.try_recv().ok()).any(|e| matches!(e,
                crate::sync_notifier::SyncEvent::SessionCommand { session, command: SessionCommand::Recheck } if session == session_id)),
            "the grant was revoked anyway"
        );
    }

    #[tokio::test]
    async fn ending_a_session_clears_its_invitee_grants_but_still_notifies_them() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let notifier = SyncNotifier::new();
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        let mut events = notifier.subscribe();
        fan_out_session_ended(&pool, &notifier, session_id, host).await;

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), events.recv())
            .await
            .expect("SessionEnded must still be pushed after the grant row is deleted")
            .expect("notifier channel must not close");
        match event {
            crate::sync_notifier::SyncEvent::SessionEnded { recipient, session_id: ended } => {
                assert_eq!(recipient, mate);
                assert_eq!(ended, session_id);
            }
            other => panic!("expected SessionEnded, got {other:?}"),
        }

        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(remaining, 0, "ending the session must clear its invitee grants");

        let keys: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_keys WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(keys, 0, "the wrapped keys are grant state too and must go with them");
    }

    #[tokio::test]
    async fn a_guest_leaving_does_not_end_the_session_for_everyone() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let other = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;
        add_member(&pool, team, other).await;
        let session_id = seed_session(&pool, host, "direct").await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        // Two invitees: with only the leaver invited, a wrongly fanned-out end
        // would have no recipient left to push to and the assertion below would
        // pass vacuously.
        for invitee in [mate, other] {
            grant_invitee(
                &pool,
                &notifier,
                &knocks(),
                session_id,
                host,
                invitee,
                "wrapped",
            )
            .await
            .unwrap();
        }

        let (conn, _frames) = manager.attach_test_socket(session_id, mate).await;
        let mut events = notifier.subscribe();
        let (tx, _keep) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        // The guest's socket closes, not the host's.
        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, mate, &tx, conn).await;

        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(event, crate::sync_notifier::SyncEvent::SessionEnded { .. }),
                "one guest closing a tab must not end the session for everyone"
            );
        }
        let ended_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT ended_at FROM terminal_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(ended_at.is_none(), "the session must still be live");
        assert!(manager.sessions.lock().await.contains_key(&session_id));
        let grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(grants, 2, "nobody's grant is revoked by a guest disconnecting");
    }

    #[tokio::test]
    async fn host_disconnect_also_clears_the_sessions_invitee_grants() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        let (notifier, manager) = test_notifier_and_manager(session_id, host).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);

        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), session_id, host, &tx, Uuid::nil()).await;

        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(remaining, 0, "a host disconnect runs the same cleanup helper");
    }

    async fn test_notifier_and_manager(
        session_id: Uuid,
        host: Uuid,
    ) -> (crate::sync_notifier::SyncNotifier, TerminalManager) {
        let notifier = crate::sync_notifier::SyncNotifier::new();
        let manager = TerminalManager::new();
        manager.insert_test_session(session_id, host).await;
        (notifier, manager)
    }

    #[tokio::test]
    async fn grant_invitee_accepts_a_stranger_and_leaves_acceptance_unset() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;

        let outcome = grant_invitee(
            &pool,
            &notifier,
            &knocks(),
            session_id,
            host,
            stranger,
            "wrapped",
        )
        .await
        .unwrap();
        assert_eq!(outcome, GrantOutcome::Granted);

        let accepted: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT accepted_at FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert!(accepted.is_none(), "a stranger grant is unaccepted until they join");
    }

    #[tokio::test]
    async fn a_teammate_grant_is_accepted_on_creation() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;

        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();
        let accepted: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT accepted_at FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(mate).fetch_one(&pool).await.unwrap();
        assert!(accepted.is_some(), "the shipped teammate path must not change behaviour");
    }

    /// The three stranger outcomes must take the same path through the two
    /// consent reads, so that neither an opt-out nor a block is distinguishable
    /// from a grant — or from each other — by how much work the server did.
    #[tokio::test]
    async fn stranger_consent_reads_both_facts_for_every_outcome() {
        let pool = test_pool_or_skip!();
        let (host, stranger, _) = direct_session_with_stranger(&pool).await;
        assert!(stranger_knock_allowed(&pool, stranger, host).await.unwrap());

        sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id, expires_at) VALUES ($1, $2, now() + interval '7 days')")
            .bind(stranger).bind(host).execute(&pool).await.unwrap();
        assert!(!stranger_knock_allowed(&pool, stranger, host).await.unwrap());

        // Opted out *and* blocked: the block read still runs, since the opt-out
        // no longer short-circuits it.
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger).execute(&pool).await.unwrap();
        assert!(!stranger_knock_allowed(&pool, stranger, host).await.unwrap());

        sqlx::query("DELETE FROM user_blocks WHERE blocker_id = $1").bind(stranger).execute(&pool).await.unwrap();
        assert!(!stranger_knock_allowed(&pool, stranger, host).await.unwrap(), "opted out alone still refuses");
    }

    #[tokio::test]
    async fn a_block_suppresses_the_grant_without_reporting_failure() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id, expires_at) VALUES ($1, $2, now() + interval '7 days')")
            .bind(stranger).bind(host).execute(&pool).await.unwrap();

        let outcome = grant_invitee(
            &pool,
            &notifier,
            &knocks(),
            session_id,
            host,
            stranger,
            "wrapped",
        )
        .await
        .expect("a block must look exactly like success to the sender");
        assert_eq!(outcome, GrantOutcome::Suppressed);

        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(stranger)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows, 0,
            "no row means no phantom invite holding a guest seat"
        );
    }

    #[tokio::test]
    async fn a_suppressed_knock_still_appears_in_the_hosts_invitee_ids() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();

        let outcome = grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped")
            .await
            .unwrap();
        assert_eq!(outcome, GrantOutcome::Suppressed);

        // The host's own view must be unable to tell this apart from a real
        // grant, or the missing id would leak the very thing the block hides.
        let for_host = visible_sessions(&pool, host).await.unwrap();
        assert_eq!(for_host[0].invitee_ids, vec![stranger], "a suppressed knock occupies a seat exactly like a real one");
    }

    #[tokio::test]
    async fn a_suppressed_stranger_cannot_see_the_session_themselves() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();

        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped")
            .await
            .unwrap();

        assert!(
            visible_sessions(&pool, stranger).await.unwrap().is_empty(),
            "the suppressed row must never grant the recipient their own visibility"
        );
    }

    #[tokio::test]
    async fn a_suppressed_stranger_is_not_an_authorized_participant() {
        let pool = test_pool_or_skip!();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        let notifier = SyncNotifier::new();
        sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id, expires_at) VALUES ($1, $2, NULL)")
            .bind(stranger).bind(host).execute(&pool).await.unwrap();

        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped")
            .await
            .unwrap();

        assert!(
            !is_authorized_participant(&pool, session_id, stranger, host, "direct", &[], &[], None).await,
            "the suppressed row must not admit the WebSocket"
        );
    }

    #[tokio::test]
    async fn an_expired_block_no_longer_suppresses() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id, expires_at) VALUES ($1, $2, now() - interval '1 day')")
            .bind(stranger).bind(host).execute(&pool).await.unwrap();

        assert_eq!(
            grant_invitee(
                &pool,
                &notifier,
                &knocks(),
                session_id,
                host,
                stranger,
                "wrapped"
            )
            .await
            .unwrap(),
            GrantOutcome::Granted,
        );
    }

    #[tokio::test]
    async fn opting_out_suppresses_the_grant() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(
            grant_invitee(
                &pool,
                &notifier,
                &knocks(),
                session_id,
                host,
                stranger,
                "wrapped"
            )
            .await
            .unwrap(),
            GrantOutcome::Suppressed,
        );
    }

    #[tokio::test]
    async fn the_knock_rate_limit_trips_and_teammates_are_exempt() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let limiter =
            crate::rate_limit::KnockRateLimiter(RateLimiter::new(1, Duration::from_secs(3600)));
        let (host, stranger_a, session_id) = direct_session_with_stranger(&pool).await;
        let stranger_b = mk_stranger(&pool).await;

        grant_invitee(
            &pool, &notifier, &limiter, session_id, host, stranger_a, "w",
        )
        .await
        .unwrap();
        let err = grant_invitee(
            &pool, &notifier, &limiter, session_id, host, stranger_b, "w",
        )
        .await
        .unwrap_err();
        assert_eq!(err, StatusCode::TOO_MANY_REQUESTS);

        // A teammate invite must not consume or be refused by the stranger budget.
        let (host2, mate, session2) = direct_session_with_teammate(&pool).await;
        grant_invitee(
            &pool, &notifier, &limiter, session2, host2, mate, "w",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn declining_removes_the_row_the_key_and_live_admission() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped").await.unwrap();

        decline_invite_inner(&pool, &notifier, session_id, stranger, false).await.unwrap();

        assert!(!is_authorized_participant(&pool, session_id, stranger, host, "direct", &[], &[], None).await);

        let keys: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert_eq!(keys, 0);
    }

    #[tokio::test]
    async fn declining_blocks_the_sender_for_seven_days_and_the_next_knock_writes_nothing() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped").await.unwrap();
        decline_invite_inner(&pool, &notifier, session_id, stranger, false).await.unwrap();

        let expires: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT expires_at FROM user_blocks WHERE blocker_id = $1 AND blocked_id = $2")
            .bind(stranger).bind(host).fetch_one(&pool).await.unwrap();
        assert!(expires.is_some(), "a plain decline blocks temporarily, not forever");

        assert_eq!(
            grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "w").await.unwrap(),
            GrantOutcome::Suppressed,
        );
    }

    #[tokio::test]
    async fn declining_with_permanent_writes_a_never_expiring_block() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped").await.unwrap();
        decline_invite_inner(&pool, &notifier, session_id, stranger, true).await.unwrap();

        let expires: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT expires_at FROM user_blocks WHERE blocker_id = $1 AND blocked_id = $2")
            .bind(stranger).bind(host).fetch_one(&pool).await.unwrap();
        assert!(expires.is_none());
    }

    #[tokio::test]
    async fn host_uninvite_frees_the_seat_and_is_host_only() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "wrapped").await.unwrap();

        assert_eq!(uninvite_inner(&pool, &notifier, session_id, stranger, stranger).await.unwrap_err(), StatusCode::FORBIDDEN);
        uninvite_inner(&pool, &notifier, session_id, host, stranger).await.unwrap();

        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_session_invitees WHERE session_id = $1").bind(session_id)
            .fetch_one(&pool).await.unwrap();
        assert_eq!(rows, 0, "a pending invite must not hold a Pro host's only guest seat");

        let blocked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_blocks WHERE blocker_id = $1").bind(stranger)
            .fetch_one(&pool).await.unwrap();
        assert_eq!(blocked, 0, "the host withdrawing is not the invitee blocking");
    }

    #[tokio::test]
    async fn host_uninvite_of_a_suppressed_entry_clears_it_from_invitee_ids() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "w").await.unwrap(),
            GrantOutcome::Suppressed,
        );

        let before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM suppressed_invites WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert_eq!(before, 1);

        uninvite_inner(&pool, &notifier, session_id, host, stranger).await.unwrap();

        // A suppressed knock never wrote an invitee row, but it still occupies a
        // seat in the host's invitee_ids (see `visible_sessions`) — un-invite must
        // clear the suppressed_invites row too, or the seat leaks forever.
        let after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM suppressed_invites WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).fetch_one(&pool).await.unwrap();
        assert_eq!(after, 0);
    }

    #[tokio::test]
    async fn departed_member_revoke_clears_the_suppressed_row_too() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        grant_invitee(&pool, &notifier, &knocks(), session_id, host, mate, "wrapped")
            .await
            .unwrap();

        // A suppressed row can coexist with a real grant row for the same pair
        // (e.g. an earlier stranger knock, before host and mate shared a team) —
        // seed one directly rather than relying on `grant_invitee` to produce it.
        sqlx::query(
            "INSERT INTO suppressed_invites (session_id, user_id, invited_by) VALUES ($1, $2, $3)",
        )
        .bind(session_id)
        .bind(mate)
        .bind(host)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query("DELETE FROM team_members WHERE user_id = $1")
            .bind(mate)
            .execute(&pool)
            .await
            .unwrap();

        revoke_grants_for_departed_members(&pool, &notifier, &[mate]).await.unwrap();

        let invitees: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(mate).fetch_one(&pool).await.unwrap();
        assert_eq!(invitees, 0);

        let keys: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_session_keys WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(mate).fetch_one(&pool).await.unwrap();
        assert_eq!(keys, 0);

        let suppressed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM suppressed_invites WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(mate).fetch_one(&pool).await.unwrap();
        assert_eq!(suppressed, 0, "a departed member's suppressed row must not keep the seat occupied");
    }

    #[tokio::test]
    async fn a_knock_carries_the_inviters_handle_from_the_users_table() {
        let pool = test_pool_or_skip!();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ($1, $2, $3)")
            .bind(session_id).bind(stranger).bind(host).execute(&pool).await.unwrap();
        let host_handle: String = sqlx::query_scalar("SELECT handle FROM users WHERE id = $1")
            .bind(host).fetch_one(&pool).await.unwrap();

        let rows = visible_sessions(&pool, stranger).await.unwrap();
        let row = rows.iter().find(|r| r.id == session_id).expect("the knock must be visible");
        assert_eq!(
            row.invited_by_handle.as_deref(),
            Some(host_handle.as_str()),
            "the knock's identity is the server-owned handle, not anything the sender supplies",
        );

        // The host is nobody's invitee, so their own row carries no inviter.
        let for_host = visible_sessions(&pool, host).await.unwrap();
        assert!(for_host.iter().find(|r| r.id == session_id).unwrap().invited_by_handle.is_none());
    }

    async fn vault_session_on_host(pool: &PgPool, allow_mate: bool) -> (Uuid, Uuid, Uuid) {
        let owner = seed_user(pool).await;
        let team = seed_team(pool, owner).await;
        let host = crate::test_support::member_with_role(pool, team, crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;
        let mate_perms = crate::permissions::PERM_VIEW_TERMINAL_SESSIONS | crate::permissions::PERM_JOIN_TERMINAL_SESSION;
        let mate = crate::test_support::member_with_role(pool, team, mate_perms).await;
        crate::test_support::seed_team_object(pool, team, owner, "h-1", "connection").await;
        let mut entries = vec![("everyone", None, 0, crate::permissions::PERM_VIEW), ("member", Some(host), crate::permissions::PERM_VIEW, 0)];
        if allow_mate {
            entries.push(("member", Some(mate), crate::permissions::PERM_VIEW, 0));
        }
        let set = crate::test_support::seed_rule_set(pool, team, owner, &entries).await;
        crate::test_support::point_object(pool, team, "h-1", Some(set)).await;
        let session_id = seed_session(pool, host, "vault").await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(session_id).bind(team).execute(pool).await.unwrap();
        sqlx::query("UPDATE terminal_sessions SET connection_object_id = 'h-1' WHERE id = $1")
            .bind(session_id).execute(pool).await.unwrap();
        (host, mate, session_id)
    }

    #[tokio::test]
    async fn a_vault_session_on_a_hidden_host_is_not_listed_to_a_blocked_teammate() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = vault_session_on_host(&pool, false).await;
        assert!(visible_sessions(&pool, host).await.unwrap().iter().any(|r| r.id == session_id));
        assert!(visible_sessions(&pool, mate).await.unwrap().iter().all(|r| r.id != session_id));
    }

    #[tokio::test]
    async fn a_vault_session_on_a_visible_host_is_still_listed() {
        let pool = test_pool_or_skip!();
        let (_, mate, session_id) = vault_session_on_host(&pool, true).await;
        assert!(visible_sessions(&pool, mate).await.unwrap().iter().any(|r| r.id == session_id));
    }

    async fn fetch_wrapped_key(pool: &PgPool, session_id: Uuid, user: Uuid) -> Result<MyKey, StatusCode> {
        sqlx::query("INSERT INTO terminal_session_keys (session_id, user_id, wrapped_key) VALUES ($1, $2, 'wrapped')")
            .bind(session_id).bind(user).execute(pool).await.unwrap();
        get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(user)),
            axum::extract::Path(session_id),
            axum::extract::Query(GetKeyQuery { invite_token: None }),
        )
        .await
    }

    #[tokio::test]
    async fn a_wrapped_key_on_a_hidden_host_is_not_served_to_a_blocked_teammate() {
        let pool = test_pool_or_skip!();
        let (_, mate, session_id) = vault_session_on_host(&pool, false).await;
        assert_eq!(fetch_wrapped_key(&pool, session_id, mate).await.err(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn a_wrapped_key_on_a_visible_host_is_still_served() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = vault_session_on_host(&pool, true).await;
        assert!(fetch_wrapped_key(&pool, session_id, mate).await.is_ok());
        assert!(fetch_wrapped_key(&pool, session_id, host).await.is_ok());
    }

    async fn admits_to_vault_session(pool: &PgPool, session_id: Uuid, user: Uuid, host: Uuid) -> bool {
        let vault_ids: Vec<Uuid> = sqlx::query_scalar("SELECT team_id FROM terminal_session_vaults WHERE session_id = $1")
            .bind(session_id).fetch_all(pool).await.unwrap();
        is_authorized_participant(pool, session_id, user, host, "vault", &vault_ids, &[], None).await
    }

    #[tokio::test]
    async fn a_blocked_teammate_cannot_join_a_vault_session_on_a_hidden_host() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = vault_session_on_host(&pool, false).await;
        assert!(!admits_to_vault_session(&pool, session_id, mate, host).await);
    }

    #[tokio::test]
    async fn a_teammate_with_view_still_joins_a_vault_session() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = vault_session_on_host(&pool, true).await;
        assert!(admits_to_vault_session(&pool, session_id, mate, host).await);
    }

    #[tokio::test]
    async fn a_locked_team_does_not_list_vault_sessions_on_a_custom_role_grant() {
        let _env = crate::test_support::BillingMode::hosted();
        let pool = test_pool_or_skip!();
        let owner = seed_user(&pool).await;
        crate::test_support::set_user_tier(&pool, owner, "teams").await;
        let team = seed_team(&pool, owner).await;
        let mate = crate::test_support::member_with_role(&pool, team, crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;
        let host = seed_user(&pool).await;
        let session_id = seed_session(&pool, host, "vault").await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(session_id).bind(team).execute(&pool).await.unwrap();
        assert!(visible_sessions(&pool, mate).await.unwrap().iter().all(|r| r.id != session_id));
        crate::test_support::set_user_tier(&pool, owner, "business").await;
        assert!(visible_sessions(&pool, mate).await.unwrap().iter().any(|r| r.id == session_id));
    }

    #[tokio::test]
    async fn create_session_stores_connection_object_id() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;
        let mut req = direct_session_request(vec![ParticipantKeyEntry { user_id: mate, wrapped_key: "wrapped".into() }]);
        req.connection_object_id = Some("h-9".into());

        let (_, Json(created)) = create_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(claims_for(host)),
            Extension(TerminalManager::new()),
            Extension(SyncNotifier::new()),
            Extension(knocks()),
            Extension(crate::instances::Instance::renewed(None)),
            Json(req),
        )
        .await
        .expect("create session");

        let stored: Option<String> = sqlx::query_scalar("SELECT connection_object_id FROM terminal_sessions WHERE id = $1")
            .bind(created.session_id).fetch_one(&pool).await.unwrap();
        assert_eq!(stored.as_deref(), Some("h-9"));
    }

    #[tokio::test]
    async fn ending_a_session_clears_the_suppressed_rows_too() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(stranger)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            grant_invitee(&pool, &notifier, &knocks(), session_id, host, stranger, "w").await.unwrap(),
            GrantOutcome::Suppressed,
        );

        // A soft end never fires ON DELETE CASCADE, so a row saying "this
        // recipient blocked or opted out of this sender" would otherwise outlive
        // the session forever — the social-graph record D9 refused to create.
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&pool)
            .await
            .unwrap();
        fan_out_session_ended(&pool, &notifier, session_id, host).await;

        let suppressed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM suppressed_invites WHERE session_id = $1")
            .bind(session_id).fetch_one(&pool).await.unwrap();
        assert_eq!(suppressed, 0);
    }

    #[tokio::test]
    async fn an_unaccepted_stranger_sees_no_participant_names() {
        let pool = test_pool_or_skip!();
        let (host, stranger, session_id) = direct_session_with_stranger(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by) VALUES ($1, $2, $3)")
            .bind(session_id).bind(stranger).bind(host).execute(&pool).await.unwrap();

        record_participant(&pool, session_id, host, Uuid::new_v4()).await;

        let Json(sessions) = list_active_sessions(State(pool.clone()), Extension(AuthUser(stranger))).await.unwrap();
        let row = sessions.iter().find(|s| s.id == session_id).expect("the knock must be listed");
        assert!(row.connection_name.is_none());
        assert!(row.participants.is_empty(), "D7 leaks a handle, never who is already in the room");
        assert_eq!(row.participant_count, 0);

        // Accepting un-redacts the whole row, participants included.
        sqlx::query("UPDATE terminal_session_invitees SET accepted_at = now() WHERE session_id = $1 AND user_id = $2")
            .bind(session_id).bind(stranger).execute(&pool).await.unwrap();
        let Json(sessions) = list_active_sessions(State(pool), Extension(AuthUser(stranger))).await.unwrap();
        let row = sessions.iter().find(|s| s.id == session_id).unwrap();
        assert_eq!(row.participant_count, 1);
    }

    #[tokio::test]
    async fn the_listing_reads_participants_and_key_from_the_database() {
        let pool = test_pool_or_skip!();
        let (host, mate, session_id) = direct_session_with_teammate(&pool).await;
        sqlx::query("INSERT INTO terminal_session_invitees (session_id, user_id, invited_by, accepted_at) VALUES ($1, $2, $3, now())")
            .bind(session_id).bind(mate).bind(host).execute(&pool).await.unwrap();
        sqlx::query("UPDATE terminal_sessions SET host_public_key = 'key-at-share-time' WHERE id = $1")
            .bind(session_id).execute(&pool).await.unwrap();
        for user in [host, mate] {
            record_participant(&pool, session_id, user, Uuid::new_v4()).await;
        }

        let Json(sessions) = list_active_sessions(State(pool.clone()), Extension(AuthUser(mate))).await.unwrap();

        let row = sessions.iter().find(|s| s.id == session_id).expect("listed without any live state in memory");
        assert_eq!(row.host_public_key, "key-at-share-time");
        assert_eq!(row.participant_count, 2);
        let mut attached: Vec<Uuid> = row.participants.iter().map(|p| p.user_id).collect();
        let mut expected = vec![host, mate];
        attached.sort();
        expected.sort();
        assert_eq!(attached, expected);
    }

    #[tokio::test]
    async fn the_participant_handle_comes_from_the_database_not_the_caller() {
        let pool = test_pool_or_skip!();
        let user = seed_user(&pool).await;
        // Handles are unique and never recycled, so a fixed literal collides
        // on a second run against a persistent test database.
        let handle = crate::test_support::unique_handle("merry-quartz");

        sqlx::query("UPDATE users SET handle = $1 WHERE id = $2")
            .bind(&handle)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();

        // The caller cannot influence this value: there is no argument for them to set.
        let resolved = resolve_participant_handle(&pool, user).await;
        assert_eq!(resolved, handle);
    }

    #[tokio::test]
    async fn an_unknown_user_resolves_to_its_id_rather_than_failing_the_upgrade() {
        let pool = test_pool_or_skip!();
        let ghost = Uuid::new_v4();
        assert_eq!(resolve_participant_handle(&pool, ghost).await, ghost.to_string());
    }

    #[test]
    fn a_participant_carries_its_handle_in_both_json_keys() {
        let id = Uuid::new_v4();
        let p = Participant::new(id, "merry-quartz-2597".to_string());
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["handle"], "merry-quartz-2597");
        // The alias pre-0.26 clients read. Deleted in 0.27.
        assert_eq!(json["display_name"], "merry-quartz-2597");
    }

    #[tokio::test]
    async fn a_guest_grant_authorizes_the_key_endpoint_and_the_ws_upgrade() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let session = seed_session(&pool, host, "invite_link").await;
        let secret = format!("fake-grant-secret-{}", Uuid::new_v4());

        sqlx::query("UPDATE terminal_sessions SET session_key_bytes = 'fake-key-bytes' WHERE id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();
        crate::session_grants::insert_grant(
            &pool, session, "guest", &secret, None, host, Some(guest),
        )
        .await
        .unwrap();

        let key = get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery {
                invite_token: Some(secret.clone()),
            }),
        )
        .await
        .expect("a guest grant unlocks the raw key");
        assert!(matches!(key, MyKey::Ready(SessionKeyResponse { raw_key: Some(_), .. })));

        assert!(
            is_authorized_participant(
                &pool, session, guest, host, "invite_link", &[], &[],
                Some(secret.as_str()),
            )
            .await
        );
    }

    #[tokio::test]
    async fn a_revoked_guest_grant_stops_authorizing() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let other_guest = seed_user(&pool).await;
        let session = seed_session(&pool, host, "invite_link").await;
        let revoked_secret = format!("fake-grant-secret-{}", Uuid::new_v4());
        let live_secret = format!("fake-grant-secret-{}", Uuid::new_v4());

        crate::session_grants::insert_grant(
            &pool, session, "guest", &revoked_secret, None, host, Some(guest),
        )
        .await
        .unwrap();
        crate::session_grants::insert_grant(
            &pool, session, "guest", &live_secret, None, host, Some(other_guest),
        )
        .await
        .unwrap();

        // Revoke by secret_hash, not by session: proves the per-guest grant
        // this design exists for, not "revoking the session locks everyone out".
        sqlx::query("UPDATE terminal_session_grants SET revoked_at = now() WHERE secret_hash = $1")
            .bind(crate::session_grants::hash_secret(&revoked_secret))
            .execute(&pool)
            .await
            .unwrap();

        assert!(
            !is_authorized_participant(
                &pool, session, guest, host, "invite_link", &[], &[],
                Some(revoked_secret.as_str()),
            )
            .await,
            "revoking one guest's grant must lock that guest out"
        );
        assert!(
            is_authorized_participant(
                &pool, session, other_guest, host, "invite_link", &[], &[],
                Some(live_secret.as_str()),
            )
            .await,
            "a different guest's grant on the same session must keep working"
        );
    }

    #[tokio::test]
    async fn a_short_code_does_not_work_as_an_invite_token() {
        // A guest holding the spoken code must go through /redeem — resolving
        // it directly would skip minting a guest row and bypass that
        // endpoint's own rate limiter.
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let session = seed_session(&pool, host, "invite_link").await;

        sqlx::query("UPDATE terminal_sessions SET session_key_bytes = 'fake-key-bytes' WHERE id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();

        let (code, _) = crate::session_grants::rotate_short_code(&pool, session, host)
            .await
            .unwrap();
        let normalized = crate::session_grants::normalize_short_code(&code).unwrap();

        // SessionKeyResponse derives only Serialize, so unwrap_err() (which
        // requires Ok: Debug) doesn't compile here; match on Err directly.
        let res = get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery {
                invite_token: Some(normalized.clone()),
            }),
        )
        .await;
        assert!(matches!(res, Err(StatusCode::FORBIDDEN)));

        assert!(
            !is_authorized_participant(
                &pool, session, guest, host, "invite_link", &[], &[],
                Some(normalized.as_str()),
            )
            .await
        );

        // The secret minted by an actual redemption of that same code succeeds
        // at both.
        let Json(redeemed) = crate::routes::session_codes::redeem_code(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            Extension(crate::rate_limit::RedeemRateLimiter(
                crate::rate_limit::RateLimiter::new(20, std::time::Duration::from_secs(3600)),
            )),
            Json(crate::routes::session_codes::RedeemRequest { code }),
        )
        .await
        .unwrap();

        let key = get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery {
                invite_token: Some(redeemed.invite_token.clone()),
            }),
        )
        .await
        .expect("the redeemed secret must unlock the key endpoint");
        assert!(matches!(key, MyKey::Ready(SessionKeyResponse { raw_key: Some(_), .. })));

        assert!(
            is_authorized_participant(
                &pool, session, guest, host, "invite_link", &[], &[],
                Some(redeemed.invite_token.as_str()),
            )
            .await
        );
    }

    #[tokio::test]
    async fn an_ended_session_is_not_found_regardless_of_the_token() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let session = seed_session(&pool, host, "invite_link").await;
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();

        let res = get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery {
                invite_token: Some(format!("fake-token-{}", Uuid::new_v4())),
            }),
        )
        .await;
        assert!(matches!(res, Err(StatusCode::NOT_FOUND)));
    }

    #[tokio::test]
    async fn a_live_session_with_a_wrong_token_is_forbidden_not_not_found() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let session = seed_session(&pool, host, "invite_link").await;
        sqlx::query("UPDATE terminal_sessions SET session_key_bytes = 'fake-key-bytes' WHERE id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();

        let res = get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(guest)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery {
                invite_token: Some(format!("fake-wrong-token-{}", Uuid::new_v4())),
            }),
        )
        .await;
        assert!(matches!(res, Err(StatusCode::FORBIDDEN)));
    }

    async fn link_session_with_grant(pool: &PgPool, host: Uuid) -> (Uuid, String) {
        let session = seed_session(pool, host, "invite_link").await;
        let token = format!("fake-link-token-{}", Uuid::new_v4());
        crate::session_grants::insert_grant(pool, session, "legacy_token", &token, None, host, None)
            .await
            .unwrap();
        (session, token)
    }

    async fn my_key(pool: &PgPool, session: Uuid, user: Uuid, token: &str) -> Result<MyKey, StatusCode> {
        get_my_session_key(
            State(pool.clone()),
            Extension(AuthUser(user)),
            axum::extract::Path(session),
            axum::extract::Query(GetKeyQuery { invite_token: Some(token.to_string()) }),
        )
        .await
    }

    async fn invitee_row_exists(pool: &PgPool, session: Uuid, user: Uuid) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM terminal_session_invitees WHERE session_id = $1 AND user_id = $2)",
        )
        .bind(session)
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn stored_key_bytes(pool: &PgPool, session: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT session_key_bytes FROM terminal_sessions WHERE id = $1")
            .bind(session)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_link_session_without_stored_bytes_answers_pending_not_a_raw_key() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let (session, token) = link_session_with_grant(&pool, host).await;

        let key = my_key(&pool, session, guest, &token).await.expect("a valid grant is not refused");

        assert!(matches!(key, MyKey::Pending));
        assert_eq!(key.into_response().status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn the_hosts_wrapping_for_an_admitted_link_guest_is_served_to_that_guest() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        let (session, token) = link_session_with_grant(&pool, host).await;
        sqlx::query("UPDATE users SET allow_stranger_invites = FALSE WHERE id = $1")
            .bind(guest)
            .execute(&pool)
            .await
            .unwrap();

        assert!(crate::session_grants::record_link_guest(&pool, session, guest, &token).await.unwrap());
        let outcome = grant_invitee(&pool, &notifier, &knocks(), session, host, guest, "wrapped-for-guest")
            .await
            .unwrap();

        assert_eq!(outcome, GrantOutcome::Granted, "the guest asked to join, so stranger opt-out does not apply");
        assert!(!invitee_row_exists(&pool, session, guest).await, "a link guest is admitted by the grant alone");
        let MyKey::Ready(key) = my_key(&pool, session, guest, &token).await.unwrap() else {
            panic!("the wrapped key is ready");
        };
        assert_eq!(key.wrapped_key.as_deref(), Some("wrapped-for-guest"));
        assert!(key.raw_key.is_none());
    }

    #[tokio::test]
    async fn inviting_someone_without_a_live_link_grant_stays_an_ordinary_invite() {
        let pool = test_pool_or_skip!();
        let notifier = SyncNotifier::new();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let revoked_guest = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        add_member(&pool, team, host).await;
        add_member(&pool, team, mate).await;
        add_member(&pool, team, revoked_guest).await;
        let (session, token) = link_session_with_grant(&pool, host).await;

        crate::session_grants::record_link_guest(&pool, session, revoked_guest, &token).await.unwrap();
        sqlx::query("UPDATE terminal_session_grants SET revoked_at = now() WHERE session_id = $1")
            .bind(session)
            .execute(&pool)
            .await
            .unwrap();

        for user in [mate, revoked_guest] {
            grant_invitee(&pool, &notifier, &knocks(), session, host, user, "wrapped").await.unwrap();
            assert!(invitee_row_exists(&pool, session, user).await);
        }
    }

    #[tokio::test]
    async fn ending_a_session_either_way_drops_its_stored_key() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let ended = seed_session(&pool, host, "invite_link").await;
        let disconnected = seed_session(&pool, host, "invite_link").await;
        for session in [ended, disconnected] {
            sqlx::query("UPDATE terminal_sessions SET session_key_bytes = 'fake-key-bytes' WHERE id = $1")
                .bind(session)
                .execute(&pool)
                .await
                .unwrap();
        }
        let (notifier, manager) = harness();

        end_session(
            State(pool.clone()),
            Extension(AuthUser(host)),
            Extension(notifier.clone()),
            axum::extract::Path(ended),
        )
        .await
        .unwrap();
        manager.insert_test_session(disconnected, host).await;
        let (tx, _) = tokio::sync::broadcast::channel(BROADCAST_CAPACITY);
        cleanup_participant(&SessionOwner::for_test(&pool, &manager, &notifier), disconnected, host, &tx, Uuid::nil()).await;

        assert_eq!(stored_key_bytes(&pool, ended).await, None);
        assert_eq!(stored_key_bytes(&pool, disconnected).await, None);
    }

    #[tokio::test]
    async fn the_backfill_clears_ended_sessions_and_spares_live_ones() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let ended = seed_session(&pool, host, "invite_link").await;
        let live = seed_session(&pool, host, "invite_link").await;
        sqlx::query("UPDATE terminal_sessions SET session_key_bytes = 'fake-key-bytes' WHERE id = ANY($1)")
            .bind(vec![ended, live])
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE terminal_sessions SET ended_at = now() WHERE id = $1")
            .bind(ended)
            .execute(&pool)
            .await
            .unwrap();

        sqlx::raw_sql(include_str!("../../migrations/054_clear_ended_session_keys.sql"))
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(stored_key_bytes(&pool, ended).await, None);
        assert_eq!(stored_key_bytes(&pool, live).await.as_deref(), Some("fake-key-bytes"));
    }
}

#[cfg(test)]
mod guest_cap_tests {
    use super::*;
    use crate::test_pool_or_skip;
    use crate::test_support::{add_member, seed_team, seed_user, set_user_tier, BillingMode};

    async fn host_with_teams_seat(pool: &PgPool) -> Uuid {
        let host = seed_user(pool).await;
        let owner = seed_user(pool).await;
        set_user_tier(pool, owner, "teams").await;
        let team = seed_team(pool, owner).await;
        add_member(pool, team, owner).await;
        add_member(pool, team, host).await;
        host
    }

    #[tokio::test]
    async fn guest_cap_on_personal_share_uses_hosts_seat_plan() {
        let pool = test_pool_or_skip!();
        let _mode = BillingMode::hosted();
        let host = host_with_teams_seat(&pool).await;
        assert_eq!(guest_cap_for(&pool, None, host).await, 10);
    }

    #[tokio::test]
    async fn guest_cap_on_vault_share_uses_vault_owner() {
        let pool = test_pool_or_skip!();
        let _mode = BillingMode::hosted();
        let host = host_with_teams_seat(&pool).await;
        let free_owner = seed_user(&pool).await;
        assert_eq!(guest_cap_for(&pool, Some(free_owner), host).await, 0);
        let biz_owner = seed_user(&pool).await;
        set_user_tier(&pool, biz_owner, "business").await;
        assert_eq!(guest_cap_for(&pool, Some(biz_owner), host).await, 50);
    }
}

#[cfg(test)]
mod live_revoke_tests {
    use super::*;
    use crate::permissions::{PERM_JOIN_TERMINAL_SESSION, PERM_START_TERMINAL_SESSION};
    use crate::sync_notifier::SyncNotifier;
    use crate::test_pool_or_skip;
    use crate::test_support::{
        add_member, eventually, member_with_role, seed_session, seed_team, seed_user, serve_terminals, session_bus, session_row,
        set_owner, set_user_tier, two_instances, BillingMode, SessionRow, TerminalServer,
    };
    use crate::shutdown::Drain;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

    /// A notifier whose commands reach `manager`, as the owner's bus consumer delivers them.
    fn bus(pool: &PgPool, manager: &TerminalManager) -> SyncNotifier {
        session_bus(pool, manager, Uuid::new_v4())
    }

    async fn serve(pool: PgPool, manager: TerminalManager) -> (std::net::SocketAddr, Drain) {
        serve_on(pool, manager, Instance::renewed(None)).await
    }

    async fn serve_on(pool: PgPool, manager: TerminalManager, instance: Arc<Instance>) -> (std::net::SocketAddr, Drain) {
        let server = serve_terminals(&pool, manager, |_| instance).await;
        (server.public, server.drain)
    }

    async fn try_connect(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid) -> Option<Client> {
        try_connect_with(addr, session_id, user, "").await
    }

    async fn open(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid, query: &str) -> Client {
        let token = crate::auth::jwt::create_access_token(user, crate::auth::jwt::PlanClaims::own("business"), None, false, false, false, true, None).unwrap();
        let url = format!("ws://{addr}/v1/terminal-sessions/{session_id}/ws?token={token}{query}");
        tokio_tungstenite::connect_async(url).await.unwrap().0
    }

    /// An admitted socket's opening frames: the participant list, then the control state, which it returns.
    async fn joined(ws: &mut Client) -> Option<serde_json::Value> {
        next_of_type(ws, "participant_list").await?;
        next_of_type(ws, "control_update").await
    }

    async fn try_connect_with(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid, query: &str) -> Option<Client> {
        let mut ws = open(addr, session_id, user, query).await;
        joined(&mut ws).await.map(|_| ws)
    }

    async fn connect(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid) -> Client {
        try_connect(addr, session_id, user).await.expect("admitted")
    }

    /// Every frame up to and including the next of `kind`; `None` once the server closes the socket.
    async fn frames_through(ws: &mut Client, kind: &str) -> Option<Vec<serde_json::Value>> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut seen = Vec::new();
            while let Some(Ok(frame)) = ws.next().await {
                let WsMessage::Text(text) = frame else { continue };
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                let done = value["type"] == kind;
                seen.push(value);
                if done {
                    return Some(seen);
                }
            }
            None
        })
        .await
        .expect("timed out waiting for a frame")
    }

    async fn next_of_type(ws: &mut Client, kind: &str) -> Option<serde_json::Value> {
        frames_through(ws, kind).await.and_then(|mut seen| seen.pop())
    }

    async fn assert_evicted(guest: &mut Client) {
        let ended = next_of_type(guest, "session_ended").await.expect("evicted guest is told the session ended");
        assert_eq!(ended["reason"], "access_revoked");
        assert!(next_of_type(guest, "output").await.is_none(), "the server closes the evicted socket");
    }

    async fn assert_still_relayed(host: &mut Client, guest: &mut Client) {
        host.send(WsMessage::Text(r#"{"type":"output","data":"still-here"}"#.into())).await.unwrap();
        let frame = next_of_type(guest, "output").await.expect("guest keeps receiving output");
        assert_eq!(frame["data"], "still-here");
    }

    async fn leave_team(pool: &PgPool, manager: &TerminalManager, team: Uuid, user: Uuid) {
        sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
            .bind(team)
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
        revoke_grants_for_departed_members(pool, &bus(pool, manager), &[user]).await.unwrap();
    }

    /// Host on a Teams plan with a live `direct` session `mate` is invited to.
    async fn direct_session_inviting(
        pool: &PgPool,
        teams: &[Uuid],
        host: Uuid,
        mate: Uuid,
    ) -> (TerminalManager, Uuid, std::net::SocketAddr, Drain) {
        let manager = TerminalManager::new();
        let (session_id, addr, drain) = direct_session_on(pool, teams, host, mate, manager.clone(), false).await;
        (manager, session_id, addr, drain)
    }

    /// Host on a Teams plan with a `direct` session `mate` is invited to, held by `manager`; `owned` records
    /// the serving instance as its owner.
    async fn direct_session_on(
        pool: &PgPool,
        teams: &[Uuid],
        host: Uuid,
        mate: Uuid,
        manager: TerminalManager,
        owned: bool,
    ) -> (Uuid, std::net::SocketAddr, Drain) {
        let session_id = direct_session_rows(pool, teams, host, mate).await;
        manager.insert_test_session(session_id, host).await;
        let instance = Instance::renewed(None);
        if owned {
            set_owner(pool, session_id, Some(instance.id())).await;
        }
        let (addr, drain) = serve_on(pool.clone(), manager, instance).await;
        (session_id, addr, drain)
    }

    async fn direct_session_rows(pool: &PgPool, teams: &[Uuid], host: Uuid, mate: Uuid) -> Uuid {
        set_user_tier(pool, host, "teams").await;
        for team in teams {
            add_member(pool, *team, host).await;
            add_member(pool, *team, mate).await;
        }
        let session_id = seed_session(pool, host, "direct").await;
        invite(pool, &TerminalManager::new(), session_id, host, mate).await;
        session_id
    }

    async fn invite(pool: &PgPool, manager: &TerminalManager, session_id: Uuid, host: Uuid, mate: Uuid) {
        grant_invitee(pool, &bus(pool, manager), &crate::test_support::default_knock_limiter(), session_id, host, mate, "wrapped")
            .await
            .unwrap();
    }


    async fn direct_session_with_joined_mate(
        pool: &PgPool,
        teams: &[Uuid],
        host: Uuid,
        mate: Uuid,
    ) -> (TerminalManager, Uuid, Client, Client) {
        let (manager, session_id, addr, _) = direct_session_inviting(pool, teams, host, mate).await;
        let host_ws = connect(addr, session_id, host).await;
        let mate_ws = connect(addr, session_id, mate).await;
        (manager, session_id, host_ws, mate_ws)
    }

    const BAN: &str = "UPDATE users SET is_banned = TRUE WHERE id = $1";
    const SOFT_DELETE: &str = "UPDATE users SET deleted_at = now() WHERE id = $1";
    const HARD_DELETE: &str = "DELETE FROM users WHERE id = $1";

    async fn lose_account(pool: &PgPool, user: Uuid, how: &str) {
        sqlx::query(how).bind(user).execute(pool).await.unwrap();
    }

    async fn losing_the_account_drops_the_invitees_live_socket(how: &str) {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, _, _host_ws, mut mate_ws) = direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        lose_account(&pool, mate, how).await;
        manager.recheck_sessions(None).await;

        assert_evicted(&mut mate_ws).await;
    }

    #[tokio::test]
    async fn banning_an_invitee_drops_their_live_socket() {
        losing_the_account_drops_the_invitees_live_socket(BAN).await;
    }

    #[tokio::test]
    async fn soft_deleting_an_invitee_drops_their_live_socket() {
        losing_the_account_drops_the_invitees_live_socket(SOFT_DELETE).await;
    }

    #[tokio::test]
    async fn hard_deleting_an_invitee_drops_their_live_socket() {
        losing_the_account_drops_the_invitees_live_socket(HARD_DELETE).await;
    }

    #[tokio::test]
    async fn a_banned_host_is_dropped_too() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, _, mut host_ws, _mate_ws) = direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        lose_account(&pool, host, BAN).await;
        manager.recheck_sessions(None).await;

        assert_evicted(&mut host_ws).await;
    }

    #[tokio::test]
    async fn an_old_host_drain_ends_as_today() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, session_id, addr, drain) = direct_session_inviting(&pool, &[team], host, mate).await;
        let mut host_ws = connect(addr, session_id, host).await;
        let mut mate_ws = connect(addr, session_id, mate).await;

        drain.begin();

        for ws in [&mut host_ws, &mut mate_ws] {
            let ended = next_of_type(ws, "session_ended").await.expect("told the session ended");
            assert_eq!(ended["reason"], "server_restart");
            let close = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await.unwrap();
            let Some(Ok(WsMessage::Close(Some(frame)))) = close else { panic!("expected a close frame, got {close:?}") };
            assert_eq!(u16::from(frame.code), 1012);
        }
        let manager = &manager;
        eventually("the host's cleanup ends the session", || async move {
            !manager.sessions.lock().await.contains_key(&session_id)
        })
        .await;
        let ended_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT ended_at FROM terminal_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(ended_at.is_some(), "a drained session must not stay live in the database");
    }

    #[tokio::test]
    async fn a_banned_invitee_cannot_join_with_an_unexpired_token() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (_manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        let _host_ws = connect(addr, session_id, host).await;

        lose_account(&pool, mate, BAN).await;

        assert!(try_connect(addr, session_id, mate).await.is_none());
    }

    #[tokio::test]
    async fn removing_a_member_drops_their_live_socket() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, _, mut host_ws, mut mate_ws) = direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        leave_team(&pool, &manager, team, mate).await;

        assert_evicted(&mut mate_ws).await;
        let left = next_of_type(&mut host_ws, "participant_left").await.unwrap();
        assert_eq!(left["user_id"], mate.to_string());
    }

    #[tokio::test]
    async fn a_member_who_still_shares_a_team_keeps_their_live_socket() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team_a = seed_team(&pool, host).await;
        let team_b = seed_team(&pool, host).await;
        let (manager, _, mut host_ws, mut mate_ws) =
            direct_session_with_joined_mate(&pool, &[team_a, team_b], host, mate).await;

        leave_team(&pool, &manager, team_a, mate).await;

        assert_still_relayed(&mut host_ws, &mut mate_ws).await;
    }

    struct Rejoined {
        manager: TerminalManager,
        session_id: Uuid,
        mate: Uuid,
        host: Client,
        stale: Client,
        /// The rejoined socket and the control state it was sent on joining.
        rejoined: Option<(Client, serde_json::Value)>,
    }

    /// Pro host, so one guest; `mate`, holding control, joins again while the first socket is still open, as after a
    /// network change.
    async fn rejoin_on_a_pro_plan(pool: &PgPool) -> Rejoined {
        let host = seed_user(pool).await;
        let mate = seed_user(pool).await;
        let team = seed_team(pool, host).await;
        let (manager, session_id, addr, _) = direct_session_inviting(pool, &[team], host, mate).await;
        set_user_tier(pool, host, "pro").await;
        let mut host_ws = connect(addr, session_id, host).await;
        let mut stale = connect(addr, session_id, mate).await;
        grant(&mut host_ws, &mut stale, mate).await;
        next_of_type(&mut host_ws, "control_update").await.expect("the host hears the grant");
        let mut ws = open(addr, session_id, mate, "").await;
        let rejoined = joined(&mut ws).await.map(|control| (ws, control));
        Rejoined { manager, session_id, mate, host: host_ws, stale, rejoined }
    }

    #[tokio::test]
    async fn a_guest_rejoining_on_a_capped_plan_replaces_their_stale_entry() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let Rejoined { rejoined, .. } = rejoin_on_a_pro_plan(&pool).await;
        assert!(rejoined.is_some(), "the cap must not count the guest's own stale socket");
    }

    #[tokio::test]
    async fn a_rejoined_guest_is_told_they_still_hold_control() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let Rejoined { mate, rejoined, .. } = rejoin_on_a_pro_plan(&pool).await;
        let (_, control) = rejoined.expect("the rejoin is admitted");
        assert_eq!(control["holder"], mate.to_string());
    }

    #[tokio::test]
    async fn a_stale_guest_socket_closing_late_leaves_the_rejoined_one_alone() {
        let pool = test_pool_or_skip!();
        let _billing = BillingMode::hosted();
        let Rejoined { manager, session_id, mate, mut host, mut stale, rejoined } = rejoin_on_a_pro_plan(&pool).await;
        let (mut rejoined, _) = rejoined.expect("the rejoin is admitted");

        stale.send(WsMessage::Close(None)).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async { while stale.next().await.is_some() {} })
            .await
            .expect("the server closes the stale socket");
        // Nothing to wait on: the stale socket's cleanup must do nothing, so give it time to.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let attached = manager.sessions.lock().await.get(&session_id).is_some_and(|s| {
            s.direct.contains_key(&mate) && s.participants.contains_key(&mate) && s.control_holder == mate
        });
        assert!(attached, "the rejoined socket keeps its entries and control");
        assert_still_relayed(&mut host, &mut rejoined).await;
        send_json(&mut host, serde_json::json!({"type": "grant_control", "target_user_id": mate})).await;
        let seen = frames_through(&mut host, "control_update").await.expect("the host hears the grant");
        assert!(
            !seen.iter().any(|f| f["type"] == "participant_left" && f["user_id"] == mate.to_string()),
            "the stale socket closing must not announce the guest left: {seen:?}"
        );
        assert_eq!(seen.last().unwrap()["holder"], mate.to_string(), "nothing handed control back first: {seen:?}");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM terminal_session_participants WHERE session_id = $1 AND user_id = $2")
            .bind(session_id)
            .bind(mate)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1, "the rejoined guest's participant row stays");
    }

    #[tokio::test]
    async fn uninviting_drops_the_live_socket() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, session_id, _host_ws, mut mate_ws) =
            direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        uninvite_inner(&pool, &bus(&pool, &manager), session_id, host, mate).await.unwrap();

        assert_evicted(&mut mate_ws).await;
    }

    #[tokio::test]
    async fn deleting_the_only_shared_team_drops_the_live_socket() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, session_id, _host_ws, mut mate_ws) =
            direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        let res = crate::routes::teams::delete_team(
            State(pool.clone()),
            Extension(crate::auth::AuthUser(host)),
            Extension(bus(&pool, &manager)),
            axum::extract::Path(team),
        )
        .await;
        assert!(res.is_ok());

        assert_evicted(&mut mate_ws).await;
        let grants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM terminal_session_invitees WHERE session_id = $1")
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(grants, 0);
    }

    struct VaultSession {
        manager: TerminalManager,
        team: Uuid,
        host: Uuid,
        mate: Uuid,
        session_id: Uuid,
        addr: std::net::SocketAddr,
        host_ws: Client,
        mate_ws: Client,
    }

    /// Host on a Teams plan sharing a `vault` session that `mate` joined through a Join role.
    async fn vault_session_with_joined_mate(pool: &PgPool) -> VaultSession {
        let host = seed_user(pool).await;
        set_user_tier(pool, host, "teams").await;
        let team = seed_team(pool, host).await;
        add_member(pool, team, host).await;
        let starter = crate::test_support::seed_role(pool, team, "starter", PERM_START_TERMINAL_SESSION | crate::permissions::PERM_VIEW).await;
        crate::test_support::assign_role(pool, team, host, starter).await;
        let mate = member_with_role(pool, team, PERM_JOIN_TERMINAL_SESSION).await;
        let session_id = seed_session(pool, host, "vault").await;
        let manager = TerminalManager::new();
        manager.insert_test_session(session_id, host).await;
        {
            let mut sessions = manager.sessions.lock().await;
            let state = sessions.get_mut(&session_id).unwrap();
            state.visibility = "vault".to_string();
            state.vault_ids = vec![team];
        }
        let (addr, _) = serve(pool.clone(), manager.clone()).await;
        let host_ws = connect(addr, session_id, host).await;
        let mate_ws = connect(addr, session_id, mate).await;
        VaultSession { manager, team, host, mate, session_id, addr, host_ws, mate_ws }
    }

    #[tokio::test]
    async fn leaving_a_vault_sessions_team_drops_the_live_socket() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;

        leave_team(&pool, &s.manager, s.team, s.mate).await;

        assert_evicted(&mut s.mate_ws).await;
    }

    #[tokio::test]
    async fn a_company_sign_in_that_runs_out_keeps_an_open_guest_and_refuses_a_new_one() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(s.session_id).bind(s.team).execute(&pool).await.unwrap();

        crate::test_support::require_company_sign_in(&pool, s.team).await;
        s.manager.recheck_sessions(Some(s.team)).await;

        assert_still_relayed(&mut s.host_ws, &mut s.mate_ws).await;
        assert!(try_connect(s.addr, s.session_id, s.mate).await.is_none());
        assert!(!may_see_session(&pool, s.mate, s.session_id).await);
        assert!(vaults_closed_to(&pool, s.session_id, s.mate).await.unwrap());
        assert!(!vaults_closed_to(&pool, s.session_id, s.host).await.unwrap());
        assert!(try_connect(s.addr, s.session_id, s.host).await.is_some());
    }

    async fn assert_session_ended_for_everyone(pool: &PgPool, s: &mut VaultSession) {
        assert_evicted(&mut s.host_ws).await;
        next_of_type(&mut s.mate_ws, "session_ended").await.expect("the guest is told the session ended");
        let (manager, session_id) = (&s.manager, s.session_id);
        eventually("the session leaves memory", || async move {
            !manager.sessions.lock().await.contains_key(&session_id)
        })
        .await;
        let ended: bool = sqlx::query_scalar("SELECT ended_at IS NOT NULL FROM terminal_sessions WHERE id = $1")
            .bind(s.session_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(ended, "the session must not stay listed to teammates");
    }

    #[tokio::test]
    async fn removing_the_host_from_the_team_ends_their_vault_session() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;

        leave_team(&pool, &s.manager, s.team, s.host).await;

        assert_session_ended_for_everyone(&pool, &mut s).await;
    }

    #[tokio::test]
    async fn stripping_start_from_the_host_ends_their_vault_session_on_recheck() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;

        sqlx::query("DELETE FROM team_member_roles tmr USING team_roles tr \
                      WHERE tr.id = tmr.role_id AND tmr.team_id = $1 AND tmr.user_id = $2 AND tr.name = 'starter'")
            .bind(s.team)
            .bind(s.host)
            .execute(&pool)
            .await
            .unwrap();
        s.manager.recheck_sessions(Some(s.team)).await;

        assert_session_ended_for_everyone(&pool, &mut s).await;
    }

    #[tokio::test]
    async fn a_host_who_keeps_start_keeps_their_vault_session_on_recheck() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;

        s.manager.recheck_sessions(Some(s.team)).await;

        assert_still_relayed(&mut s.host_ws, &mut s.mate_ws).await;
    }

    #[tokio::test]
    async fn stripping_join_from_a_role_drops_the_live_socket_on_recheck() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;

        sqlx::query(
            "UPDATE team_roles SET permissions = $3 WHERE team_id = $1 \
               AND id IN (SELECT role_id FROM team_member_roles WHERE team_id = $1 AND user_id = $2)",
        )
        .bind(s.team)
        .bind(s.mate)
        .bind(crate::permissions::PERM_VIEW)
        .execute(&pool)
        .await
        .unwrap();
        s.manager.recheck_sessions(Some(s.team)).await;

        assert_evicted(&mut s.mate_ws).await;
    }

    #[tokio::test]
    async fn hiding_the_shared_host_drops_the_live_socket_on_recheck() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;
        set_user_tier(&pool, s.host, "business").await;
        let object_id = format!("conn-{}", Uuid::new_v4());
        share_vault_session_on(&pool, &s, &object_id).await;
        s.manager.recheck_sessions(Some(s.team)).await;
        assert_still_relayed(&mut s.host_ws, &mut s.mate_ws).await;

        let hidden = crate::test_support::seed_rule_set(
            &pool,
            s.team,
            s.host,
            &[("everyone", None, 0, crate::permissions::PERM_VIEW), ("member", Some(s.host), crate::permissions::PERM_VIEW, 0)],
        )
        .await;
        crate::test_support::point_object(&pool, s.team, &object_id, Some(hidden)).await;
        s.manager.recheck_sessions(Some(s.team)).await;

        assert_evicted(&mut s.mate_ws).await;
    }

    async fn share_vault_session_on(pool: &PgPool, s: &VaultSession, object_id: &str) {
        crate::test_support::seed_team_object(pool, s.team, s.host, object_id, "connection").await;
        sqlx::query("UPDATE terminal_sessions SET connection_object_id = $2 WHERE id = $1")
            .bind(s.session_id)
            .bind(object_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(s.session_id)
            .bind(s.team)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn hiding_the_shared_host_from_its_host_ends_their_vault_session() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;
        let object_id = format!("conn-{}", Uuid::new_v4());
        share_vault_session_on(&pool, &s, &object_id).await;
        s.manager.recheck_sessions(Some(s.team)).await;
        assert_still_relayed(&mut s.host_ws, &mut s.mate_ws).await;

        let hidden = crate::test_support::seed_rule_set(
            &pool,
            s.team,
            s.host,
            &[("everyone", None, 0, crate::permissions::PERM_VIEW)],
        )
        .await;
        crate::test_support::point_object(&pool, s.team, &object_id, Some(hidden)).await;
        s.manager.recheck_sessions(Some(s.team)).await;

        assert_session_ended_for_everyone(&pool, &mut s).await;
    }

    #[tokio::test]
    async fn removing_the_host_from_one_of_two_vaults_ends_their_vault_session() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;
        let other = seed_team(&pool, s.host).await;
        add_member(&pool, other, s.host).await;
        let starter = crate::test_support::seed_role(&pool, other, "starter", PERM_START_TERMINAL_SESSION | crate::permissions::PERM_VIEW).await;
        crate::test_support::assign_role(&pool, other, s.host, starter).await;
        s.manager.sessions.lock().await.get_mut(&s.session_id).unwrap().vault_ids.push(other);

        leave_team(&pool, &s.manager, s.team, s.host).await;

        assert_session_ended_for_everyone(&pool, &mut s).await;
    }

    async fn send_json(ws: &mut Client, frame: serde_json::Value) {
        ws.send(WsMessage::Text(frame.to_string().into())).await.unwrap();
    }

    async fn joined_mate(pool: &PgPool) -> (TerminalManager, Uuid, Uuid, Uuid, Client, Client) {
        let host = seed_user(pool).await;
        let mate = seed_user(pool).await;
        let team = seed_team(pool, host).await;
        let (manager, session_id, host_ws, mate_ws) = direct_session_with_joined_mate(pool, &[team], host, mate).await;
        (manager, session_id, host, mate, host_ws, mate_ws)
    }

    async fn grant(host_ws: &mut Client, mate_ws: &mut Client, mate: Uuid) {
        send_json(host_ws, serde_json::json!({"type": "grant_control", "target_user_id": mate})).await;
        let update = next_of_type(mate_ws, "control_update").await.unwrap();
        assert_eq!(update["holder"], mate.to_string());
    }

    // The guest's frames are handled in order, so the request_control echo proves the input was already dropped.
    async fn assert_input_dropped(host_ws: &mut Client, mate_ws: &mut Client) {
        send_json(mate_ws, serde_json::json!({"type": "input", "data": "rm -rf ~"})).await;
        send_json(mate_ws, serde_json::json!({"type": "request_control"})).await;
        let seen = frames_through(host_ws, "control_update").await.unwrap();
        assert!(seen.iter().all(|f| f["type"] != "input"), "input from a guest without control was relayed: {seen:?}");
    }

    #[tokio::test]
    async fn a_guest_without_control_cannot_type_into_the_host() {
        let pool = test_pool_or_skip!();
        let (_, _, _, _, mut host_ws, mut mate_ws) = joined_mate(&pool).await;

        assert_input_dropped(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn a_granted_guest_can_type_until_control_is_revoked() {
        let pool = test_pool_or_skip!();
        let (_, _, _, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        grant(&mut host_ws, &mut mate_ws, mate).await;

        send_json(&mut mate_ws, serde_json::json!({"type": "input", "data": "ls"})).await;
        let input = next_of_type(&mut host_ws, "input").await.unwrap();
        assert_eq!((input["from"].as_str(), input["data"].as_str()), (Some(mate.to_string().as_str()), Some("ls")));

        send_json(&mut host_ws, serde_json::json!({"type": "revoke_control"})).await;
        next_of_type(&mut mate_ws, "control_update").await.unwrap();
        next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert_input_dropped(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn only_the_host_can_write_output_or_the_replay_history() {
        let pool = test_pool_or_skip!();
        let (manager, session_id, host, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        grant(&mut host_ws, &mut mate_ws, mate).await;

        send_json(&mut mate_ws, serde_json::json!({"type": "output", "data": "fake prompt"})).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "input", "data": "barrier"})).await;
        let seen = frames_through(&mut host_ws, "input").await.unwrap();
        assert!(seen.iter().all(|f| f["type"] != "output"), "guest output was relayed: {seen:?}");

        send_json(&mut host_ws, serde_json::json!({"type": "output", "data": "real"})).await;
        assert_eq!(next_of_type(&mut mate_ws, "output").await.unwrap()["data"], "real");
        let history: Vec<serde_json::Value> = manager.sessions.lock().await[&session_id]
            .output_history
            .iter()
            .map(|m| serde_json::from_str(m).unwrap())
            .collect();
        assert_eq!(history.len(), 1, "{history:?}");
        assert_eq!(history[0]["from"], host.to_string());
    }

    #[tokio::test]
    async fn a_link_guest_admission_asks_the_host_for_a_key_and_the_grant_answers_the_guest() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let guest = seed_user(&pool).await;
        set_user_tier(&pool, host, "teams").await;
        let session_id = seed_session(&pool, host, "invite_link").await;
        let token = format!("fake-link-token-{}", Uuid::new_v4());
        crate::session_grants::insert_grant(&pool, session_id, "legacy_token", &token, None, host, None)
            .await
            .unwrap();
        let manager = TerminalManager::new();
        manager.insert_test_session(session_id, host).await;
        manager.sessions.lock().await.get_mut(&session_id).unwrap().visibility = "invite_link".to_string();
        let (addr, _) = serve(pool.clone(), manager.clone()).await;

        let mut host_ws = connect(addr, session_id, host).await;
        let mut guest_ws = try_connect_with(addr, session_id, guest, &format!("&invite_token={token}"))
            .await
            .expect("the link admits the guest");

        let request = next_of_type(&mut host_ws, "key_request").await.expect("the host is asked to wrap");
        assert_eq!(request["user_id"], guest.to_string());

        grant_invitee(&pool, &bus(&pool, &manager), &crate::test_support::default_knock_limiter(), session_id, host, guest, "wrapped")
            .await
            .unwrap();

        let seen = frames_through(&mut guest_ws, "key_ready").await.expect("the guest is told the key is ready");
        assert!(seen.iter().all(|f| f["type"] != "key_request"), "only the host sees key requests");
    }

    async fn participant_rows(pool: &PgPool, session_id: Uuid) -> Vec<Uuid> {
        let mut rows: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM terminal_session_participants WHERE session_id = $1")
            .bind(session_id)
            .fetch_all(pool)
            .await
            .unwrap();
        rows.sort();
        rows
    }

    #[tokio::test]
    async fn joining_and_leaving_writes_participant_rows() {
        let pool = test_pool_or_skip!();
        let (_, session_id, host, mate, _host_ws, mut mate_ws) = joined_mate(&pool).await;
        let mut both = vec![host, mate];
        both.sort();
        assert_eq!(participant_rows(&pool, session_id).await, both);

        mate_ws.close(None).await.unwrap();

        let pool = &pool;
        eventually("the guest's row is gone", || async move {
            participant_rows(pool, session_id).await == vec![host]
        })
        .await;
    }

    #[tokio::test]
    async fn a_removed_participant_is_refused_from_the_table() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (_manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        assert!(lists_session(&pool, mate, session_id).await);

        sqlx::query("INSERT INTO terminal_session_removed (session_id, user_id) VALUES ($1, $2)")
            .bind(session_id)
            .bind(mate)
            .execute(&pool)
            .await
            .unwrap();

        assert!(try_connect(addr, session_id, mate).await.is_none());
        assert!(!lists_session(&pool, mate, session_id).await);
    }

    async fn remove(host_ws: &mut Client, target: Uuid) {
        send_json(host_ws, serde_json::json!({"type": "remove_participant", "target_user_id": target})).await;
    }

    async fn assert_removed(ws: &mut Client) {
        let ended = next_of_type(ws, "session_ended").await.expect("the removed participant is told why");
        assert_eq!(ended["reason"], "removed");
    }

    async fn lists_session(pool: &PgPool, user: Uuid, session_id: Uuid) -> bool {
        let Json(rows) = list_active_sessions(State(pool.clone()), Extension(crate::auth::AuthUser(user))).await.unwrap();
        rows.iter().any(|r| r.id == session_id)
    }

    #[tokio::test]
    async fn a_removed_vault_member_is_dropped_and_kept_out() {
        let pool = test_pool_or_skip!();
        let mut s = vault_session_with_joined_mate(&pool).await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(s.session_id)
            .bind(s.team)
            .execute(&pool)
            .await
            .unwrap();
        let viewer = crate::test_support::seed_role(&pool, s.team, "viewer", crate::permissions::PERM_VIEW_TERMINAL_SESSIONS).await;
        crate::test_support::assign_role(&pool, s.team, s.mate, viewer).await;
        assert!(lists_session(&pool, s.mate, s.session_id).await);

        remove(&mut s.host_ws, s.mate).await;

        assert_removed(&mut s.mate_ws).await;
        let left = next_of_type(&mut s.host_ws, "participant_left").await.unwrap();
        assert_eq!(left["user_id"], s.mate.to_string());
        assert!(try_connect(s.addr, s.session_id, s.mate).await.is_none(), "team membership must not readmit them");
        assert!(!lists_session(&pool, s.mate, s.session_id).await);
    }

    #[tokio::test]
    async fn only_the_host_removes_and_never_themself() {
        let pool = test_pool_or_skip!();
        let (_, _, host, _, mut host_ws, mut mate_ws) = joined_mate(&pool).await;

        remove(&mut mate_ws, host).await;
        remove(&mut host_ws, host).await;

        assert_still_relayed(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn inviting_a_removed_person_again_lets_them_back_in() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let mate = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let (manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        let mut host_ws = connect(addr, session_id, host).await;
        let mut mate_ws = connect(addr, session_id, mate).await;

        remove(&mut host_ws, mate).await;
        assert_removed(&mut mate_ws).await;
        assert!(try_connect(addr, session_id, mate).await.is_none());
        let (pool_ref, manager_ref) = (&pool, &manager);
        eventually("the removal has withdrawn the grant", || async move {
            !holds_row(pool_ref, "terminal_session_invitees", session_id, mate).await.unwrap()
        })
        .await;

        let knocks = crate::test_support::default_knock_limiter();
        grant_invitee(&pool, &bus(&pool, &manager), &knocks, session_id, host, mate, "wrapped")
            .await
            .unwrap();
        eventually("the owner has readmitted them", || async move {
            !manager_ref.sessions.lock().await[&session_id].removed.contains(&mate)
        })
        .await;
        assert!(try_connect(addr, session_id, mate).await.is_some());
    }

    #[tokio::test]
    async fn removing_the_requester_withdraws_their_control_request() {
        let pool = test_pool_or_skip!();
        let (_, _, _, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "request_control"})).await;
        assert_eq!(next_of_type(&mut host_ws, "control_update").await.unwrap()["requester"], mate.to_string());

        remove(&mut host_ws, mate).await;

        let update = next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert!(update["requester"].is_null(), "{update:?}");
    }

    #[tokio::test]
    async fn the_holder_hands_control_back_to_the_host() {
        let pool = test_pool_or_skip!();
        let (_, _, host, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        grant(&mut host_ws, &mut mate_ws, mate).await;
        assert_eq!(next_of_type(&mut host_ws, "control_update").await.unwrap()["holder"], mate.to_string());

        send_json(&mut mate_ws, serde_json::json!({"type": "release_control"})).await;

        let update = next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert_eq!(update["holder"], host.to_string());
        assert_input_dropped(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn releasing_control_you_do_not_hold_changes_nothing() {
        let pool = test_pool_or_skip!();
        let (_, _, _, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;

        send_json(&mut mate_ws, serde_json::json!({"type": "release_control"})).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "request_control"})).await;

        let update = next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert_eq!(update["requester"], mate.to_string(), "the release produced no update of its own");
    }

    #[tokio::test]
    async fn removing_the_holder_takes_control_back_at_once() {
        let pool = test_pool_or_skip!();
        let (_, _, host, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        grant(&mut host_ws, &mut mate_ws, mate).await;
        assert_eq!(next_of_type(&mut host_ws, "control_update").await.unwrap()["holder"], mate.to_string());

        remove(&mut host_ws, mate).await;

        let update = next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert_eq!(update["holder"], host.to_string(), "control must not wait for the removed socket to close");
    }

    #[tokio::test]
    async fn control_is_never_granted_to_someone_absent() {
        let pool = test_pool_or_skip!();
        let (_, _, host, mate, mut host_ws, mut mate_ws) = joined_mate(&pool).await;

        send_json(&mut host_ws, serde_json::json!({"type": "grant_control", "target_user_id": Uuid::new_v4()})).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "request_control"})).await;

        let update = next_of_type(&mut host_ws, "control_update").await.unwrap();
        assert_eq!(update["holder"], host.to_string());
        assert_eq!(update["requester"], mate.to_string());
    }

    const RESUME: &str = "&resume=1";
    const RELEASED: SessionRow = SessionRow { ended: false, owner: None, host_gone: true };

    async fn connect_resuming(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid) -> Client {
        try_connect_with(addr, session_id, user, RESUME).await.expect("admitted")
    }

    /// Text frames up to the server's close, and its code; `None` when the connection just ends.
    async fn until_closed(ws: &mut Client) -> (Vec<serde_json::Value>, Option<u16>) {
        closed_within(ws, std::time::Duration::from_secs(5)).await
    }

    async fn closed_within(ws: &mut Client, within: std::time::Duration) -> (Vec<serde_json::Value>, Option<u16>) {
        tokio::time::timeout(within, async {
            let mut seen = Vec::new();
            while let Some(Ok(frame)) = ws.next().await {
                match frame {
                    WsMessage::Text(text) => seen.push(serde_json::from_str(&text).unwrap()),
                    WsMessage::Close(close) => return (seen, close.map(|c| u16::from(c.code))),
                    _ => {}
                }
            }
            (seen, None)
        })
        .await
        .expect("timed out waiting for the close")
    }

    async fn refusal(addr: std::net::SocketAddr, session_id: Uuid, user: Uuid, query: &str) -> Option<u16> {
        until_closed(&mut open(addr, session_id, user, query).await).await.1
    }

    struct Released {
        host: Uuid,
        mate: Uuid,
        session_id: Uuid,
        addr: std::net::SocketAddr,
        drain: Drain,
        instance: Arc<Instance>,
    }

    /// A live session its last server released, and a new server holding nothing in memory.
    async fn released_session(pool: &PgPool, manager: TerminalManager) -> Released {
        let (host, mate, team) = host_and_mate(pool).await;
        let session_id = direct_session_rows(pool, &[team], host, mate).await;
        sqlx::query("UPDATE terminal_sessions SET owner_instance = NULL, host_gone_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(pool)
            .await
            .unwrap();
        let instance = Instance::renewed(None);
        let (addr, drain) = serve_on(pool.clone(), manager, instance.clone()).await;
        Released { host, mate, session_id, addr, drain, instance }
    }

    async fn host_and_mate(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
        let (host, mate) = (seed_user(pool).await, seed_user(pool).await);
        (host, mate, seed_team(pool, host).await)
    }

    struct Resuming {
        host: Uuid,
        session_id: Uuid,
        addr: std::net::SocketAddr,
        drain: Drain,
        host_ws: Client,
        mate_ws: Client,
    }

    /// A session its server owns, with a resuming host and today's guest attached.
    async fn resuming_host_with_guest(pool: &PgPool, manager: TerminalManager) -> Resuming {
        let (host, mate, team) = host_and_mate(pool).await;
        let (session_id, addr, drain) = direct_session_on(pool, &[team], host, mate, manager, true).await;
        let host_ws = connect_resuming(addr, session_id, host).await;
        let mate_ws = connect(addr, session_id, mate).await;
        Resuming { host, session_id, addr, drain, host_ws, mate_ws }
    }

    fn with_grace(millis: u64) -> TerminalManager {
        TerminalManager { host_grace: std::time::Duration::from_millis(millis), ..TerminalManager::new() }
    }

    async fn host_leaves(s: &mut Resuming) {
        s.host_ws.close(None).await.unwrap();
        next_of_type(&mut s.mate_ws, "host_away").await.expect("guests learn the host is away");
    }

    async fn forgotten(manager: &TerminalManager, session_id: Uuid) {
        eventually("the session leaves memory", || async move {
            !manager.sessions.lock().await.contains_key(&session_id)
        })
        .await;
    }

    #[tokio::test]
    async fn a_resume_host_drain_releases_instead_of_ending() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let mut s = resuming_host_with_guest(&pool, manager.clone()).await;

        s.drain.begin();

        let (frames, code) = until_closed(&mut s.host_ws).await;
        assert_eq!(code, Some(1012));
        assert!(frames.iter().all(|f| f["type"] != "session_ended"), "a resuming app is not told it ended: {frames:?}");
        let (frames, code) = until_closed(&mut s.mate_ws).await;
        assert_eq!(code, Some(1012));
        assert_eq!(frames.last().unwrap()["reason"], "server_restart", "an old guest is told as today");
        forgotten(&manager, s.session_id).await;
        assert_eq!(session_row(&pool, s.session_id).await, RELEASED, "live, unowned, grace clock running");
    }

    #[tokio::test]
    async fn the_next_instance_claims_a_released_session_and_rebuilds_its_state() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let r = released_session(&pool, manager.clone()).await;
        let removed = seed_user(&pool).await;
        sqlx::query("INSERT INTO terminal_session_removed (session_id, user_id) VALUES ($1, $2)")
            .bind(r.session_id)
            .bind(removed)
            .execute(&pool)
            .await
            .unwrap();
        record_participant(&pool, r.session_id, r.mate, Uuid::new_v4()).await;

        let mut host_ws = connect_resuming(r.addr, r.session_id, r.host).await;

        {
            let sessions = manager.sessions.lock().await;
            let state = &sessions[&r.session_id];
            assert_eq!((state.host_user_id, state.control_holder, state.visibility.as_str()), (r.host, r.host, "direct"));
            assert!(state.removed.contains(&removed) && state.host_away.is_none() && state.output_history.is_empty());
        }
        assert_eq!(
            session_row(&pool, r.session_id).await,
            SessionRow { ended: false, owner: Some(r.instance.id()), host_gone: false }
        );
        assert_eq!(participant_rows(&pool, r.session_id).await, vec![r.host], "the previous server's rows are gone");
        let mut mate_ws = connect(r.addr, r.session_id, r.mate).await;
        assert_still_relayed(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn a_rebuilt_vault_session_keeps_the_vault_owner_create_derives() {
        let pool = test_pool_or_skip!();
        let host = seed_user(&pool).await;
        let team = seed_team(&pool, host).await;
        let session_id = seed_session(&pool, host, "vault").await;
        sqlx::query("INSERT INTO terminal_session_vaults (session_id, team_id) VALUES ($1, $2)")
            .bind(session_id)
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();

        let state = rebuild_state(&pool, session_id, Uuid::new_v4(), host, "vault".into(), vec!["admin".into()])
            .await
            .unwrap();

        assert_eq!((state.vault_ids, state.allowed_roles), (vec![team], vec!["admin".to_string()]));
        assert_eq!(state.vault_owner_id, Some(host));
    }

    #[tokio::test]
    async fn two_sockets_racing_a_claim_build_one_state() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let r = released_session(&pool, manager.clone()).await;

        let (mut host_ws, mut mate_ws) = tokio::join!(
            connect_resuming(r.addr, r.session_id, r.host),
            connect(r.addr, r.session_id, r.mate),
        );

        assert_eq!(manager.sessions.lock().await[&r.session_id].participants.len(), 2);
        assert_still_relayed(&mut host_ws, &mut mate_ws).await;
    }

    #[tokio::test]
    async fn a_draining_instance_never_claims() {
        let pool = test_pool_or_skip!();
        let r = released_session(&pool, TerminalManager::new()).await;

        r.drain.begin();

        assert_eq!(refusal(r.addr, r.session_id, r.host, RESUME).await, Some(1012), "try the next server");
        assert_eq!(session_row(&pool, r.session_id).await, RELEASED);
    }

    struct Relayed {
        a: TerminalServer,
        b: TerminalServer,
        host: Uuid,
        mate: Uuid,
        other: Uuid,
        session_id: Uuid,
    }

    /// A session instance A owns and holds, two invitees, and a second live instance B that holds nothing.
    async fn session_on_a(pool: &PgPool) -> Relayed {
        let (a, b) = two_instances(pool).await;
        let (host, mate, team) = host_and_mate(pool).await;
        let other = seed_user(pool).await;
        let session_id = direct_session_rows(pool, &[team], host, mate).await;
        add_member(pool, team, other).await;
        invite(pool, &TerminalManager::new(), session_id, host, other).await;
        a.manager.insert_test_session(session_id, host).await;
        set_owner(pool, session_id, Some(a.instance.id())).await;
        Relayed { a, b, host, mate, other, session_id }
    }

    async fn participant_instance(pool: &PgPool, session_id: Uuid, user: Uuid) -> Option<Uuid> {
        sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT instance_id FROM terminal_session_participants WHERE session_id = $1 AND user_id = $2",
        )
        .bind(session_id)
        .bind(user)
        .fetch_optional(pool)
        .await
        .unwrap()
        .flatten()
    }

    async fn holds_participant(server: &TerminalServer, session_id: Uuid, user: Uuid) -> bool {
        server.manager.sessions.lock().await.get(&session_id).is_some_and(|s| s.participants.contains_key(&user))
    }

    fn identity(session_id: Uuid, user_id: Uuid) -> SocketIdentity {
        SocketIdentity { session_id, user_id, handle: "relayed".into(), login_session: None, invite_token: None, resume: false }
    }

    fn signed(who: &SocketIdentity) -> String {
        crate::terminal_relay::sign(who, Utc::now().timestamp())
    }

    async fn attach(addr: std::net::SocketAddr, session_id: Uuid, identity: Option<String>) -> Result<Client, u16> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut request = format!("ws://{addr}/internal/terminal/{session_id}/attach").into_client_request().unwrap();
        if let Some(identity) = identity {
            request.headers_mut().insert(crate::terminal_relay::RELAY_HEADER, identity.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(request).await {
            Ok((ws, _)) => Ok(ws),
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => Err(response.status().as_u16()),
            Err(e) => panic!("attach failed below HTTP: {e}"),
        }
    }

    #[tokio::test]
    async fn the_internal_attach_refuses_a_bad_identity_with_401_before_upgrading() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let who = identity(r.session_id, r.mate);
        let tampered = format!("x{}", signed(&who));
        let elsewhere = signed(&identity(Uuid::new_v4(), r.mate));

        for bad in [None, Some(tampered), Some(elsewhere), Some("not-an-identity".to_string())] {
            assert_eq!(attach(r.a.internal, r.session_id, bad).await.err(), Some(401));
        }
        assert!(!holds_participant(&r.a, r.session_id, r.mate).await);
        let mut ws = attach(r.a.internal, r.session_id, Some(signed(&who))).await.expect("a signed identity upgrades");
        next_of_type(&mut ws, "participant_list").await.expect("and joins like a direct socket");
    }

    #[tokio::test]
    async fn an_internal_attach_for_a_session_not_held_here_never_relays() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;

        let mut held_by_a = attach(r.b.internal, r.session_id, Some(signed(&identity(r.session_id, r.mate)))).await.unwrap();
        let unknown = Uuid::new_v4();
        let mut unknown_ws = attach(r.b.internal, unknown, Some(signed(&identity(unknown, r.mate)))).await.unwrap();

        assert_eq!(until_closed(&mut held_by_a).await, (vec![], Some(1012)), "retry through the load balancer");
        assert_eq!(until_closed(&mut unknown_ws).await.1, Some(4404));
        assert!(!holds_participant(&r.a, r.session_id, r.mate).await, "B never relayed it to A");
        assert!(r.b.manager.sessions.lock().await.is_empty(), "nor claimed it");
    }

    #[tokio::test]
    async fn a_guest_on_another_instance_joins_through_the_relay() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let mut host_ws = connect(r.a.public, r.session_id, r.host).await;

        let mut mate_ws = connect(r.b.public, r.session_id, r.mate).await;

        while next_of_type(&mut host_ws, "participant_joined").await.unwrap()["user_id"] != r.mate.to_string() {}
        assert_still_relayed(&mut host_ws, &mut mate_ws).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "request_control"})).await;
        next_of_type(&mut host_ws, "control_update").await.expect("the guest's frames reach the host");
        assert_eq!(participant_instance(&pool, r.session_id, r.mate).await, Some(r.a.instance.id()));
        assert!(r.b.manager.sessions.lock().await.is_empty(), "the edge holds nothing");
    }

    #[tokio::test]
    async fn the_owner_ending_the_session_reaches_a_relayed_guest() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let mut host_ws = connect(r.a.public, r.session_id, r.host).await;
        let mut relayed = connect(r.b.public, r.session_id, r.mate).await;
        let mut direct = connect(r.a.public, r.session_id, r.other).await;

        host_ws.close(None).await.unwrap();

        let relayed_end = next_of_type(&mut relayed, "session_ended").await.expect("the relayed guest is told");
        assert_eq!(Some(relayed_end), next_of_type(&mut direct, "session_ended").await, "as a direct guest is");
    }

    #[tokio::test]
    async fn an_owner_drain_closes_relayed_old_clients_with_server_restart_and_resume_clients_with_1012() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let _host_ws = connect_resuming(r.a.public, r.session_id, r.host).await;
        let mut old = connect(r.b.public, r.session_id, r.mate).await;
        let mut resuming = connect_resuming(r.b.public, r.session_id, r.other).await;

        r.a.drain.begin();

        assert_drain_closes(&mut old, &mut resuming).await;
    }

    #[tokio::test]
    async fn an_edge_drain_closes_its_relayed_clients_like_an_owner_would() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let _host_ws = connect_resuming(r.a.public, r.session_id, r.host).await;
        let mut old = connect(r.b.public, r.session_id, r.mate).await;
        let mut resuming = connect_resuming(r.b.public, r.session_id, r.other).await;

        r.b.drain.begin();

        assert_drain_closes(&mut old, &mut resuming).await;
        let (a, session_id, mate, other) = (&r.a, r.session_id, r.mate, r.other);
        eventually("the owner sees both relayed sockets leave", || async move {
            !holds_participant(a, session_id, mate).await && !holds_participant(a, session_id, other).await
        })
        .await;
        assert!(holds_participant(&r.a, r.session_id, r.host).await, "and keeps the session for its host");
    }

    async fn assert_drain_closes(old: &mut Client, resuming: &mut Client) {
        let (frames, code) = until_closed(old).await;
        assert_eq!((frames.last().map(|f| f["reason"].clone()), code), (Some("server_restart".into()), Some(1012)));
        let (frames, code) = until_closed(resuming).await;
        assert_eq!(code, Some(1012));
        assert!(frames.iter().all(|f| f["type"] != "session_ended"), "a resuming app is not told it ended: {frames:?}");
    }

    #[tokio::test]
    async fn a_refusal_on_the_owner_reaches_the_relayed_client_unchanged() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let stranger = seed_user(&pool).await;

        assert_eq!(refusal(r.b.public, r.session_id, stranger, "").await, Some(4403));
        assert_eq!(r.a.attaches(), 1, "the owner refused it through the relay");
    }

    /// The code a mate's socket on B gets for the session once a live instance at `internal_url` owns it.
    async fn close_for_owner_at(pool: &PgPool, r: &Relayed, internal_url: String) -> Option<u16> {
        let elsewhere = crate::instances::register(pool, internal_url).await;
        set_owner(pool, r.session_id, Some(elsewhere.id())).await;
        let mut ws = open(r.b.public, r.session_id, r.mate, "").await;
        let code = closed_within(&mut ws, std::time::Duration::from_secs(10)).await.1;
        elsewhere.deregister(pool).await;
        code
    }

    #[tokio::test]
    async fn a_relay_to_an_unreachable_owner_closes_the_client_with_1012() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();

        assert_eq!(close_for_owner_at(&pool, &r, format!("http://{closed}")).await, Some(1012));
    }

    #[tokio::test]
    async fn a_relay_to_an_owner_that_never_answers_gives_up_after_5_s() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let started = std::time::Instant::now();

        let code = close_for_owner_at(&pool, &r, format!("http://{}", silent.local_addr().unwrap())).await;

        assert_eq!(code, Some(1012));
        assert!(started.elapsed() >= std::time::Duration::from_millis(4900), "after the connect timeout");
    }

    #[tokio::test]
    async fn an_owner_with_this_servers_internal_address_is_not_relayed_to() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;

        let code = close_for_owner_at(&pool, &r, r.b.instance.internal_url().to_string()).await;

        assert_eq!(code, Some(1012));
        assert_eq!((r.a.attaches(), r.b.attaches()), (0, 0));
    }

    #[tokio::test]
    async fn an_owner_dying_drops_its_relayed_clients_at_once() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let _host_ws = connect(r.a.public, r.session_id, r.host).await;
        let mut mate_ws = connect(r.b.public, r.session_id, r.mate).await;

        r.a.sever();

        assert_eq!(until_closed(&mut mate_ws).await.1, None, "dropped without a close frame, as the owner's leg was");
    }

    #[tokio::test]
    async fn an_edge_drain_closes_the_owner_leg_of_a_client_that_stopped_reading() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let mut host_ws = connect(r.a.public, r.session_id, r.host).await;
        let _stalled = connect(r.b.public, r.session_id, r.mate).await;
        let chunk = "x".repeat(64 * 1024);
        for _ in 0..1024 {
            send_json(&mut host_ws, serde_json::json!({"type": "output", "data": chunk})).await;
        }

        r.b.drain.begin();

        let (a, session_id, mate) = (&r.a, r.session_id, r.mate);
        eventually("the owner drops the stalled relayed participant", || async move {
            !holds_participant(a, session_id, mate).await
        })
        .await;
    }

    #[tokio::test]
    async fn a_draining_owner_is_not_relayed_to() {
        let pool = test_pool_or_skip!();
        let r = session_on_a(&pool).await;
        let _host_ws = connect(r.a.public, r.session_id, r.host).await;

        r.a.instance.mark_draining(&pool).await;

        assert_eq!(refusal(r.b.public, r.session_id, r.mate, "").await, Some(1012));
        assert!(!holds_participant(&r.a, r.session_id, r.mate).await);
    }

    #[tokio::test]
    async fn a_refused_socket_closes_with_4403_and_an_unknown_session_with_4404() {
        let pool = test_pool_or_skip!();
        let (host, mate, team) = host_and_mate(&pool).await;
        let (_manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        let stranger = seed_user(&pool).await;

        assert_eq!(refusal(addr, session_id, stranger, "").await, Some(4403));
        assert_eq!(refusal(addr, Uuid::new_v4(), host, "").await, Some(4404));
    }

    #[tokio::test]
    async fn a_claim_past_the_grace_ends_the_session() {
        let pool = test_pool_or_skip!();
        let r = released_session(&pool, TerminalManager::new()).await;
        sqlx::query("UPDATE terminal_sessions SET host_gone_at = now() - interval '2 minutes' WHERE id = $1")
            .bind(r.session_id)
            .execute(&pool)
            .await
            .unwrap();

        let mut mate_ws = open(r.addr, r.session_id, r.mate, "").await;

        frames_through(&mut mate_ws, "session_ended").await;
        let (pool_ref, session_id) = (&pool, r.session_id);
        eventually("the claimer ends it at once", || async move { session_row(pool_ref, session_id).await.ended }).await;
    }

    #[tokio::test]
    async fn a_resume_host_that_returns_within_the_grace_keeps_the_session() {
        let pool = test_pool_or_skip!();
        let grace = 2000;
        let mut s = resuming_host_with_guest(&pool, with_grace(grace)).await;

        host_leaves(&mut s).await;
        let (pool_ref, session_id) = (&pool, s.session_id);
        eventually("the grace clock starts", || async move { session_row(pool_ref, session_id).await.host_gone }).await;
        let mut host_ws = connect_resuming(s.addr, s.session_id, s.host).await;
        next_of_type(&mut s.mate_ws, "host_back").await.expect("and that they are back");
        tokio::time::sleep(std::time::Duration::from_millis(grace)).await;

        let row = session_row(&pool, s.session_id).await;
        assert!(!row.ended && !row.host_gone, "the timer firing after the return changes nothing");
        assert_still_relayed(&mut host_ws, &mut s.mate_ws).await;
    }

    #[tokio::test]
    async fn a_resume_host_that_does_not_return_ends_the_session_after_the_grace() {
        let pool = test_pool_or_skip!();
        let mut s = resuming_host_with_guest(&pool, with_grace(300)).await;

        s.host_ws.close(None).await.unwrap();

        let frames = frames_through(&mut s.mate_ws, "session_ended").await.expect("ended after the grace");
        assert!(frames.iter().any(|f| f["type"] == "host_away"));
        assert!(session_row(&pool, s.session_id).await.ended);
        assert_eq!(refusal(s.addr, s.session_id, s.host, RESUME).await, Some(4404), "too late to come back");
    }

    #[tokio::test]
    async fn a_drain_during_the_grace_releases_the_session() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let mut s = resuming_host_with_guest(&pool, manager.clone()).await;
        host_leaves(&mut s).await;

        s.drain.begin();

        forgotten(&manager, s.session_id).await;
        assert_eq!(session_row(&pool, s.session_id).await, RELEASED);
    }

    #[tokio::test]
    async fn a_resuming_hosts_stale_socket_closing_late_changes_nothing() {
        let pool = test_pool_or_skip!();
        let manager = TerminalManager::new();
        let mut s = resuming_host_with_guest(&pool, manager.clone()).await;
        let mut newer = connect_resuming(s.addr, s.session_id, s.host).await;

        s.host_ws.close(None).await.unwrap();
        until_closed(&mut s.host_ws).await;

        assert!(manager.sessions.lock().await[&s.session_id].host_away.is_none());
        send_json(&mut newer, serde_json::json!({"type": "output", "data": "still-here"})).await;
        let frames = frames_through(&mut s.mate_ws, "output").await.unwrap();
        assert!(frames.iter().all(|f| f["type"] != "host_away"), "{frames:?}");
        assert_eq!(frames.last().unwrap()["data"], "still-here");
    }

    #[tokio::test]
    async fn an_old_host_leaving_ends_at_once() {
        let pool = test_pool_or_skip!();
        let (host, mate, team) = host_and_mate(&pool).await;
        let (_manager, session_id, mut host_ws, mut mate_ws) = direct_session_with_joined_mate(&pool, &[team], host, mate).await;

        host_ws.close(None).await.unwrap();

        let frames = frames_through(&mut mate_ws, "session_ended").await.expect("ended");
        assert!(frames.iter().all(|f| f["type"] != "host_away"), "no new frame for today's apps: {frames:?}");
        assert_eq!(frames.last().unwrap(), &serde_json::json!({"type": "session_ended"}));
        assert!(session_row(&pool, session_id).await.ended);
    }

    #[tokio::test]
    async fn a_snapshot_replaces_the_history_and_reaches_guests_as_output() {
        let pool = test_pool_or_skip!();
        let (host, mate, team) = host_and_mate(&pool).await;
        let (manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        let mut host_ws = connect_resuming(addr, session_id, host).await;
        let mut mate_ws = connect(addr, session_id, mate).await;

        for data in ["one", "two"] {
            send_json(&mut host_ws, serde_json::json!({"type": "output", "data": data})).await;
        }
        send_json(&mut host_ws, serde_json::json!({"type": "snapshot", "data": "redrawn"})).await;

        let redrawn = serde_json::json!({"type": "output", "from": host, "data": "redrawn"});
        while next_of_type(&mut mate_ws, "output").await.expect("guest receives output") != redrawn {}
        let sessions = manager.sessions.lock().await;
        let history = &sessions[&session_id].output_history;
        assert_eq!(history.len(), 1);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&history[0]).unwrap(), redrawn);
    }

    #[tokio::test]
    async fn only_the_host_may_send_a_snapshot() {
        let pool = test_pool_or_skip!();
        let (manager, session_id, _, _, mut host_ws, mut mate_ws) = joined_mate(&pool).await;
        send_json(&mut host_ws, serde_json::json!({"type": "output", "data": "kept"})).await;
        next_of_type(&mut mate_ws, "output").await.unwrap();

        send_json(&mut mate_ws, serde_json::json!({"type": "snapshot", "data": "forged"})).await;
        send_json(&mut mate_ws, serde_json::json!({"type": "request_control"})).await;

        let frames = frames_through(&mut host_ws, "control_update").await.unwrap();
        assert!(frames.iter().all(|f| f["data"] != "forged"));
        let sessions = manager.sessions.lock().await;
        let history = &sessions[&session_id].output_history;
        assert_eq!(history.len(), 1);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&history[0]).unwrap()["data"], "kept");
    }

    #[tokio::test]
    async fn the_host_is_asked_for_a_snapshot_when_a_guest_finds_no_history() {
        let pool = test_pool_or_skip!();
        let (host, mate, team) = host_and_mate(&pool).await;
        let (_manager, session_id, addr, _) = direct_session_inviting(&pool, &[team], host, mate).await;
        let mut host_ws = connect_resuming(addr, session_id, host).await;

        let _mate_ws = connect(addr, session_id, mate).await;

        next_of_type(&mut host_ws, "snapshot_request").await.expect("the host redraws the guest's screen");
    }

    #[tokio::test]
    async fn a_guest_who_reattaches_after_the_host_claimed_gets_a_redrawn_screen() {
        let pool = test_pool_or_skip!();
        let r = released_session(&pool, TerminalManager::new()).await;
        let mut host_ws = connect_resuming(r.addr, r.session_id, r.host).await;
        send_json(&mut host_ws, serde_json::json!({"type": "output", "data": "while-alone"})).await;
        next_of_type(&mut host_ws, "output").await.expect("the history is no longer empty");

        let _mate_ws = connect(r.addr, r.session_id, r.mate).await;

        next_of_type(&mut host_ws, "snapshot_request").await.expect("the guest missed what came before");
    }

    #[tokio::test]
    async fn output_lost_during_a_host_blip_is_redrawn_on_host_back() {
        let pool = test_pool_or_skip!();
        let mut s = resuming_host_with_guest(&pool, TerminalManager::new()).await;
        send_json(&mut s.host_ws, serde_json::json!({"type": "output", "data": "before"})).await;
        next_of_type(&mut s.mate_ws, "output").await.unwrap();
        host_leaves(&mut s).await;

        let mut host_ws = connect_resuming(s.addr, s.session_id, s.host).await;

        next_of_type(&mut host_ws, "snapshot_request").await.expect("the guests missed the host's absence");
    }

    #[tokio::test]
    async fn an_old_host_is_never_asked_for_a_snapshot() {
        let pool = test_pool_or_skip!();
        let r = released_session(&pool, TerminalManager::new()).await;
        let mut host_ws = connect(r.addr, r.session_id, r.host).await;
        let mut mate_ws = connect(r.addr, r.session_id, r.mate).await;

        send_json(&mut host_ws, serde_json::json!({"type": "output", "data": "today"})).await;
        next_of_type(&mut mate_ws, "output").await.unwrap();

        let frames = frames_through(&mut host_ws, "output").await.unwrap();
        assert!(frames.iter().all(|f| f["type"] != "snapshot_request"), "{frames:?}");
    }
}
