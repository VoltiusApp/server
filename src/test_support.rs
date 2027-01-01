//! Shared helpers for DB-backed integration tests (compiled only under `cfg(test)`).
//!
//! Tests connect to the Postgres pointed at by `TEST_DATABASE_URL` and run the
//! real migrations. When the variable is unset, `test_pool()` returns `None` so
//! callers skip — keeping `cargo test` green without a database (e.g. for
//! contributors who only touch pure-function code).
//!
//! Point it at the compose Postgres, e.g.:
//!   TEST_DATABASE_URL=postgres://voltius:voltius@localhost:5432/voltius_test cargo test

use sqlx::PgPool;
use std::sync::{Mutex, MutexGuard};
use uuid::Uuid;

/// The one `JWT_SECRET` every test sets, equal to CI's, so a test setting it cannot break another's tokens.
pub const TEST_JWT_SECRET: &str = "ci-test-secret";

pub fn set_jwt_secret() {
    std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
}

/// Holds the env lock with `JWT_SECRET` set, for tests that sign or verify.
pub fn keyed() -> EnvLockGuard {
    let env = env_lock();
    set_jwt_secret();
    EnvLockGuard(env)
}

/// Serializes tests that mutate process-global env vars (e.g. `BILLING_PRICE_*`).
/// Without this, parallel tests race on shared env and fail intermittently.
static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Acquire the global env lock for the duration of a test. Tolerates poisoning
/// (a prior test panicking while holding it) so one failure doesn't cascade.
pub fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Newtype so the env-lock guard survives a test's `.await` points without
/// tripping clippy's `await_holding_lock`, which only fires on the bare type.
#[allow(dead_code)]
pub struct EnvLockGuard(pub MutexGuard<'static, ()>);

#[allow(dead_code)]
pub struct BillingMode(MutexGuard<'static, ()>, Option<String>, Option<bool>);

impl BillingMode {
    pub fn hosted() -> Self {
        Self::set(Some("test-key"))
    }

    pub fn self_hosted() -> Self {
        Self::set(None)
    }

    fn set(key: Option<&str>) -> Self {
        let lock = env_lock();
        let prev = swap_env("STRIPE_SECRET_KEY", key);
        let prev_mode = crate::self_host::set_test_billing_mode(Some(key.is_none()));
        BillingMode(lock, prev, prev_mode)
    }
}

impl Drop for BillingMode {
    fn drop(&mut self) {
        swap_env("STRIPE_SECRET_KEY", self.1.as_deref());
        crate::self_host::set_test_billing_mode(self.2);
    }
}

pub fn swap_env(name: &str, value: Option<&str>) -> Option<String> {
    let prev = std::env::var(name).ok();
    match value {
        Some(v) => std::env::set_var(name, v),
        None => std::env::remove_var(name),
    }
    prev
}

/// Email delivery on or off for the test, under the env lock the billing mode holds.
#[allow(dead_code)]
pub struct DeliveryGuard(BillingMode, Option<String>);

impl DeliveryGuard {
    pub fn on(billing: BillingMode) -> Self {
        Self::set(billing, Some("test-key"))
    }

    pub fn off(billing: BillingMode) -> Self {
        Self::set(billing, None)
    }

    fn set(billing: BillingMode, key: Option<&str>) -> Self {
        let prev = swap_env("RESEND_API_KEY", key);
        DeliveryGuard(billing, prev)
    }
}

impl Drop for DeliveryGuard {
    fn drop(&mut self) {
        swap_env("RESEND_API_KEY", self.1.as_deref());
    }
}

/// Serializes tests that read or write `users.last_seen_on`. Activity counts are
/// whole-table aggregates, so a concurrent test stamping a user would shift the
/// totals mid-assertion. Any test touching that column must hold this lock.
///
/// Async-aware, unlike [`ENV_LOCK`]: these tests hold the guard across `.await`
/// (they query the database while holding it), which a `std` guard forbids.
static LAST_SEEN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Acquire the `last_seen_on` lock for the duration of a test.
pub async fn last_seen_lock() -> tokio::sync::MutexGuard<'static, ()> {
    LAST_SEEN_LOCK.lock().await
}

/// Connect to `TEST_DATABASE_URL` and apply migrations, or return `None` to skip.
pub async fn test_pool() -> Option<PgPool> {
    let url = std::env::var("TEST_DATABASE_URL").ok()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("connect to TEST_DATABASE_URL");
    // sqlx's migrator takes a Postgres advisory lock, so concurrent test
    // invocations applying migrations is safe.
    crate::db::migrator()
        .run(&pool)
        .await
        .expect("run migrations on test database");
    Some(pool)
}

/// A pool that never connects: routed at an address nothing listens on, with a
/// short `acquire_timeout` so a test that touches it fails fast instead of hanging.
pub async fn dead_pool() -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_millis(250))
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("build lazy pool")
}

/// A `server_instances` row whose lease ran out `ago` (a Postgres interval) ago.
pub async fn expired_instance(pool: &PgPool, ago: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO server_instances (id, internal_url, lease_until) VALUES ($1, 'http://gone:8081', now() - $2::interval)")
        .bind(id)
        .bind(ago)
        .execute(pool)
        .await
        .expect("insert expired instance");
    id
}

pub async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let waited = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !check().await {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting until {what}");
}

pub async fn started_notifier(pool: &PgPool) -> crate::sync_notifier::SyncNotifier {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
    let notifier = crate::sync_notifier::SyncNotifier::start(pool.clone(), &url).await;
    assert!(notifier.is_listening());
    notifier
}

pub async fn terminate_listener(pool: &PgPool, notifier: &crate::sync_notifier::SyncNotifier) {
    let name = notifier.listener_name().expect("a started notifier");
    let ended: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1) t",
    )
    .bind(&name)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(ended, 1, "exactly one listener connection named {name}");
}

/// Skip the enclosing test (returning early) unless a test database is configured.
#[macro_export]
macro_rules! test_pool_or_skip {
    () => {
        match $crate::test_support::test_pool().await {
            Some(pool) => pool,
            None => {
                eprintln!("skipping: TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

/// Default-budget knock limiter for tests that don't care about the knock
/// limit itself — only tests exercising the limit construct their own.
pub fn default_knock_limiter() -> crate::rate_limit::KnockRateLimiter {
    crate::rate_limit::KnockRateLimiter(crate::rate_limit::RateLimiter::new(
        20,
        std::time::Duration::from_secs(3600),
    ))
}

pub fn default_resend_limiter() -> crate::rate_limit::ResendVerificationRateLimiter {
    crate::rate_limit::ResendVerificationRateLimiter(crate::rate_limit::RateLimiter::new(
        5,
        std::time::Duration::from_secs(3600),
    ))
}

/// Insert a minimal valid user and return its id. Each call uses fresh UUIDs so
/// tests never collide on the unique `email`/`account_id` columns.
pub async fn seed_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let handle = crate::handles::generate_unique_handle(pool)
        .await
        .expect("generate handle");
    sqlx::query(
        "INSERT INTO users (id, email, account_id, auth_hash, public_key, handle)
         VALUES ($1, $2, $3, 'test-hash', 'test-pubkey', $4)",
    )
    .bind(id)
    .bind(format!("{id}@test.local"))
    .bind(Uuid::new_v4())
    .bind(&handle)
    .execute(pool)
    .await
    .expect("seed user");
    id
}

/// Seed a user with a real Argon2 `auth_hash` for `auth_key` and the given
/// `account_id`, so `login` handler tests can present verifiable credentials
/// (the default `seed_user` stores a non-verifiable placeholder hash).
pub async fn seed_user_with_credentials(pool: &PgPool, account_id: Uuid, auth_key: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash = crate::auth::password::hash_auth_key(auth_key).expect("hash auth key");
    let handle = crate::handles::generate_unique_handle(pool)
        .await
        .expect("generate handle");
    sqlx::query(
        "INSERT INTO users (id, email, account_id, auth_hash, public_key, handle)
         VALUES ($1, $2, $3, $4, 'test-pubkey', $5)",
    )
    .bind(id)
    .bind(format!("{id}@test.local"))
    .bind(account_id)
    .bind(&hash)
    .bind(&handle)
    .execute(pool)
    .await
    .expect("seed user with credentials");
    id
}

/// Insert a terminal session hosted by `host` with the given `visibility`.
pub async fn seed_session(pool: &PgPool, host: Uuid, visibility: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO terminal_sessions (host_user_id, connection_name, visibility) \
         VALUES ($1, 'web-prod', $2) RETURNING id",
    )
    .bind(host)
    .bind(visibility)
    .fetch_one(pool)
    .await
    .expect("insert session")
}

pub async fn set_owner(pool: &PgPool, session_id: Uuid, owner: Option<Uuid>) {
    sqlx::query("UPDATE terminal_sessions SET owner_instance = $2 WHERE id = $1")
        .bind(session_id)
        .bind(owner)
        .execute(pool)
        .await
        .expect("set session owner");
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
pub struct SessionRow {
    pub ended: bool,
    pub owner: Option<Uuid>,
    pub host_gone: bool,
}

pub async fn session_row(pool: &PgPool, session_id: Uuid) -> SessionRow {
    sqlx::query_as(
        "SELECT ended_at IS NOT NULL AS ended, owner_instance AS owner, host_gone_at IS NOT NULL AS host_gone \
         FROM terminal_sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .expect("read session row")
}

/// Insert a team owned by `owner` and return its id.
pub async fn seed_team(pool: &PgPool, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO teams (id, name, owner_id) VALUES ($1, 'test-team', $2)")
        .bind(id)
        .bind(owner)
        .execute(pool)
        .await
        .expect("seed team");
    id
}

/// Seed a team's builtin roles exactly as `create_team` does. `seed_team`
/// writes only the `teams` row, so any test whose code path assigns a builtin
/// role (invitation acceptance, grant redemption) needs these rows present.
pub async fn seed_builtin_roles(pool: &PgPool, team: Uuid) {
    for (name, permissions, position) in crate::permissions::BUILTIN_ROLES {
        sqlx::query(
            "INSERT INTO team_roles (team_id, name, permissions, is_builtin, position)
             VALUES ($1, $2, $3, TRUE, $4) ON CONFLICT DO NOTHING",
        )
        .bind(team)
        .bind(*name)
        .bind(*permissions)
        .bind(*position)
        .execute(pool)
        .await
        .expect("seed builtin roles");
    }
}

/// A team the way `create_team` leaves it: builtin roles seeded, the owner a
/// member, and the owner holding the builtin `owner` role. `seed_team` alone
/// gives none of that, so any test whose code path reads permissions or
/// assigns a builtin role needs this instead.
pub async fn seed_team_with_roles(pool: &PgPool, owner: Uuid) -> Uuid {
    let team = seed_team(pool, owner).await;
    add_member(pool, team, owner).await;
    grant_builtin_role(pool, team, owner, "owner").await;
    team
}

/// Insert a role with the given permission bits and return its id.
pub async fn seed_role(pool: &PgPool, team: Uuid, name: &str, permissions: i64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO team_roles (id, team_id, name, permissions, is_builtin)
         VALUES ($1, $2, $3, $4, FALSE)",
    )
    .bind(id)
    .bind(team)
    .bind(name)
    .bind(permissions)
    .execute(pool)
    .await
    .expect("seed role");
    id
}

/// Add `user` to `team` as a member.
pub async fn add_member(pool: &PgPool, team: Uuid, user: Uuid) {
    sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)")
        .bind(team)
        .bind(user)
        .execute(pool)
        .await
        .expect("add member");
}

/// Assign `role` to `user` within `team`.
pub async fn assign_role(pool: &PgPool, team: Uuid, user: Uuid, role: Uuid) {
    sqlx::query("INSERT INTO team_member_roles (team_id, user_id, role_id) VALUES ($1, $2, $3)")
        .bind(team)
        .bind(user)
        .bind(role)
        .execute(pool)
        .await
        .expect("assign role");
}

pub async fn builtin_role_id(pool: &PgPool, team: Uuid, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM team_roles WHERE team_id = $1 AND name = $2 AND is_builtin")
        .bind(team)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("builtin role")
}

pub async fn grant_builtin_role(pool: &PgPool, team: Uuid, user: Uuid, name: &str) {
    seed_builtin_roles(pool, team).await;
    let role = builtin_role_id(pool, team, name).await;
    assign_role(pool, team, user, role).await;
}

/// Set permission overrides for `user` within `team`.
pub async fn set_member_overrides(pool: &PgPool, team: Uuid, user: Uuid, allow: i64, deny: i64) {
    sqlx::query(
        "INSERT INTO team_member_permission_overrides (team_id, user_id, allow_mask, deny_mask, updated_by) \
         VALUES ($1, $2, $3, $4, $2) \
         ON CONFLICT (team_id, user_id) DO UPDATE SET allow_mask = $3, deny_mask = $4",
    )
    .bind(team)
    .bind(user)
    .bind(allow)
    .bind(deny)
    .execute(pool)
    .await
    .expect("set member overrides");
}

/// Seed a user, grant them a single role with `perms`, `PERM_VIEW` and what an edit
/// in `perms` depends on, add them to `team`, and assign the role. Returns the new member's id. The common setup
/// for handler authorization tests.
///
/// The role name is suffixed with a fresh UUID: `team_roles` has a unique
/// `(team_id, name)` constraint, and callers routinely seed more than one
/// member (e.g. caller + victim) on the same team.
pub async fn member_with_role(pool: &PgPool, team: Uuid, perms: i64) -> Uuid {
    let user = seed_user(pool).await;
    let role_name = format!("authz-test-role-{}", Uuid::new_v4());
    let needed = if perms & crate::permissions::SECRET_EDIT_BITS != 0 {
        crate::permissions::PERM_VIEW_SECRETS | crate::permissions::PERM_CONNECT
    } else {
        0
    };
    let role = seed_role(pool, team, &role_name, perms | needed | crate::permissions::PERM_VIEW).await;
    add_member(pool, team, user).await;
    assign_role(pool, team, user, role).await;
    user
}

/// Set a user's `subscription_tier` (e.g. "business"). Used by tier-gated
/// handler tests; the seed default is 'free'.
/// A member holding the builtin `member` role's bits plus `extra`, so they may admit someone as `member`.
pub async fn inviter_with(pool: &PgPool, team: Uuid, extra: i64) -> Uuid {
    seed_builtin_roles(pool, team).await;
    let (_, member, _) = crate::permissions::BUILTIN_ROLES.iter().find(|(name, _, _)| *name == "member").expect("member role");
    member_with_role(pool, team, member | extra).await
}

pub fn team_members_told(
    rx: &mut tokio::sync::broadcast::Receiver<crate::sync_notifier::SyncEvent>,
    team: Uuid,
) -> std::collections::HashSet<Uuid> {
    told(rx, &format!("team_members:{team}"))
}

pub fn told(
    rx: &mut tokio::sync::broadcast::Receiver<crate::sync_notifier::SyncEvent>,
    payload: &str,
) -> std::collections::HashSet<Uuid> {
    let mut told = std::collections::HashSet::new();
    while let Ok(ev) = rx.try_recv() {
        if let crate::sync_notifier::SyncEvent::BlobPushed { user_id, device_id } = ev {
            if device_id == payload {
                told.insert(user_id);
            }
        }
    }
    told
}

pub async fn team_audit_count(pool: &PgPool, team: Uuid, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE team_id = $1 AND action = $2")
        .bind(team)
        .bind(action)
        .fetch_one(pool)
        .await
        .expect("count team audit events")
}

/// A provider nobody has signed in with yet, so only the team's owners get in.
pub async fn require_company_sign_in(pool: &PgPool, team: Uuid) {
    sqlx::query("INSERT INTO team_sso (team_id, issuer, client_id, client_secret, name, required) VALUES ($1, 'https://id.acme.test', 'client', '', 'Acme', TRUE)")
        .bind(team)
        .execute(pool)
        .await
        .expect("require the company sign-in");
}

pub async fn listed_team(pool: &PgPool, team: Uuid, user: Uuid) -> crate::routes::teams::TeamWithRole {
    let axum::Json(teams) = crate::routes::teams::list_teams(
        axum::extract::State(pool.clone()),
        axum::Extension(crate::auth::AuthUser(user)),
    )
    .await
    .expect("list teams");
    teams.into_iter().find(|t| t.id == team).expect("team listed")
}

pub async fn set_user_tier(pool: &PgPool, user: Uuid, tier: &str) {
    sqlx::query("UPDATE users SET subscription_tier = $1 WHERE id = $2")
        .bind(tier)
        .bind(user)
        .execute(pool)
        .await
        .expect("set user tier");
}

/// Set a user's seat cap (`users.seat_count`). NULL means unlimited; this sets a
/// concrete cap for seat-limit tests.
pub async fn set_user_seats(pool: &PgPool, user: Uuid, seats: i32) {
    sqlx::query("UPDATE users SET seat_count = $1 WHERE id = $2")
        .bind(seats)
        .bind(user)
        .execute(pool)
        .await
        .expect("set user seats");
}

/// Put a user on an active trial ending `days` from now. Seat-limit tests use this
/// to exercise the trial branch that clamps the effective seat cap to 10. Note the
/// clamp keys on `trial_ends_at IS NOT NULL`, so any non-null value triggers it
/// regardless of `days` — the magnitude only matters if a caller later checks it.
pub async fn set_user_trial(pool: &PgPool, user: Uuid, days: i64) {
    sqlx::query("UPDATE users SET trial_ends_at = now() + ($1 * interval '1 day') WHERE id = $2")
        .bind(days)
        .bind(user)
        .execute(pool)
        .await
        .expect("set user trial");
}

pub async fn set_user_billing_status(pool: &PgPool, user: Uuid, status: &str) {
    sqlx::query("UPDATE users SET billing_subscription_status = $1 WHERE id = $2")
        .bind(status)
        .bind(user)
        .execute(pool)
        .await
        .expect("set user billing status");
}

/// Handles are unique and never recycled (that's the feature), so two test
/// functions cannot both claim a literal base like "kevin-p" against the same
/// real, persistent test database — whichever runs first wins it permanently
/// and every other test collides. Each call mints a fresh suffix, the same way
/// `seed_user` avoids colliding on `email`.
pub fn unique_handle(base: &str) -> String {
    format!("{base}-{}", &Uuid::new_v4().simple().to_string()[..6])
}

/// The deterministic email `seed_user` assigns, so invitation tests can target a
/// seeded user by the exact address their acceptance handler will compare against.
pub fn test_user_email(id: Uuid) -> String {
    format!("{id}@test.local")
}

/// Insert a pending invitation and return `(invitation_id, token)`. `user_id` is the
/// in-app recipient binding (NULL for link-only invites). The team owner sends it and
/// is made a member holding the Owner role, since acceptance re-checks the sender.
pub async fn seed_invitation(
    pool: &PgPool,
    team: Uuid,
    email: &str,
    role: &str,
    user_id: Option<Uuid>,
) -> (Uuid, String) {
    let owner: Uuid = sqlx::query_scalar("SELECT owner_id FROM teams WHERE id = $1")
        .bind(team)
        .fetch_one(pool)
        .await
        .expect("team owner");
    sqlx::query("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(team)
        .bind(owner)
        .execute(pool)
        .await
        .expect("owner membership");
    seed_builtin_roles(pool, team).await;
    sqlx::query(
        "INSERT INTO team_member_roles (team_id, user_id, role_id)
         SELECT $1, $2, id FROM team_roles WHERE team_id = $1 AND is_builtin AND name = 'owner'
         ON CONFLICT DO NOTHING",
    )
    .bind(team)
    .bind(owner)
    .execute(pool)
    .await
    .expect("owner role");
    seed_invitation_from(pool, team, owner, email, role, user_id).await
}

pub async fn seed_invitation_from(
    pool: &PgPool,
    team: Uuid,
    inviter: Uuid,
    email: &str,
    role: &str,
    user_id: Option<Uuid>,
) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let token = Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO pending_invitations (id, team_id, email, role, token, user_id, invited_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(team)
    .bind(email)
    .bind(role)
    .bind(&token)
    .bind(user_id)
    .bind(inviter)
    .execute(pool)
    .await
    .expect("seed invitation");
    (id, token)
}

/// Insert a team-vault object row directly (bypassing the write handler) so
/// presence/prefs tests have a real object to reference. `object_type` must be
/// one of the CHECK-constrained values (e.g. "connection"). `updated_by` is set
/// to the team owner for FK validity.
pub async fn seed_team_object(
    pool: &PgPool,
    team: Uuid,
    owner: Uuid,
    object_id: &str,
    object_type: &str,
) {
    sqlx::query(
        "INSERT INTO team_vault_objects
           (team_id, object_id, object_type, vault_id, updated_by)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(team)
    .bind(object_id)
    .bind(object_type)
    .bind(Uuid::new_v4())
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed team object");
}

/// Insert a rule set for `team` with `(subject_type, subject_id, allow, deny)` entries.
pub async fn seed_rule_set(
    pool: &PgPool,
    team: Uuid,
    author: Uuid,
    entries: &[(&str, Option<Uuid>, i64, i64)],
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO team_rule_sets (team_id, updated_by) VALUES ($1, $2) RETURNING id",
    )
    .bind(team)
    .bind(author)
    .fetch_one(pool)
    .await
    .expect("seed rule set");
    for (subject_type, subject_id, allow, deny) in entries {
        sqlx::query(
            "INSERT INTO team_rule_set_entries (rule_set_id, subject_type, subject_id, allow_mask, deny_mask)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(*subject_type)
        .bind(*subject_id)
        .bind(*allow)
        .bind(*deny)
        .execute(pool)
        .await
        .expect("seed rule entry");
    }
    id
}

/// Point an existing team object at `set` (or back at team-wide permissions with `None`).
pub async fn point_object(pool: &PgPool, team: Uuid, object_id: &str, set: Option<Uuid>) {
    sqlx::query("UPDATE team_vault_objects SET rule_set_id = $3 WHERE team_id = $1 AND object_id = $2")
        .bind(team)
        .bind(object_id)
        .bind(set)
        .execute(pool)
        .await
        .expect("point object");
}

pub fn rule_set_client_headers() -> axum::http::HeaderMap {
    let mut h = axum::http::HeaderMap::new();
    h.insert("x-client-features", "rule-sets".parse().unwrap());
    h.insert("x-client-version", "0.99.0".parse().unwrap());
    h
}

/// A team with one object that `viewer` may see and `blocked` may not
/// (@everyone deny VIEW, member allow VIEW for `viewer`). `admin` holds ADMINISTRATOR.
pub struct HiddenObjectFixture {
    pub team: Uuid,
    pub owner: Uuid,
    pub viewer: Uuid,
    pub blocked: Uuid,
    pub admin: Uuid,
    pub object_id: String,
    pub rule_set: Uuid,
}

pub async fn hidden_object_fixture(pool: &PgPool, object_type: &str, member_perms: i64) -> HiddenObjectFixture {
    use crate::permissions::{PERM_ADMINISTRATOR, PERM_VIEW};
    let owner = seed_user(pool).await;
    let team = seed_team(pool, owner).await;
    let viewer = member_with_role(pool, team, member_perms).await;
    let blocked = member_with_role(pool, team, member_perms).await;
    let admin = member_with_role(pool, team, PERM_ADMINISTRATOR).await;
    let object_id = format!("obj-{}", Uuid::new_v4());
    seed_team_object(pool, team, owner, &object_id, object_type).await;
    let rule_set = seed_rule_set(
        pool,
        team,
        owner,
        &[("everyone", None, 0, PERM_VIEW), ("member", Some(viewer), PERM_VIEW, 0)],
    )
    .await;
    point_object(pool, team, &object_id, Some(rule_set)).await;
    HiddenObjectFixture { team, owner, viewer, blocked, admin, object_id, rule_set }
}

pub async fn rotation_request_count(pool: &PgPool, team: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM team_rotation_requests WHERE team_id = $1")
        .bind(team)
        .fetch_one(pool)
        .await
        .unwrap()
}

pub async fn seed_vault_key(pool: &PgPool, team: Uuid, user: Uuid, wrapped_by: Uuid, version: i32, fetched: bool) {
    sqlx::query(
        "INSERT INTO team_vault_keys (team_id, user_id, wrapped_key, wrapped_by, key_version, fetched_at) \
         VALUES ($1, $2, 'wrapped', $3, $4, CASE WHEN $5 THEN now() END)",
    )
    .bind(team)
    .bind(user)
    .bind(wrapped_by)
    .bind(version)
    .bind(fetched)
    .execute(pool)
    .await
    .expect("seed vault key");
}

pub struct TerminalServer {
    pub public: std::net::SocketAddr,
    pub internal: std::net::SocketAddr,
    pub drain: crate::shutdown::Drain,
    pub instance: std::sync::Arc<crate::instances::Instance>,
    pub manager: crate::terminal_manager::TerminalManager,
    attaches: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    severed: tokio_util::sync::CancellationToken,
}

impl TerminalServer {
    /// Requests that reached the internal listener.
    pub fn attaches(&self) -> usize {
        self.attaches.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Cuts every internal connection at once, as a crashed server would.
    pub fn sever(&self) {
        self.severed.cancel();
    }
}

/// Its reconcile drops held sessions owned by anyone but `own`: a session owned by a server must use only that server's bus.
pub fn session_bus(
    pool: &PgPool,
    manager: &crate::terminal_manager::TerminalManager,
    own: Uuid,
) -> crate::sync_notifier::SyncNotifier {
    let notifier = crate::sync_notifier::SyncNotifier::new();
    crate::terminal_manager::spawn_session_events(&notifier, manager.clone(), pool.clone(), own);
    notifier
}

async fn loopback() -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()
}

/// Forwards `listener` to `target` until `severed`, which drops every connection mid-stream.
async fn severable(listener: tokio::net::TcpListener, target: std::net::SocketAddr, severed: tokio_util::sync::CancellationToken) {
    while let Some(Ok((mut inbound, _))) = severed.run_until_cancelled(listener.accept()).await {
        let severed = severed.clone();
        tokio::spawn(async move {
            let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await else { return };
            let _ = severed.run_until_cancelled(tokio::io::copy_bidirectional(&mut inbound, &mut outbound)).await;
        });
    }
}

/// Serves terminals as `main` does: a public and an internal listener on loopback sharing one owner.
pub async fn serve_terminals(
    pool: &PgPool,
    manager: crate::terminal_manager::TerminalManager,
    instance: impl FnOnce(String) -> std::sync::Arc<crate::instances::Instance>,
) -> TerminalServer {
    use crate::routes::terminal::{internal_routes, ws_routes, SessionOwner};
    let (public, internal, front) = (loopback().await, loopback().await, loopback().await);
    let (public_addr, internal_addr) = (public.local_addr().unwrap(), front.local_addr().unwrap());
    let instance = instance(format!("http://{internal_addr}"));
    let drain = crate::shutdown::Drain::new();
    let owner = SessionOwner {
        pool: pool.clone(),
        manager: manager.clone(),
        notifier: session_bus(pool, &manager, instance.id()),
        drain: drain.clone(),
        instance: instance.clone(),
    };
    let attaches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = attaches.clone();
    let internal_app = internal_routes(owner.clone()).layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            next.run(request)
        },
    ));
    let severed = tokio_util::sync::CancellationToken::new();
    tokio::spawn(severable(front, internal.local_addr().unwrap(), severed.clone()));
    for (listener, routes) in [(public, ws_routes(owner)), (internal, internal_app)] {
        let app = routes.with_state(pool.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    }
    TerminalServer { public: public_addr, internal: internal_addr, drain, instance, manager, attaches, severed }
}

/// Two registered instances on the shared database, each reachable by the other at its internal address.
pub async fn two_instances(pool: &PgPool) -> (TerminalServer, TerminalServer) {
    (live_instance(pool).await, live_instance(pool).await)
}

async fn live_instance(pool: &PgPool) -> TerminalServer {
    let server = serve_terminals(pool, crate::terminal_manager::TerminalManager::new(), crate::instances::Instance::serving).await;
    server.instance.renew(pool).await.expect("register instance");
    server.instance.spawn_renewal(pool.clone());
    server
}
