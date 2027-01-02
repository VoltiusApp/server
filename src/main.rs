#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests set up and restore the environment directly
mod auth;
mod billing;
mod body_drain;
mod db;
mod device_approvals;
mod email;
mod enrollment;
mod entitlement;
mod external_auth;
mod features;
mod handles;
mod last_seen;
mod login_sessions;
mod models;
mod object_authz;
mod observability;
mod permissions;
mod random;
mod rate_limit;
mod routes;
mod self_host;
mod settings;
mod shutdown;
mod single_instance;
mod instances;
mod jobs;
mod session_grants;
mod team_authority;
mod team_join_grants;
mod team_plan;
mod vault_history;
mod team_policy;
mod team_sso;
mod trials;
mod vault_key_exposure;
mod sync_notifier;
mod terminal_manager;
mod terminal_relay;
mod terminal_sessions_sweep;
mod passkeys;
mod outside_http;
mod peers;
mod presence;
mod two_factor;
mod user_purge;
#[cfg(test)]
mod test_support;

use axum::{
    middleware,
    routing::{delete, get, patch, post, put},
    Extension, Router,
};
use rate_limit::{
    DeviceApprovalRateLimiter, EnrollmentPolicyLimiter, EnrollmentRedeemRateLimiter, EnrollmentRegisterLimiter, EnrollmentResolveLimiter, GrantMintRateLimiter, GrantRedeemRateLimiter, InviteRateLimiter, KnockRateLimiter, RateLimiter,
    RedeemRateLimiter, RegisterRateLimiter, ResendVerificationRateLimiter, SearchRateLimiter, SessionCodeRateLimiter,
    SyncRateLimiter, WaitlistRateLimiter,
};
use routes::audit::AuditClientRateLimiter;
use settings::Setting;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::time::Duration;
use sync_notifier::SyncNotifier;
use terminal_manager::TerminalManager;

use axum::http::{header, HeaderValue};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer};
use tracing::Level;
use tracing_subscriber::EnvFilter;

fn signup_routes(
    notifier: sync_notifier::SyncNotifier,
    auth_limiter: RateLimiter,
    register_limiter: RegisterRateLimiter,
    resolve_limiter: EnrollmentResolveLimiter,
    token_limiter: EnrollmentRegisterLimiter,
    policy_limiter: EnrollmentPolicyLimiter,
) -> Router<sqlx::PgPool> {
    Router::new()
        .route("/v1/auth/register", post(routes::auth::register))
        .route(
            "/v1/enrollment/resolve",
            post(routes::team_enrollment::resolve).layer(middleware::from_fn(features::require_team_invites)),
        )
        .route("/v1/enrollment/policy", post(routes::team_enrollment::policy))
        .layer(Extension(notifier))
        .layer(Extension(auth_limiter))
        .layer(Extension(register_limiter))
        .layer(Extension(resolve_limiter))
        .layer(Extension(token_limiter))
        .layer(Extension(policy_limiter))
        .layer(middleware::from_fn(rate_limit::attach_client_ip))
}

fn enrollment_routes() -> Router<sqlx::PgPool> {
    Router::new()
        .route(
            "/v1/teams/{team_id}/enrollment-token",
            post(routes::team_enrollment::create_token)
                .get(routes::team_enrollment::get_token)
                .delete(routes::team_enrollment::revoke_token),
        )
        .route("/v1/enrollment/redeem", post(routes::team_enrollment::redeem))
        .route("/v1/teams/{team_id}/join-requests", get(routes::team_enrollment::list_requests))
        .route("/v1/teams/{team_id}/join-requests/{request_id}/approve", post(routes::team_enrollment::approve))
        .route("/v1/teams/{team_id}/join-requests/{request_id}/deny", post(routes::team_enrollment::deny))
        .route_layer(middleware::from_fn(features::require_team_invites))
}

// Merged routers keep the last one's fallback, layers included; without this an
// unknown path would run whatever middleware the last merged router carries.
async fn not_found() -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_FOUND
}

async fn purge_soft_deleted_users(pool: &sqlx::PgPool, grace_days: i64) {
    match user_purge::purge_expired(pool, grace_days).await {
        Ok(c) => tracing::info!(deleted = c.deleted, released = c.released, grace_days, "Soft-deleted user purge completed"),
        Err(e) => tracing::error!(error = %e, "Soft-deleted user purge failed"),
    }
}

/// Downgrade lapsed trials to `free`: a non-free tier whose `trial_ends_at` has
/// passed, with no paid subscription and no admin override, has consumed its
/// trial and reverts. Paid accounts carry `trial_ends_at = NULL` and are never
/// matched. Keeps `subscription_tier` (and thus admin metrics) truthful.
async fn expire_lapsed_trials(pool: &sqlx::PgPool) {
    match trials::expire_lapsed_trials(pool).await {
        Ok(n) => tracing::info!(downgraded = n, "Lapsed trial downgrade completed"),
        Err(e) => tracing::error!(error = %e, "Lapsed trial downgrade failed"),
    }
}

async fn expire_and_purge(pool: &sqlx::PgPool, user_purge_grace_days: i64) {
    expire_lapsed_trials(pool).await;
    purge_soft_deleted_users(pool, user_purge_grace_days).await;
}

async fn prune_vault_history(pool: &sqlx::PgPool, vault_history_days: i64) {
    match vault_history::prune(pool, vault_history_days).await {
        Ok(n) => tracing::info!(deleted = n, retention_days = vault_history_days, "Vault history prune completed"),
        Err(e) => tracing::error!(error = %e, "Vault history prune failed"),
    }
}

async fn run_daily_retention(
    pool: &sqlx::PgPool,
    sync_blob_retention_days: i64,
    vault_history_days: i64,
    user_purge_grace_days: i64,
) {
    expire_and_purge(pool, user_purge_grace_days).await;
    match sqlx::query(
        r#"DELETE FROM audit_logs
           USING teams
           WHERE audit_logs.team_id = teams.id
             AND audit_logs.created_at < NOW() - (teams.audit_retention_days * INTERVAL '1 day')"#,
    )
    .execute(pool)
    .await
    {
        Ok(r) => tracing::info!(deleted = r.rows_affected(), "Audit log retention cleanup completed"),
        Err(e) => tracing::error!(error = %e, "Audit log retention cleanup failed"),
    }

    match sqlx::query(
        r#"DELETE FROM sync_blobs s
           WHERE s.updated_at < NOW() - ($1 * INTERVAL '1 day')
             AND EXISTS (
               SELECT 1 FROM sync_blobs n
               WHERE n.user_id = s.user_id
                 AND n.updated_at > s.updated_at
             )"#,
    )
    .bind(sync_blob_retention_days)
    .execute(pool)
    .await
    {
        Ok(r) => tracing::info!(deleted = r.rows_affected(), retention_days = sync_blob_retention_days, "Stale sync blob cleanup completed"),
        Err(e) => tracing::error!(error = %e, "Stale sync blob cleanup failed"),
    }

    prune_vault_history(pool, vault_history_days).await;

    match object_authz::sweep_unattached_rule_sets(pool).await {
        Ok(n) => tracing::info!(deleted = n, "Unattached rule set sweep completed"),
        Err(e) => tracing::error!(error = %e, "Unattached rule set sweep failed"),
    }

    match rate_limit::sweep_durable_hits(pool).await {
        Ok(n) => tracing::info!(deleted = n, "Expired rate limit hits swept"),
        Err(e) => tracing::error!(error = %e, "Rate limit hit sweep failed"),
    }
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    if let Some(msg) = billing::startup_misconfiguration() {
        tracing::error!("{msg}");
        std::process::exit(1);
    }

    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("send-test-email") {
        let Some(to) = args.next() else {
            eprintln!("usage: voltius-server send-test-email <address>");
            std::process::exit(2);
        };
        load_saved_settings_read_only().await;
        let email_transport = email::Transport::validated_from_env()
            .unwrap_or_else(|e| panic!("Invalid email configuration: {e}"));
        match email::send_test_email(&email_transport, &to, "Sent by the send-test-email command of voltius-server.").await {
            Ok(()) => println!("Accepted for delivery to {to} by: {email_transport}"),
            Err(e) => {
                eprintln!("Sending to {to} failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Before anything serves or writes, so an instance the lock refuses has touched nothing.
    let database_url = settings::get(Setting::DatabaseUrl).expect("DATABASE_URL must be set");
    let _instance_lock = single_instance::acquire(&database_url).await;

    let pool = db::create_pool().await;

    let settings_cipher = settings::store::Cipher::from_env();
    if let Err(error) = settings::store::reload(&pool, &settings_cipher).await {
        tracing::error!(%error, "Failed to load the settings saved in the dashboard; using the environment only");
    }
    check_email_settings();

    let internal_port: u16 = settings::parsed(Setting::InternalPort).unwrap_or(8081);
    let instance = instances::register(
        &pool,
        instances::internal_url(settings::get(Setting::InternalUrl).as_deref(), internal_port, &database_url),
    )
    .await;
    instance.spawn_renewal(pool.clone());
    let pool_for_shutdown = pool.clone();

    // Daily retention cleanup (runs every 24h): audit logs + redundant sync blobs.
    let retention_pool = pool.clone();
    // Prune device blobs idle longer than this, but never a user's most recent one
    // (it's their only backup) — only redundant older copies are reclaimed.
    let sync_blob_retention_days: i64 = settings::parsed(Setting::SyncBlobRetentionDays).unwrap_or(90);
    let vault_history_days = vault_history::history_days();
    let user_purge_grace_days: i64 = settings::parsed(Setting::UserPurgeGraceDays)
        .filter(|d| *d >= 0)
        .unwrap_or(30);
    // Opt-in floor for clients WRITING team vault objects. Unset by default so
    // self-hosted deployments keep working until their operator opts in. See
    // routes::client_version for why this is not a security control.
    let min_client_version = routes::client_version::MinClientVersion::from_env_value(
        settings::get(Setting::TeamObjectsMinClientVersion).as_deref(),
    );
    // Expire lapsed trials immediately on boot so the DB and admin metrics are
    // truthful right after deploy, then keep them so via the daily sweep below.
    jobs::exclusive(&retention_pool, jobs::Job::Daily, || async {
        expire_and_purge(&retention_pool, user_purge_grace_days).await;
        prune_vault_history(&retention_pool, vault_history_days).await;
    })
    .await;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(86_400));
        interval.tick().await; // skip first immediate tick
        loop {
            interval.tick().await;
            jobs::exclusive(&retention_pool, jobs::Job::Daily, || {
                run_daily_retention(&retention_pool, sync_blob_retention_days, vault_history_days, user_purge_grace_days)
            })
            .await;
        }
    });

    let metrics_handle = observability::init(instance.id());
    observability::spawn_storage_refresher(pool.clone());

    let notifier = SyncNotifier::start(pool.clone(), &database_url).await;
    settings::store::spawn_reload(&notifier, pool.clone(), settings_cipher.clone());
    let terminal_manager = TerminalManager::new();
    terminal_manager::spawn_session_events(&notifier, terminal_manager.clone(), pool.clone(), instance.id());
    let ready_notifier = notifier.clone();
    {
        let (pool, notifier) = (pool.clone(), notifier.clone());
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                jobs::exclusive(&pool, jobs::Job::Teams, || async {
                    team_plan::reconcile_all_teams(&pool, &notifier).await;
                    vault_key_exposure::queue_exposed_key_rotations(&pool, &notifier, None).await;
                    notifier.notify_access_changed(None);
                })
                .await;
                jobs::exclusive(&pool, jobs::Job::RateLimits, || async {
                    if let Err(e) = rate_limit::sweep_counters(&pool).await {
                        tracing::error!(error = %e, "Rate limit counter sweep failed");
                    }
                })
                .await;
                jobs::exclusive(&pool, jobs::Job::SignIns, || async {
                    if let Err(e) = device_approvals::sweep(&pool).await {
                        tracing::error!(error = %e, "Expired sign-in sweep failed");
                    }
                })
                .await;
                jobs::exclusive(&pool, jobs::Job::Instances, || async {
                    match instances::sweep_expired(&pool).await {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(deleted = n, "Expired instance rows swept"),
                        Err(e) => tracing::error!(error = %e, "Instance row sweep failed"),
                    }
                })
                .await;
            }
        });
    }
    {
        let (notifier, own_instance) = (notifier.clone(), instance.id());
        jobs::spawn_every(pool.clone(), jobs::Job::Presence, presence::SWEEP_EVERY, move |pool| {
            let notifier = notifier.clone();
            async move {
                match presence::sweep(&pool, &notifier, own_instance).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(users = n, "Presence sweep turned users offline"),
                    Err(e) => tracing::error!(error = %e, "Presence sweep failed"),
                }
            }
        });
    }
    {
        let (notifier, own) = (notifier.clone(), instance.id());
        jobs::spawn_every(pool.clone(), jobs::Job::Sessions, terminal_sessions_sweep::SWEEP_EVERY, move |pool| {
            let notifier = notifier.clone();
            async move {
                match terminal_sessions_sweep::sweep(&pool, &notifier, own).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(sessions = n, "Session sweep ended sessions whose server is gone"),
                    Err(e) => tracing::error!(error = %e, "Session sweep failed"),
                }
            }
        });
    }
    let drain = shutdown::Drain::new();

    // Rate limiters (configurable via env for dev)
    let short_source = rate_limit::ShortSource::from_env();
    tracing::info!(source = ?short_source, "Short-window rate limits");
    let auth_limiter = RateLimiter::<std::net::IpAddr>::new(Setting::AuthRateLimit, Duration::from_secs(60))
        .shared(pool.clone(), "auth", short_source);
    let hourly = |limit: rate_limit::Limit, bucket: &'static str| {
        RateLimiter::<uuid::Uuid>::new(limit, Duration::from_secs(3600)).durable(pool.clone(), bucket)
    };
    let register_limiter = RegisterRateLimiter(
        RateLimiter::new(Setting::RegisterRateLimit, Duration::from_secs(86400)).durable(pool.clone(), "register"),
    );
    let enrollment_resolve_limiter =
        EnrollmentResolveLimiter(RateLimiter::<std::net::IpAddr>::new(60, Duration::from_secs(60)).shared(
            pool.clone(),
            "enrollment_resolve",
            short_source,
        ));
    let enrollment_register_limiter = EnrollmentRegisterLimiter(
        RateLimiter::<uuid::Uuid>::new(500, Duration::from_secs(86400)).durable(pool.clone(), "enrollment_register"),
    );
    let enrollment_policy_limiter =
        EnrollmentPolicyLimiter(RateLimiter::<std::net::IpAddr>::new(300, Duration::from_secs(60)).shared(
            pool.clone(),
            "enrollment_policy",
            short_source,
        ));
    let invite_limiter = InviteRateLimiter(hourly(Setting::InviteRateLimit.into(), "invite"));
    let waitlist_limiter = WaitlistRateLimiter(
        RateLimiter::new(Setting::WaitlistRateLimit, Duration::from_secs(3600)).durable(pool.clone(), "waitlist"),
    );
    let sync_limiter = SyncRateLimiter(
        RateLimiter::<uuid::Uuid>::new(Setting::SyncRateLimit, Duration::from_secs(3600)).shared(pool.clone(), "sync", short_source),
    );
    let audit_client_limiter = AuditClientRateLimiter(
        RateLimiter::<String>::new(100, Duration::from_secs(60)).shared(pool.clone(), "audit_client", short_source),
    );
    let search_limiter = SearchRateLimiter(
        RateLimiter::<uuid::Uuid>::new(Setting::UserSearchRateLimit, Duration::from_secs(60)).shared(pool.clone(), "search", short_source),
    );
    let knock_limiter = KnockRateLimiter(hourly(Setting::StrangerKnockRateLimit.into(), "knock"));
    let session_code_limiter = SessionCodeRateLimiter(hourly(30.into(), "session_code"));
    let redeem_limiter = RedeemRateLimiter(hourly(20.into(), "redeem"));
    let grant_mint_limiter = GrantMintRateLimiter(hourly(30.into(), "grant_mint"));
    let grant_redeem_limiter = GrantRedeemRateLimiter(hourly(20.into(), "grant_redeem"));
    let enrollment_redeem_limiter = EnrollmentRedeemRateLimiter(hourly(20.into(), "enrollment_redeem"));
    let resend_verification_limiter = ResendVerificationRateLimiter(hourly(5.into(), "resend_verification"));

    let peers = peers::Peers::new(
        instance.clone(),
        metrics_handle.clone(),
        billing::metrics::BillingCache::default(),
        observability::Build::current(),
    );
    {
        let peers = peers.clone();
        jobs::spawn_every(pool.clone(), jobs::Job::Billing, billing::metrics::SYNC_EVERY, move |pool| {
            let peers = peers.clone();
            async move { peers.sync_billing(&pool).await }
        });
    }
    tracing::info!(
        trusted_proxies = rate_limit::trusted_proxy_count(),
        auth_per_minute = rate_limit::configured(Setting::AuthRateLimit),
        register_per_day = rate_limit::configured(Setting::RegisterRateLimit),
        invite_per_hour = rate_limit::configured(Setting::InviteRateLimit),
        waitlist_per_hour = rate_limit::configured(Setting::WaitlistRateLimit),
        sync_per_hour = rate_limit::configured(Setting::SyncRateLimit),
        search_per_minute = rate_limit::configured(Setting::UserSearchRateLimit),
        knock_per_hour = rate_limit::configured(Setting::StrangerKnockRateLimit),
        "Configured rate limits"
    );
    let features = features::Features::from_env();
    tracing::info!(
        registration = features.registration,
        team_invites = features.team_invites,
        handles_from_email = features.handles_from_email,
        "Configured features"
    );
    let seed_cipher = two_factor::SeedCipher::from_env();
    let passkeys = passkeys::Passkeys::from_env();
    let external_auth = external_auth::ExternalAuth::from_env(seed_cipher.clone());
    tracing::info!(providers = ?external_auth.offered(), "Configured sign-in providers");
    if external_auth.offers_companies() {
        let external = external_auth.clone();
        jobs::spawn_every(pool.clone(), jobs::Job::CompanyDomains, team_sso::RECHECK_EVERY, move |pool| {
            let external = external.clone();
            async move {
                if let Err(e) = team_sso::recheck_domains(&pool, &external).await {
                    tracing::error!(error = %e, "Company domain check failed");
                }
                if let Err(e) = team_sso::send_owed_warnings(&pool).await {
                    tracing::error!(error = %e, "Company domain warnings failed");
                }
            }
        });
    }
    tracing::info!(
        totp = seed_cipher.available(),
        passkeys = passkeys.available(),
        "Configured two-factor authentication"
    );

    let register_route = signup_routes(
        notifier.clone(),
        auth_limiter.clone(),
        register_limiter,
        enrollment_resolve_limiter,
        enrollment_register_limiter,
        enrollment_policy_limiter,
    );

    // Public auth + public invitation lookup — rate limited at 10/min per IP
    let public = Router::new()
        .route("/v1/auth/challenge", get(routes::auth::challenge))
        .route("/v1/auth/login", post(routes::auth::login))
        .route("/v1/auth/login/2fa", post(routes::auth::login_second_factor))
        .route("/v1/auth/login/2fa/passkey", post(routes::passkeys::sign_in))
        .route("/v1/auth/verify-email", post(routes::auth::verify_email))
        .route(
            "/v1/invitations/{token}",
            get(routes::invitations::get_invitation),
        )
        .layer(middleware::from_fn(rate_limit::auth_rate_limit))
        .layer(Extension(auth_limiter))
        .layer(Extension(notifier.clone()));

    // A revoked session retries refresh every few seconds, and a passkey ceremony runs in the
    // browser beside the sign-in it completes; neither may spend the sign-in budget.
    let beside_sign_in = |bucket: &'static str| {
        RateLimiter::<std::net::IpAddr>::new(rate_limit::Limit::from(Setting::AuthRateLimit).times(3), Duration::from_secs(60))
            .shared(pool.clone(), bucket, short_source)
    };
    let refresh_route = Router::new()
        .route("/v1/auth/refresh", post(routes::auth::refresh))
        .layer(middleware::from_fn(rate_limit::auth_rate_limit))
        .layer(Extension(beside_sign_in("auth_refresh")));
    let passkey_ceremony = Router::new()
        .route("/v1/auth/passkey/begin", post(routes::passkeys::begin))
        .route("/v1/auth/passkey/finish", post(routes::passkeys::finish))
        .layer(middleware::from_fn(rate_limit::auth_rate_limit))
        .layer(Extension(beside_sign_in("auth_passkey")));
    let device_approval_limiter = DeviceApprovalRateLimiter(hourly(10.into(), "device_approval"));
    let external_sign_in = Router::new()
        .route("/v1/auth/external/company", post(routes::team_sso::find))
        .route("/v1/auth/external/start", post(routes::external_auth::start))
        .route("/v1/auth/external/callback", get(routes::external_auth::callback))
        .route("/v1/auth/external/finish", post(routes::external_auth::finish))
        .route(
            "/v1/auth/external/billing",
            post(routes::billing_sign_in::sign_in).route_layer(middleware::from_fn(self_host::block_when_self_hosted)),
        )
        .route(
            "/v1/auth/external/billing/2fa",
            post(routes::billing_sign_in::second_factor)
                .route_layer(middleware::from_fn(self_host::block_when_self_hosted)),
        )
        .route("/v1/auth/external/approvals", post(routes::device_approvals::open))
        .route("/v1/auth/external/approvals/{id}/wait", post(routes::device_approvals::wait))
        .route("/v1/auth/external/approvals/{id}/reveal", post(routes::device_approvals::reveal))
        .route("/v1/auth/external/approvals/{id}/cancel", post(routes::device_approvals::cancel))
        .layer(middleware::from_fn(rate_limit::auth_rate_limit))
        .layer(Extension(beside_sign_in("auth_external")))
        .layer(Extension(device_approval_limiter))
        .layer(Extension(drain.clone()));

    let waitlist = Router::new()
        .route(
            "/v1/mobile-waitlist",
            post(routes::waitlist::join_mobile_waitlist),
        )
        .layer(middleware::from_fn(rate_limit::waitlist_rate_limit))
        .layer(Extension(waitlist_limiter));

    // Webhooks — public, signature-verified internally. Stripe is disabled in self-hosted
    // mode; Resend is routed after the layers so self-hosters keep bounce tracking.
    let webhooks = Router::new()
        .route("/v1/webhooks/stripe", post(routes::webhooks::stripe_webhook))
        .layer(middleware::from_fn(self_host::block_when_self_hosted))
        .layer(Extension(notifier.clone()))
        .route("/v1/webhooks/resend", post(routes::resend_webhook::resend_webhook));

    // Invite — auth required + dedicated 20/hr limit (sends email)
    let invite_route = Router::new()
        .route(
            "/v1/teams/{team_id}/invite",
            post(routes::teams::invite_member),
        )
        .layer(middleware::from_fn(rate_limit::invite_rate_limit))
        .layer(Extension(invite_limiter))
        .layer(middleware::from_fn(features::require_team_invites))
        .layer(middleware::from_fn_with_state(pool.clone(), team_sso::require_company_sign_in))
        .layer(middleware::from_fn_with_state(pool.clone(), auth::auth_middleware))
        .layer(Extension(notifier.clone()));

    // Pro-gated sync routes (auth → rate limit → tier check)
    let pro_sync = routes::sync::pro_routes(&pool, sync_limiter.clone(), notifier.clone());

    // Teams-gated router — creating a team vault requires Teams or Business tier
    let teams_gated = Router::new()
        .route("/v1/teams", post(routes::teams::create_team))
        .layer(middleware::from_fn(auth::require_teams))
        .layer(middleware::from_fn_with_state(pool.clone(), auth::auth_middleware))
        .layer(Extension(notifier.clone()));

    // Audit log — client self-reporting (CONNECT permission + rate limit by team_id)
    let audit_client = Router::new()
        .route(
            "/v1/teams/{team_id}/audit-logs/client",
            axum::routing::post(routes::audit::report_client_event),
        )
        .layer(Extension(audit_client_limiter))
        .layer(middleware::from_fn_with_state(pool.clone(), auth::auth_middleware));

    // Protected routes — auth required + rate limited at 60/hour per IP
    let protected = Router::new()
        .route("/v1/auth/account", delete(routes::account_deletion::delete_account))
        .route("/v1/auth/me", get(routes::auth::get_me))
        .route("/v1/auth/email", put(routes::auth::update_email))
        .route("/v1/auth/password", put(routes::auth::update_password))
        .route("/v1/auth/logout-all", post(routes::auth::logout_all))
        .route("/v1/auth/sessions", get(routes::auth::list_sessions))
        .route("/v1/auth/sessions/revoke-others", post(routes::auth::logout_all))
        .route("/v1/auth/sessions/revoke-all", post(routes::auth::logout_everywhere))
        .route("/v1/auth/sessions/{id}", delete(routes::auth::end_session))
        .route("/v1/auth/external", get(routes::external_auth::list))
        .route("/v1/auth/external/link", post(routes::external_auth::link))
        .route("/v1/auth/external/{provider}/unlink", post(routes::external_auth::unlink))
        .route("/v1/auth/approvals", get(routes::device_approvals::pending))
        .route("/v1/auth/approvals/{id}", post(routes::device_approvals::reply))
        .route("/v1/auth/2fa/setup", post(routes::two_factor::setup))
        .route("/v1/auth/2fa/enable", post(routes::two_factor::enable))
        .route("/v1/auth/2fa/disable", post(routes::two_factor::disable))
        .route("/v1/auth/2fa", get(routes::two_factor::factors))
        .route("/v1/auth/2fa/totp/remove", post(routes::two_factor::remove_totp))
        .route("/v1/auth/2fa/passkeys/step-up", post(routes::passkeys::step_up))
        .route("/v1/auth/2fa/passkeys/register", post(routes::passkeys::register))
        .route("/v1/auth/2fa/passkeys/activate", post(routes::passkeys::activate))
        .route("/v1/auth/2fa/passkeys/{id}/remove", post(routes::passkeys::remove_passkey))
        .route(
            "/v1/auth/2fa/recovery-codes",
            post(routes::two_factor::regenerate_recovery_codes),
        )
        .route(
            "/v1/auth/wrapped-user-secrets",
            put(routes::auth::upload_wrapped_user_secrets),
        )
        .route(
            "/v1/auth/resend-verification-email",
            post(routes::auth::resend_verification_email),
        )
        .route("/v1/auth/public-key", put(routes::teams::update_public_key))
        .route(
            "/v1/users/me/handle",
            put(routes::users::claim_handle)
                .layer(middleware::from_fn(features::require_handle_self_service)),
        )
        .route(
            "/v1/users/me/preferences",
            put(routes::users::update_preferences),
        )
        .route("/v1/sync/devices", get(routes::sync::list_devices))
        .route("/v1/sync/stream", get(routes::sync::sync_stream))
        .route(
            "/v1/presence/connection-usage",
            get(routes::presence::get_connection_usage),
        )
        .route(
            "/v1/presence/connection-usage",
            post(routes::presence::post_connection_usage),
        )
        .route("/v1/presence", get(routes::presence::get_online_teammates))
        .route(
            "/v1/sync/blob/{device_id}",
            delete(routes::sync::delete_blob),
        )
        // Teams — read routes open to all authed users
        .route("/v1/teams", get(routes::teams::list_teams))
        .route(
            "/v1/teams/{team_id}/members",
            get(routes::teams::list_members),
        )
        .route(
            "/v1/teams/{team_id}/members",
            post(routes::teams::add_member)
                .layer(middleware::from_fn(features::require_team_invites)),
        )
        .route("/v1/teams/{team_id}", delete(routes::teams::delete_team).patch(routes::teams::rename_team))
        .route("/v1/teams/{team_id}/billing-owner", put(routes::team_ownership::transfer_billing_owner))
        .merge(enrollment_routes())
        .route("/v1/enrollment/requests", get(routes::team_enrollment::my_requests))
        .route(
            "/v1/teams/{team_id}/lock-policy",
            put(routes::team_lock_policy::set_lock_policy).delete(routes::team_lock_policy::clear_lock_policy),
        )
        .route(
            "/v1/teams/{team_id}/sso",
            get(routes::team_sso::get)
                .put(routes::team_sso::set)
                .patch(routes::team_sso::change)
                .delete(routes::team_sso::remove),
        )
        .route("/v1/teams/{team_id}/sso/enter", post(routes::team_sso::enter))
        .route("/v1/teams/{team_id}/sso/domains", post(routes::team_sso::add_domain))
        .route("/v1/teams/{team_id}/sso/domains/{domain}", delete(routes::team_sso::remove_domain))
        .route("/v1/teams/{team_id}/sso/domains/{domain}/check", post(routes::team_sso::check_domain))
        .route(
            "/v1/teams/{team_id}/policy",
            get(routes::team_policy::get_policy)
                .put(routes::team_policy::put_policy)
                .delete(routes::team_policy::delete_policy),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}",
            delete(routes::teams::remove_member),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}/roles",
            get(routes::teams::list_member_roles),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}/roles",
            post(routes::teams::assign_member_role),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}/roles/{role_id}",
            delete(routes::teams::remove_member_role),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}/permissions",
            put(routes::teams::set_member_permissions),
        )
        .route(
            "/v1/teams/{team_id}/members/{user_id}/name",
            put(routes::member_names::set_member_name),
        )
        .route("/v1/users/search", get(routes::teams::search_users))
        .route(
            "/v1/users/{user_id}/public-key",
            get(routes::users::get_user_public_key),
        )
        // Team invitations (invite POST is on invite_route with stricter rate limit)
        .route(
            "/v1/teams/{team_id}/pending-invitations",
            get(routes::teams::list_pending_invitations),
        )
        .route(
            "/v1/teams/{team_id}/pending-invitations/{inv_id}",
            delete(routes::teams::revoke_pending_invitation),
        )
        .route(
            "/v1/invitations/{token}/accept",
            post(routes::invitations::accept_invitation),
        )
        // In-app pending invitation consent flow
        .route(
            "/v1/my/pending-invitations",
            get(routes::invitations::list_my_pending_invitations),
        )
        .route(
            "/v1/my/pending-invitations/{inv_id}/accept",
            post(routes::invitations::accept_my_pending_invitation),
        )
        .route(
            "/v1/my/pending-invitations/{inv_id}",
            delete(routes::invitations::decline_my_pending_invitation),
        )
        .route(
            "/v1/my/identity-picks",
            get(routes::member_identity_picks::list_picks),
        )
        .route(
            "/v1/my/identity-picks/objects/{object_id}",
            put(routes::member_identity_picks::put_object_pick),
        )
        .route(
            "/v1/my/identity-picks/objects/{object_id}",
            delete(routes::member_identity_picks::delete_object_pick),
        )
        .route(
            "/v1/my/identity-picks/teams/{team_id}",
            put(routes::member_identity_picks::put_team_default),
        )
        .route(
            "/v1/my/identity-picks/teams/{team_id}",
            delete(routes::member_identity_picks::delete_team_default),
        )
        // Custom roles
        .route("/v1/teams/{team_id}/roles", get(routes::teams::list_roles))
        .route("/v1/teams/{team_id}/roles", post(routes::teams::create_role))
        .route(
            "/v1/teams/{team_id}/roles/{role_id}",
            patch(routes::teams::update_role),
        )
        .route(
            "/v1/teams/{team_id}/roles/{role_id}",
            delete(routes::teams::delete_role),
        )
        // Team join grants (link-borne membership; never vault access)
        .route(
            "/v1/teams/{team_id}/grants",
            post(routes::team_grants::create_grant)
                .layer(middleware::from_fn(features::require_team_invites)),
        )
        .route(
            "/v1/teams/{team_id}/grants",
            get(routes::team_grants::list_grants),
        )
        .route(
            "/v1/teams/{team_id}/grants/{grant_id}",
            delete(routes::team_grants::revoke_grant),
        )
        .route(
            "/v1/grants/{grant_id}/preview",
            post(routes::team_grants::preview_grant),
        )
        .route(
            "/v1/grants/{grant_id}/redeem",
            post(routes::team_grants::redeem_grant),
        )
        // Team vault sync
        .route(
            "/v1/teams/{team_id}/vault-key",
            get(routes::team_sync::get_my_vault_key),
        )
        .route(
            "/v1/teams/{team_id}/vault-key/holders",
            get(routes::team_sync::get_vault_key_holders),
        )
        .route(
            "/v1/teams/{team_id}/vault-key/{version}",
            get(routes::team_sync::get_vault_key_at_version),
        )
        .route(
            "/v1/teams/{team_id}/vault-key/rotation-status",
            get(routes::team_sync::get_rotation_status),
        )
        .route(
            "/v1/teams/{team_id}/vault-key/stale-items",
            get(routes::team_sync::get_stale_items),
        )
        .route(
            "/v1/teams/{team_id}/vault-key",
            put(routes::team_sync::put_vault_keys),
        )
        .route(
            "/v1/teams/{team_id}/vault-key/rotate",
            post(routes::team_sync::rotate_vault_key),
        )
        .route(
            "/v1/teams/{team_id}/sync-blob",
            get(routes::team_sync::get_team_blob),
        )
        .route(
            "/v1/teams/{team_id}/sync-blob",
            put(routes::team_sync::put_team_blob),
        )
        .route(
            "/v1/teams/{team_id}/objects",
            get(routes::team_objects::list_objects),
        )
        .route(
            "/v1/teams/{team_id}/objects",
            put(routes::team_objects::upsert_object),
        )
        .route(
            "/v1/teams/{team_id}/objects/{object_id}",
            delete(routes::team_objects::delete_object),
        )
        .route(
            "/v1/teams/{team_id}/objects/reencrypt",
            put(routes::team_objects::reencrypt_objects),
        )
        .route(
            "/v1/teams/{team_id}/object_prefs",
            get(routes::team_object_prefs::list_object_prefs),
        )
        .route(
            "/v1/teams/{team_id}/object_prefs/{object_id}",
            put(routes::team_object_prefs::upsert_object_pref),
        )
        .route(
            "/v1/teams/{team_id}/object_prefs/{object_id}",
            delete(routes::team_object_prefs::delete_object_pref),
        )
        .route(
            "/v1/teams/{team_id}/secrets",
            get(routes::team_objects::list_secrets),
        )
        .route(
            "/v1/teams/{team_id}/secrets",
            put(routes::team_objects::upsert_secret),
        )
        .route(
            "/v1/teams/{team_id}/secrets/{secret_id}",
            delete(routes::team_objects::delete_secret),
        )
        .route(
            "/v1/teams/{team_id}/secrets/reencrypt",
            put(routes::team_objects::reencrypt_secrets),
        )
        .route(
            "/v1/teams/{team_id}/rule-sets",
            post(routes::team_rule_sets::create_rule_set),
        )
        .route(
            "/v1/teams/{team_id}/permissions/preview",
            post(routes::team_permission_preview::preview_permissions),
        )
        .route(
            "/v1/teams/{team_id}/rule-sets/{set_id}",
            get(routes::team_rule_sets::get_rule_set),
        )
        .route(
            "/v1/teams/{team_id}/rule-sets/{set_id}",
            put(routes::team_rule_sets::put_rule_set),
        )
        .route(
            "/v1/teams/{team_id}/rule-sets/{set_id}/copy",
            post(routes::team_rule_sets::copy_rule_set),
        )
        // Terminal sessions (REST) — Pro-gated at handler level via claims
        .route(
            "/v1/terminal-sessions",
            get(routes::terminal::list_active_sessions),
        )
        .route(
            "/v1/terminal-sessions",
            post(routes::terminal::create_session),
        )
        // `redeem` is listed before the `:id` routes by convention, matching
        // the literal `me` invitee route; axum's matchit prefers a static
        // segment over a param regardless of registration order.
        .route(
            "/v1/terminal-sessions/redeem",
            post(routes::session_codes::redeem_code),
        )
        .route(
            "/v1/terminal-sessions/{id}/code",
            post(routes::session_codes::create_code),
        )
        .route(
            "/v1/terminal-sessions/{id}/my-key",
            get(routes::terminal::get_my_session_key),
        )
        .route(
            "/v1/terminal-sessions/{id}",
            delete(routes::terminal::end_session),
        )
        .route(
            "/v1/terminal-sessions/{id}/invitees",
            post(routes::terminal::invite_to_session),
        )
        // Registered before .../{user_id} so the literal "me" wins the match.
        .route(
            "/v1/terminal-sessions/{id}/invitees/me",
            delete(routes::terminal::decline_invite),
        )
        .route(
            "/v1/terminal-sessions/{id}/invitees/{user_id}",
            delete(routes::terminal::uninvite),
        )
        // Audit logs — read + export (VIEW_AUDIT_LOG enforced in handler)
        .route(
            "/v1/teams/{team_id}/audit-logs",
            get(routes::audit::list_audit_logs),
        )
        .route(
            "/v1/teams/{team_id}/audit-logs/export",
            get(routes::audit::export_audit_logs),
        )
        // Billing
        .route(
            "/v1/billing/checkout",
            post(routes::billing::create_checkout),
        )
        .route(
            "/v1/billing/trial",
            post(trials::activate_trial)
                .route_layer(middleware::from_fn(self_host::block_when_self_hosted)),
        )
        .route(
            "/v1/promos",
            get(trials::get_promos)
                .route_layer(middleware::from_fn(self_host::block_when_self_hosted)),
        )
        .route(
            "/v1/promos/events",
            post(trials::post_promo_event)
                .route_layer(middleware::from_fn(self_host::block_when_self_hosted)),
        )
        .route("/v1/billing/portal", post(routes::billing::get_portal))
        .route("/v1/billing/seats", post(routes::billing::update_seats))
        .route(
            "/v1/billing/upgrade/preview",
            post(routes::billing_upgrade::preview_upgrade),
        )
        .route(
            "/v1/billing/upgrade",
            post(routes::billing_upgrade::apply_upgrade),
        )
        .route(
            "/v1/billing/downgrade",
            post(routes::billing_downgrade::schedule_downgrade)
                .delete(routes::billing_downgrade::cancel_downgrade),
        )
        .route(
            "/v1/billing/subscription",
            get(routes::billing::get_subscription),
        )
        .route(
            "/v1/billing/subscription/cancel",
            post(routes::billing::cancel_subscription),
        )
        .route(
            "/v1/billing/subscription/resume",
            post(routes::billing::resume_subscription),
        )
        .layer(middleware::from_fn(terminal_manager::recheck_sessions_after_access_write))
        .layer(middleware::from_fn(rate_limit::sync_rate_limit))
        .layer(Extension(sync_limiter))
        .layer(Extension(search_limiter))
        .layer(Extension(knock_limiter))
        .layer(Extension(session_code_limiter))
        .layer(Extension(redeem_limiter))
        .layer(Extension(grant_mint_limiter))
        .layer(Extension(grant_redeem_limiter))
        .layer(Extension(enrollment_redeem_limiter))
        .layer(Extension(resend_verification_limiter))
        .layer(middleware::from_fn_with_state(pool.clone(), team_sso::require_company_sign_in))
        .layer(middleware::from_fn_with_state(pool.clone(), auth::auth_middleware))
        .layer(Extension(notifier.clone()))
        .layer(Extension(terminal_manager.clone()))
        .layer(Extension(drain.clone()))
        .layer(Extension(min_client_version));

    // Admin routes — auth + admin check, no rate limit (internal tool)
    let admin_routes = Router::new()
        .route("/v1/admin/overview", get(routes::admin::get_overview))
        .route(
            "/v1/admin/billing/summary",
            get(routes::admin::get_billing_summary),
        )
        .route(
            "/v1/admin/lemonsqueezy/summary",
            get(routes::admin::get_billing_summary),
        )
        .route(
            "/v1/admin/users/export",
            get(routes::admin::export_users_csv),
        )
        .route("/v1/admin/users", get(routes::admin::list_users))
        .route("/v1/admin/users/{id}", get(routes::admin::get_user))
        .route("/v1/admin/users/{id}", patch(routes::admin::patch_user))
        .route("/v1/admin/users/{id}", delete(routes::admin::delete_user))
        .route(
            "/v1/admin/users/{id}/restore",
            post(routes::admin::restore_user),
        )
        .route("/v1/admin/users/{id}/ban", post(routes::admin::ban_user))
        .route("/v1/admin/users/{id}/handle", put(routes::admin::set_user_handle))
        .route("/v1/admin/handles/derive", post(routes::admin::derive_handles))
        .route("/v1/admin/users/{id}/unban", post(routes::admin::unban_user))
        .route(
            "/v1/admin/users/{id}/2fa/clear",
            post(routes::admin::clear_two_factor),
        )
        .route(
            "/v1/admin/users/{id}/extend-trial",
            post(routes::admin::extend_trial),
        )
        .route(
            "/v1/admin/users/{id}/devices",
            get(routes::admin::list_devices),
        )
        .route("/v1/admin/users/{id}/flags", get(routes::admin::list_flags))
        .route(
            "/v1/admin/users/{id}/flags/{flag}",
            put(routes::admin::set_flag),
        )
        .route(
            "/v1/admin/users/{id}/churn",
            get(routes::admin::list_user_churn),
        )
        .route("/v1/admin/audit-log", get(routes::admin::list_audit_log))
        .route("/v1/admin/audit-log/facets", get(routes::admin::audit_log_facets))
        .route("/v1/admin/teams", get(routes::admin_teams::list_teams))
        .route("/v1/admin/teams/{id}", get(routes::admin_teams::get_team))
        .route("/v1/admin/users/{id}/teams", get(routes::admin_teams::list_user_teams))
        .route("/v1/admin/users/{id}/sessions", get(routes::admin::list_user_sessions))
        .route(
            "/v1/admin/users/{id}/sessions/end-all",
            post(routes::admin::end_all_user_sessions),
        )
        .route(
            "/v1/admin/users/{id}/sessions/{session_id}",
            delete(routes::admin::end_user_session),
        )
        .route(
            "/v1/admin/terminal-sessions",
            get(routes::admin_terminal::list_terminal_sessions),
        )
        .route(
            "/v1/admin/terminal-sessions/{id}",
            delete(routes::admin_terminal::end_terminal_session),
        )
        .route("/v1/admin/email/undeliverable", get(routes::admin::list_undeliverable))
        .route(
            "/v1/admin/users/{id}/resend-verification",
            post(routes::admin::resend_verification),
        )
        .route("/v1/admin/users/{id}/security", get(routes::admin::get_user_security))
        .route("/v1/admin/churn", get(routes::admin::list_churn))
        .route("/v1/admin/presence", get(routes::admin::get_presence))
        .route("/v1/admin/instances", get(routes::admin::list_instances))
        .route(
            "/v1/admin/settings",
            get(routes::admin_settings::get_settings).put(routes::admin_settings::update_settings),
        )
        .layer(middleware::from_fn(terminal_manager::recheck_sessions_after_access_write))
        .layer(middleware::from_fn(auth::require_admin_key))
        .layer(Extension(settings_cipher))
        .layer(Extension(notifier.clone()))
        .layer(Extension(peers.clone()));

    let metrics_route = Router::new()
        .route("/metrics", get(routes::metrics::get_metrics))
        .layer(middleware::from_fn(auth::require_admin_key))
        .layer(Extension(metrics_handle));

    // WebSocket terminal relay — auth via query param (not middleware)
    let session_owner = routes::terminal::SessionOwner {
        pool: pool.clone(),
        manager: terminal_manager,
        notifier,
        drain: drain.clone(),
        instance: instance.clone(),
    };
    let ws_routes = routes::terminal::ws_routes(session_owner.clone());
    let internal_app = routes::terminal::internal_routes(session_owner)
        .merge(peers::internal_routes(peers))
        .fallback(not_found)
        .with_state(pool.clone());

    let app = Router::new()
        .merge(public)
        .merge(refresh_route)
        .merge(passkey_ceremony)
        .merge(external_sign_in)
        .merge(waitlist)
        .merge(register_route)
        .merge(webhooks)
        .merge(invite_route)
        .merge(pro_sync)
        .merge(teams_gated)
        .merge(audit_client)
        .merge(protected)
        .merge(admin_routes)
        .merge(ws_routes)
        .merge(metrics_route)
        .route("/health", get(routes::health::health))
        .route("/health/deep", get(routes::health::health_deep))
        .route("/ready", get(routes::health::ready))
        .route("/v1/meta", get(routes::meta::get_meta))
        .fallback(not_found)
        .layer(Extension(instance.clone()))
        .layer(Extension(ready_notifier))
        .layer(middleware::from_fn_with_state(features, features::current))
        .layer({
            let allow_origin = match settings::get(Setting::CorsOrigins) {
                Some(s) => {
                    let origins: Vec<HeaderValue> =
                        s.split(',').filter_map(|o| o.trim().parse().ok()).collect();
                    if origins.is_empty() {
                        AllowOrigin::any()
                    } else {
                        AllowOrigin::list(origins)
                    }
                }
                None => AllowOrigin::any(),
            };
            CorsLayer::new()
                .allow_origin(allow_origin)
                .allow_methods(Any)
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        })
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &axum::extract::Request| {
                    // Path only: query strings carry sign-in codes and email addresses.
                    tracing::info_span!("request", method = %request.method(), uri = %request.uri().path(), version = ?request.version())
                })
                .on_response(DefaultOnResponse::new().level(Level::INFO))
                .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
        )
        .layer(middleware::from_fn(observability::track_requests))
        .layer(Extension(seed_cipher))
        .layer(Extension(passkeys))
        .layer(Extension(external_auth))
        .with_state(pool);

    let port = settings::get(Setting::Port).unwrap_or_else(|| "8080".to_string());
    let addr = format!("0.0.0.0:{port}");
    tracing::info!("Starting server on {addr}");

    let Some(listener) = bind(&addr).await else { return };
    let internal_addr = format!("0.0.0.0:{internal_port}");
    let Some(internal_listener) = bind(&internal_addr).await else { return };

    let grace = Duration::from_secs(settings::parsed(Setting::ShutdownGraceSecs).unwrap_or(8));
    let ready_drain_delay = Duration::from_secs(settings::parsed(Setting::ReadyDrainDelaySecs).unwrap_or(3));
    tokio::spawn({
        let (drain, instance, pool) = (drain.clone(), instance.clone(), pool_for_shutdown.clone());
        async move {
            drain
                .stop_after(shutdown::stop_signal(), instance.mark_draining(&pool), ready_drain_delay)
                .await
        }
    });
    let public = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(drain.stopping())
    .into_future();
    let internal = axum::serve(internal_listener, internal_app)
        .with_graceful_shutdown(drain.stopping())
        .into_future();
    drain
        .serve(async { tokio::try_join!(public, internal).map(|_| ()) }, grace)
        .await;
    instance.deregister(&pool_for_shutdown).await;
}

/// Email checked once at startup, with the settings saved in the dashboard: a broken environment
/// stops the server as it always did, a saved setting that no longer fits the environment does not,
/// since the dashboard is where it gets fixed.
fn check_email_settings() {
    match email::Transport::validated_from_env() {
        Ok(transport) => tracing::info!(%transport, "Email delivery"),
        Err(error) if settings::store::any_stored(settings::Group::Email) => tracing::error!(
            %error,
            "The email settings saved in the dashboard do not work with the environment; emails fail until they are fixed"
        ),
        Err(error) => panic!("Invalid email configuration: {error}"),
    }
}

/// For a command that runs before this instance takes its lock: reads the saved settings, writes nothing.
async fn load_saved_settings_read_only() {
    let Some(url) = settings::get(Setting::DatabaseUrl) else { return };
    let options = sqlx::postgres::PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(5));
    let loaded = match options.connect(&url).await {
        Ok(pool) => settings::store::reload(&pool, &settings::store::Cipher::from_env()).await,
        Err(error) => Err(error),
    };
    if let Err(error) = loaded {
        tracing::warn!(%error, "Could not read the settings saved in the dashboard; using the environment only");
    }
}

async fn bind(addr: &str) -> Option<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => Some(listener),
        Err(error) => {
            tracing::error!(%error, %addr, "Failed to bind TCP listener");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{env_lock, EnvLockGuard};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    async fn status(app: Router, uri: &str) -> StatusCode {
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn unknown_route_is_404_when_admin_gated_router_is_merged_last() {
        let _guard = EnvLockGuard(env_lock());
        std::env::remove_var("ADMIN_SECRET");
        let admin_gated = Router::new()
            .route("/metrics", get(|| async { "ok" }))
            .layer(middleware::from_fn(auth::require_admin_key));
        let app = Router::new()
            .merge(admin_gated)
            .route("/health", get(|| async { "ok" }))
            .fallback(not_found);

        assert_eq!(status(app.clone(), "/").await, StatusCode::NOT_FOUND);
        assert_eq!(status(app.clone(), "/nope").await, StatusCode::NOT_FOUND);
        assert_eq!(status(app.clone(), "/health").await, StatusCode::OK);
        assert_eq!(
            status(app, "/metrics").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
