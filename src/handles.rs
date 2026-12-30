//! The handle namespace: every user has one, it is never recycled, and a custom
//! one is what makes an account fuzzy-searchable.

use rand::RngExt;

const ADJECTIVES: &[&str] = &[
    "swift", "quiet", "bright", "calm", "brave", "clever", "eager", "gentle", "happy", "jolly",
    "kind", "lively", "merry", "noble", "proud", "quick", "rapid", "sunny", "tidy", "witty",
];
const NOUNS: &[&str] = &[
    "otter", "falcon", "cedar", "harbor", "lantern", "meadow", "nimbus", "opal", "pebble",
    "quartz", "ridge", "sparrow", "thistle", "umber", "violet", "willow", "yarrow", "zephyr",
    "anchor", "beacon",
];

/// Names that must never be claimable outright: a `@voltius-support` asking to
/// share your terminal is the phishing shape this feature would otherwise
/// create. Checked against the whole handle, so `administrator` is reserved
/// but `administrator-fan` is not — see `VENDOR_RESERVED` for the narrower set
/// that's also checked component-by-component.
///
/// Reviewed when claiming became free. Until then a claim cost a Pro
/// subscription, so the list only had to deter someone already paying; every
/// account can now attempt one. The additions are the names that read as "this
/// message comes from Voltius" — mail-system roles, trust words, and the terms
/// a billing or verification prompt would legitimately use.
const RESERVED: &[&str] = &[
    "admin",
    "administrator",
    "support",
    "help",
    "helpdesk",
    "voltius",
    "voltiusapp",
    "security",
    "billing",
    "payments",
    "root",
    "system",
    "staff",
    "moderator",
    "mod",
    "official",
    "team",
    "abuse",
    "postmaster",
    "webmaster",
    "hostmaster",
    "noreply",
    "donotreply",
    "notifications",
    "account",
    "accounts",
    "verify",
    "verified",
    "trust",
    "legal",
    "privacy",
    "info",
    "contact",
    "sales",
    "api",
    "owner",
];

/// Subset of `RESERVED` also rejected as a standalone `-`/`_` component
/// (`voltius-support`, `admin-2`). Narrower than `RESERVED` on purpose: the
/// list exists to stop vendor impersonation, not to ban ordinary English
/// words like "team" or "help" from appearing anywhere in a handle.
/// `noreply` also covers `no-reply` and `donotreply` covers `do-not-reply`:
/// `impersonation_key` strips the separators before the comparison.
const VENDOR_RESERVED: &[&str] = &[
    "voltius",
    "voltiusapp",
    "support",
    "security",
    "billing",
    "payments",
    "admin",
    "root",
    "system",
    "help",
    "staff",
    "official",
    "moderator",
    "abuse",
    "postmaster",
    "webmaster",
    "hostmaster",
    "noreply",
    "donotreply",
    "notifications",
    "verify",
    "verified",
];

#[derive(Debug, PartialEq, Eq)]
pub enum HandleError {
    TooShort,
    TooLong,
    Charset,
    EdgeSeparator,
    Reserved,
}

/// A fresh generated handle. Uniqueness is the caller's job — the DB unique
/// index is the authority and the caller retries on conflict.
pub fn generate_handle() -> String {
    let mut rng = rand::rng();
    format!(
        "{}-{}-{:04}",
        ADJECTIVES[rng.random_range(0..ADJECTIVES.len())],
        NOUNS[rng.random_range(0..NOUNS.len())],
        rng.random_range(0..10_000),
    )
}

/// Generate a handle and confirm it's free before handing it to a caller about
/// to `INSERT` a new user. Every new-user insert path needs this same
/// generate-and-check loop, so it lives here once rather than once per caller.
/// Returns the DB error rather than panicking, so a transient hiccup here maps
/// to the same controlled response as the `INSERT` that follows it.
pub async fn generate_unique_handle(pool: &sqlx::PgPool) -> Result<String, sqlx::Error> {
    generate_unique_handle_with(pool, generate_handle).await
}

async fn generate_unique_handle_with(
    pool: &sqlx::PgPool,
    mut next: impl FnMut() -> String,
) -> Result<String, sqlx::Error> {
    loop {
        let candidate = next();
        if handle_is_free(pool, &candidate).await? {
            return Ok(candidate);
        }
    }
}

/// Lowercases, trims, and drops a single leading `@`. Applied to both stored
/// handles and lookup input so the two can never disagree about case.
pub fn normalize_handle(input: &str) -> String {
    input.trim().trim_start_matches('@').to_lowercase()
}

/// Collapses the visual tricks that make one handle readable as another:
/// separators removed, common digit-for-letter substitutions undone.
fn impersonation_key(handle: &str) -> String {
    handle
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            other => other,
        })
        .collect()
}

pub fn validate_custom_handle(input: &str) -> Result<String, HandleError> {
    let handle = normalize_handle(input);
    if handle.chars().count() < 3 {
        return Err(HandleError::TooShort);
    }
    if handle.chars().count() > 30 {
        return Err(HandleError::TooLong);
    }
    if !handle
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(HandleError::Charset);
    }
    let first = handle.chars().next().unwrap();
    let last = handle.chars().last().unwrap();
    if matches!(first, '-' | '_') || matches!(last, '-' | '_') {
        return Err(HandleError::EdgeSeparator);
    }

    // Reserved on the whole-name key, plus any name whose separated component
    // is a vendor word (`voltius-support`, `admin-2`) — but not merely
    // containing one as a substring (`administrator-fan` stays allowed).
    let key = impersonation_key(&handle);
    if RESERVED.contains(&key.as_str()) {
        return Err(HandleError::Reserved);
    }
    for component in handle.split(['-', '_']) {
        if VENDOR_RESERVED.contains(&impersonation_key(component).as_str()) {
            return Err(HandleError::Reserved);
        }
    }
    Ok(handle)
}

pub fn derive_handle_candidate(email: &str) -> Result<String, HandleError> {
    let local = email.split('@').next().unwrap_or_default();
    let local = local.split('+').next().unwrap_or_default();
    validate_custom_handle(&local.replace('.', "-"))
}

pub async fn handle_is_free<'e>(db: impl sqlx::PgExecutor<'e>, handle: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM users WHERE lower(handle) = $1)
            AND NOT EXISTS(SELECT 1 FROM retired_handles WHERE handle = $1)",
    )
    .bind(handle)
    .fetch_one(db)
    .await
}

pub async fn registration_handle(
    pool: &sqlx::PgPool,
    email: &str,
    from_email: bool,
) -> Result<(String, bool), sqlx::Error> {
    if from_email {
        if let Ok(candidate) = derive_handle_candidate(email) {
            if handle_is_free(pool, &candidate).await? {
                return Ok((candidate, true));
            }
        }
    }
    Ok((generate_unique_handle(pool).await?, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_from_the_local_part() {
        assert_eq!(derive_handle_candidate("jnovak@corp.cz"), Ok("jnovak".into()));
        assert_eq!(derive_handle_candidate("JNovak@corp.cz"), Ok("jnovak".into()));
        assert_eq!(derive_handle_candidate("jan.novak+voltius@corp.cz"), Ok("jan-novak".into()));
        assert_eq!(derive_handle_candidate("jan_novak@corp.cz"), Ok("jan_novak".into()));
    }

    #[test]
    fn derivation_failures_are_typed_not_panics() {
        assert_eq!(derive_handle_candidate("jn@corp.cz"), Err(HandleError::TooShort));
        assert_eq!(derive_handle_candidate(".jan@corp.cz"), Err(HandleError::EdgeSeparator));
        assert_eq!(derive_handle_candidate("jan.@corp.cz"), Err(HandleError::EdgeSeparator));
        assert_eq!(derive_handle_candidate("jiří@corp.cz"), Err(HandleError::Charset));
        assert_eq!(derive_handle_candidate("admin@corp.cz"), Err(HandleError::Reserved));
        assert_eq!(derive_handle_candidate("not-an-email"), Ok("not-an-email".into()));
        assert_eq!(derive_handle_candidate("@corp.cz"), Err(HandleError::TooShort));
    }

    #[test]
    fn generated_handles_match_the_advertised_shape() {
        let h = generate_handle();
        let parts: Vec<&str> = h.split('-').collect();
        assert_eq!(parts.len(), 3, "expected adjective-noun-digits, got {h}");
        assert_eq!(parts[2].len(), 4);
        assert!(parts[2].chars().all(|c| c.is_ascii_digit()));
        assert_eq!(validate_custom_handle(&h), Ok(h.clone()));
    }

    #[test]
    fn custom_handles_are_lowercased_and_trimmed() {
        assert_eq!(
            validate_custom_handle("  Kevin_P  "),
            Ok("kevin_p".to_string())
        );
        assert_eq!(validate_custom_handle("@kevin"), Ok("kevin".to_string()));
    }

    #[test]
    fn rejects_bad_charset_length_and_edges() {
        assert_eq!(validate_custom_handle("ke"), Err(HandleError::TooShort));
        assert_eq!(
            validate_custom_handle(&"k".repeat(31)),
            Err(HandleError::TooLong)
        );
        assert_eq!(validate_custom_handle("kevin.p"), Err(HandleError::Charset));
        assert_eq!(validate_custom_handle("kévin"), Err(HandleError::Charset));
        assert_eq!(
            validate_custom_handle("-kevin"),
            Err(HandleError::EdgeSeparator)
        );
        assert_eq!(
            validate_custom_handle("kevin_"),
            Err(HandleError::EdgeSeparator)
        );
    }

    #[test]
    fn rejects_reserved_names_and_their_near_variants() {
        for h in [
            "admin",
            "adm1n",
            "voltius",
            "v0ltius",
            "voltius-support",
            "admin-2",
            "administrator",
            "team",
            "no-reply",
            "voltius-noreply",
            "do-not-reply",
            "verified-support",
            "v3rified",
            "postmaster",
            "abuse",
            "voltiusapp",
        ] {
            assert_eq!(
                validate_custom_handle(h),
                Err(HandleError::Reserved),
                "{h} must be reserved"
            );
        }
    }

    #[test]
    fn allows_ordinary_names_that_merely_contain_a_reserved_substring() {
        for h in ["administrator-fan", "rooted-tree", "team-lead"] {
            assert!(
                validate_custom_handle(h).is_ok(),
                "{h} must be allowed, not a vendor impersonation"
            );
        }
    }

    #[tokio::test]
    async fn every_user_has_a_unique_handle_after_the_backfill() {
        let pool = crate::test_pool_or_skip!();
        let nulls: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE handle IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(nulls, 0);

        let dupes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (SELECT lower(handle) FROM users GROUP BY 1 HAVING count(*) > 1) d",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(dupes, 0);
    }

    #[tokio::test]
    async fn generated_handles_skip_retired_ones() {
        let pool = crate::test_pool_or_skip!();
        let user = crate::test_support::seed_user(&pool).await;
        let retired = crate::test_support::unique_handle("rt");
        sqlx::query("INSERT INTO retired_handles (handle, user_id) VALUES ($1, $2)")
            .bind(&retired)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        let fresh = crate::test_support::unique_handle("fr");
        let mut queue = vec![fresh.clone(), retired];
        let got = generate_unique_handle_with(&pool, || queue.pop().unwrap()).await.unwrap();
        assert_eq!(got, fresh);
    }
}
