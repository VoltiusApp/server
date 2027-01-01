use argon2::{password_hash::phc::PasswordHash, Argon2, PasswordHasher, PasswordVerifier};

/// Hash auth_key with Argon2id for storage.
pub fn hash_auth_key(auth_key: &str) -> Result<String, argon2::password_hash::Error> {
    let hash = Argon2::default().hash_password(auth_key.as_bytes())?;
    Ok(hash.to_string())
}

/// Verify auth_key against stored hash.
pub fn verify_auth_key(auth_key: &str, hash: &str) -> Result<bool, argon2::password_hash::Error> {
    let parsed = PasswordHash::new(hash)?;
    Ok(Argon2::default()
        .verify_password(auth_key.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by argon2 0.5.3, the version that hashed every account before the move to 0.6.
    const STORED_BY_ARGON2_0_5: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$h3qZwat+M5IIBqIx95vUbg$QzgD9yyXimZWxCD4g5ia3DNckXP2wpMnFB0JaA1VZZA";

    #[test]
    fn a_hash_stored_by_argon2_0_5_still_verifies() {
        assert!(verify_auth_key("stored-auth-key", STORED_BY_ARGON2_0_5).unwrap());
        assert!(!verify_auth_key("another-auth-key", STORED_BY_ARGON2_0_5).unwrap());
    }

    #[test]
    fn a_new_hash_keeps_the_stored_format_and_gets_its_own_salt() {
        let settings = |hash: &str| hash.rsplitn(3, '$').last().unwrap().to_string();
        let (first, second) = (hash_auth_key("key").unwrap(), hash_auth_key("key").unwrap());

        assert_eq!(settings(&first), settings(STORED_BY_ARGON2_0_5));
        assert_ne!(first, second);
        assert!(verify_auth_key("key", &first).unwrap());
    }

    #[test]
    fn a_malformed_hash_is_an_error() {
        assert!(verify_auth_key("key", "not a hash").is_err());
    }

    #[test]
    fn a_hash_without_its_output_never_verifies() {
        let (without_output, _) = STORED_BY_ARGON2_0_5.rsplit_once('$').unwrap();
        assert!(!verify_auth_key("stored-auth-key", without_output).unwrap());
    }
}
