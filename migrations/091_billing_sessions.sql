-- A session opened by a provider alone. It goes with that identity, so unlinking the provider ends it.
ALTER TABLE login_sessions ADD COLUMN billing_identity_id UUID;
ALTER TABLE login_sessions ADD CONSTRAINT login_sessions_billing_identity_fk
    FOREIGN KEY (billing_identity_id) REFERENCES user_external_identities(id) ON DELETE CASCADE NOT VALID;

-- Apart from the sign-in's own count: whoever holds only the provider must not lock the owner out.
ALTER TABLE users ADD COLUMN billing_failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN billing_locked_until TIMESTAMPTZ;

-- Down:
-- ALTER TABLE users DROP COLUMN billing_locked_until;
-- ALTER TABLE users DROP COLUMN billing_failed_attempts;
-- ALTER TABLE login_sessions DROP COLUMN billing_identity_id;
