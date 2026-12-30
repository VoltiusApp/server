ALTER TABLE users ADD COLUMN billing_checkout_session_id TEXT NULL;

-- Down:
-- ALTER TABLE users DROP COLUMN billing_checkout_session_id;
