ALTER TABLE users ADD COLUMN billing_scheduled_tier TEXT NULL
    CHECK (billing_scheduled_tier IN ('pro', 'teams', 'business'));
ALTER TABLE users ADD COLUMN billing_scheduled_seats INTEGER NULL;
ALTER TABLE users ADD COLUMN billing_scheduled_at TIMESTAMPTZ NULL;

-- Down:
-- ALTER TABLE users DROP COLUMN billing_scheduled_at;
-- ALTER TABLE users DROP COLUMN billing_scheduled_seats;
-- ALTER TABLE users DROP COLUMN billing_scheduled_tier;
