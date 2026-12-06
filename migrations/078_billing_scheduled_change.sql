ALTER TABLE users ADD COLUMN billing_scheduled_tier TEXT NULL
    CHECK (billing_scheduled_tier IN ('pro', 'teams', 'business'));
ALTER TABLE users ADD COLUMN billing_scheduled_seats INTEGER NULL
    CHECK (billing_scheduled_seats IS NULL OR billing_scheduled_seats > 0);
ALTER TABLE users ADD COLUMN billing_scheduled_at TIMESTAMPTZ NULL;
ALTER TABLE users ADD COLUMN billing_interval TEXT NULL
    CHECK (billing_interval IN ('month', 'year'));

-- Down:
-- ALTER TABLE users DROP COLUMN billing_interval;
-- ALTER TABLE users DROP COLUMN billing_scheduled_at;
-- ALTER TABLE users DROP COLUMN billing_scheduled_seats;
-- ALTER TABLE users DROP COLUMN billing_scheduled_tier;
