ALTER TABLE users RENAME COLUMN ls_customer_id TO billing_customer_id;
ALTER TABLE users RENAME COLUMN ls_subscription_id TO billing_subscription_id;
ALTER TABLE users RENAME COLUMN ls_subscription_status TO billing_subscription_status;
ALTER TABLE users RENAME COLUMN ls_variant_id TO billing_price_id;

ALTER TABLE users ADD COLUMN billing_provider TEXT NULL
    CHECK (billing_provider IN ('stripe', 'lemonsqueezy'));

UPDATE users SET billing_provider = 'lemonsqueezy' WHERE billing_subscription_id IS NOT NULL;
UPDATE users SET billing_subscription_status = 'trialing' WHERE billing_subscription_status = 'on_trial';
UPDATE users SET billing_subscription_status = 'past_due' WHERE billing_subscription_status = 'paused';

-- Down (paused -> past_due is not reverted):
-- UPDATE users SET billing_subscription_status = 'on_trial' WHERE billing_subscription_status = 'trialing';
-- ALTER TABLE users DROP COLUMN billing_provider;
-- ALTER TABLE users RENAME COLUMN billing_price_id TO ls_variant_id;
-- ALTER TABLE users RENAME COLUMN billing_subscription_status TO ls_subscription_status;
-- ALTER TABLE users RENAME COLUMN billing_subscription_id TO ls_subscription_id;
-- ALTER TABLE users RENAME COLUMN billing_customer_id TO ls_customer_id;
