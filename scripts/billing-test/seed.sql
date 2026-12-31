-- Billing release gate (Task 10): synthetic users for the Stripe sandbox run. Never run against production.
INSERT INTO users (id, email, account_id, auth_hash, handle, subscription_tier, billing_provider,
                   billing_customer_id, billing_subscription_id, billing_subscription_status,
                   subscription_renews_at, trial_ends_at, email_verified)
VALUES ('00000000-0000-4000-8000-000000000001', 'first-customer@example.invalid', gen_random_uuid(), 'x',
        'first-customer', 'pro', 'lemonsqueezy', 'ls_cus_fake_1', 'ls_fake_1', 'active',
        now() + interval '1 year', NULL, true);
INSERT INTO users (id, email, account_id, auth_hash, handle, email_verified)
SELECT ('00000000-0000-4000-8000-0000000000' || lpad(n::text, 2, '0'))::uuid,
       'user' || n || '@example.invalid', gen_random_uuid(), 'x', 'user' || n, true
FROM generate_series(10, 30) AS n;
