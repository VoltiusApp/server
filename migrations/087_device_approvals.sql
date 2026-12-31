CREATE TABLE device_approvals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    secret_hash     TEXT NOT NULL,
    device_name     TEXT NULL,
    device_platform TEXT NULL,
    commitment      TEXT NOT NULL,
    answer          TEXT NULL,
    opening         TEXT NULL,
    sealed          TEXT NULL,
    refused_at      TIMESTAMPTZ NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_device_approvals_expiry ON device_approvals (expires_at);

-- Down:
-- DROP TABLE device_approvals;
