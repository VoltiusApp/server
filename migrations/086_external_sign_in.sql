CREATE TABLE user_external_identities (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider     TEXT NOT NULL,
    subject      TEXT NOT NULL,
    email        TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ NULL,
    UNIQUE (provider, subject),
    UNIQUE (user_id, provider)
);

CREATE TABLE external_sign_ins (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider        TEXT NOT NULL,
    state_hash      TEXT NOT NULL UNIQUE,
    app_secret_hash TEXT NOT NULL,
    pkce_verifier   TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    return_to       JSONB NOT NULL,
    subject         TEXT NULL,
    email           TEXT NULL,
    owns_email      BOOLEAN NOT NULL DEFAULT FALSE,
    code_hash       TEXT NULL UNIQUE,
    ticket_hash     TEXT NULL UNIQUE,
    claimed_at      TIMESTAMPTZ NULL,
    consumed_at     TIMESTAMPTZ NULL,
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_external_sign_ins_expiry ON external_sign_ins (expires_at);

ALTER TABLE users ADD COLUMN uses_recovery_key BOOLEAN NOT NULL DEFAULT FALSE;

-- Down:
-- ALTER TABLE users DROP COLUMN uses_recovery_key;
-- DROP TABLE external_sign_ins;
-- DROP TABLE user_external_identities;
