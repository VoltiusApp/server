CREATE TABLE team_sso (
    team_id       UUID PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    name          TEXT NOT NULL,
    auto_join     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE team_sso_domains (
    team_id     UUID NOT NULL REFERENCES team_sso(team_id) ON DELETE CASCADE,
    domain      TEXT NOT NULL,
    token       TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at TIMESTAMPTZ NULL,
    PRIMARY KEY (team_id, domain)
);

CREATE UNIQUE INDEX idx_team_sso_domains_verified ON team_sso_domains (domain) WHERE verified_at IS NOT NULL;

CREATE TABLE team_sso_members (
    team_id      UUID NOT NULL REFERENCES team_sso(team_id) ON DELETE CASCADE,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject      TEXT NOT NULL,
    email        TEXT NOT NULL,
    signed_in_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    joined_at    TIMESTAMPTZ NULL,
    PRIMARY KEY (team_id, user_id),
    UNIQUE (team_id, subject)
);

CREATE INDEX idx_team_sso_members_user ON team_sso_members (user_id);

-- Down:
-- DROP TABLE team_sso_members;
-- DROP TABLE team_sso_domains;
-- DROP TABLE team_sso;
