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
    team_id       UUID NOT NULL REFERENCES team_sso(team_id) ON DELETE CASCADE,
    domain        TEXT NOT NULL,
    token         TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at   TIMESTAMPTZ NULL,
    missing_since TIMESTAMPTZ NULL,
    PRIMARY KEY (team_id, domain)
);

CREATE UNIQUE INDEX idx_team_sso_domains_verified ON team_sso_domains (domain) WHERE verified_at IS NOT NULL;

CREATE TABLE team_sso_members (
    team_id      UUID NOT NULL REFERENCES team_sso(team_id) ON DELETE CASCADE,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject      TEXT NOT NULL,
    email        TEXT NOT NULL,
    signed_in_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id),
    UNIQUE (team_id, subject)
);

CREATE INDEX idx_team_sso_members_user ON team_sso_members (user_id);

CREATE TABLE team_former_members (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    left_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);

CREATE INDEX idx_team_former_members_user ON team_former_members (user_id);

-- A deleted team or account takes its memberships with it and leaves nothing to remember.
CREATE FUNCTION team_members_remember_former() RETURNS trigger AS $$
BEGIN
  INSERT INTO team_former_members (team_id, user_id)
  SELECT t.id, u.id FROM teams t, users u WHERE t.id = OLD.team_id AND u.id = OLD.user_id
  ON CONFLICT (team_id, user_id) DO UPDATE SET left_at = now();
  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER team_members_remember_former
  AFTER DELETE ON team_members
  FOR EACH ROW EXECUTE FUNCTION team_members_remember_former();

INSERT INTO team_former_members (team_id, user_id, left_at)
SELECT a.team_id, u.id, max(a.created_at) FROM audit_logs a JOIN users u ON u.id::text = a.target_id
WHERE a.action = 'member.removed' GROUP BY a.team_id, u.id;

-- Down:
-- DROP TRIGGER team_members_remember_former ON team_members;
-- DROP FUNCTION team_members_remember_former();
-- DROP TABLE team_former_members;
-- DROP TABLE team_sso_members;
-- DROP TABLE team_sso_domains;
-- DROP TABLE team_sso;
