ALTER TABLE terminal_sessions
    ADD COLUMN owner_instance uuid,
    ADD COLUMN host_gone_at timestamptz,
    ADD COLUMN host_public_key text;

CREATE TABLE terminal_session_removed (
    session_id uuid NOT NULL REFERENCES terminal_sessions(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    removed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, user_id)
);

CREATE TABLE terminal_session_participants (
    session_id uuid NOT NULL REFERENCES terminal_sessions(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    instance_id uuid NOT NULL,
    joined_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, user_id)
);
