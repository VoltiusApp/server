CREATE TABLE presence_streams (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    instance_id uuid NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz
);
CREATE INDEX presence_streams_user ON presence_streams (user_id);
CREATE INDEX presence_streams_instance_open ON presence_streams (instance_id) WHERE closed_at IS NULL;

CREATE TABLE user_presence (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    online boolean NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE connection_usage (
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    connection_id text NOT NULL,
    since timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, connection_id)
);
