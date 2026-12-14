CREATE TABLE sync_blob_versions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id   text NOT NULL,
    blob        bytea NOT NULL,
    metadata    jsonb NOT NULL,
    size_bytes  int NOT NULL,
    captured_at timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    reason      text NOT NULL DEFAULT 'auto' CHECK (reason IN ('auto', 'pre_restore'))
);

CREATE INDEX idx_sync_blob_versions_user_captured ON sync_blob_versions (user_id, captured_at DESC);
