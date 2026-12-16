-- Settings an admin saved in the dashboard. A variable set in the environment always wins over a row here.
-- Secrets are sealed with a key derived from TOTP_ENC_KEY, so a dump or backup does not carry them in plain text.
CREATE TABLE server_settings (
    key        text PRIMARY KEY,
    value      text,
    sealed     bytea,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL,
    CONSTRAINT server_settings_one_value CHECK ((value IS NULL) <> (sealed IS NULL))
);
