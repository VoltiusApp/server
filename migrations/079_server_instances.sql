CREATE TABLE server_instances (
    id uuid PRIMARY KEY,
    internal_url text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    lease_until timestamptz NOT NULL,
    draining boolean NOT NULL DEFAULT false
);
