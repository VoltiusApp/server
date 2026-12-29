CREATE UNLOGGED TABLE rate_limit_counters (
    bucket text NOT NULL,
    key text NOT NULL,
    window_start timestamptz NOT NULL,
    count integer NOT NULL,
    PRIMARY KEY (bucket, key, window_start)
);
