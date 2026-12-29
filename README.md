# Voltius Server

Axum/Rust API server for Voltius. Licensed under **AGPLv3** — see [LICENSE](./LICENSE).

## Self-Hosting

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/voltius-server?referralCode=_euqa6&utm_medium=integration&utm_source=template&utm_campaign=voltius-server)

```bash
cp .env.example .env
# Edit .env with your values
docker compose up -d
```

Listening on `http://0.0.0.0:14372` by default (override with `HOST_PORT` in `.env`).

One server is the default and all most installs need. To run two or more on one database:

- Put any load balancer in front that health-checks `/ready` (not `/health`), passes SSE and
  WebSocket traffic through unbuffered, and holds or retries requests for a few seconds while an
  instance restarts.
- Give every instance the same `JWT_SECRET` and `DATABASE_URL`, and set
  `ALLOW_MULTIPLE_INSTANCES=true` and `RATE_LIMIT_SHORT_SOURCE=postgres` on all of them.
- Let the instances reach each other on port 8081, and never publish it. Each one announces the
  address it reaches the database from; set `INTERNAL_URL` on any instance the others cannot reach
  there.
- Raise Postgres `max_connections` to at least the number of instances times
  `DATABASE_MAX_CONNECTIONS` (default 10), plus room for backups and `psql`.

More in the [self-hosting guide](https://docs.voltius.app/self-hosting/infrastructure/#running-several-instances)
and in [docs/runbooks/deploy-server.md](./docs/runbooks/deploy-server.md), "Two instances".

Business customers who self-host receive a **commercial license exception** alongside their subscription, allowing private modifications without AGPLv3 obligations. See [COMMERCIAL_LICENSE.md](./COMMERCIAL_LICENSE.md).

All configuration knobs are documented inline in [`.env.example`](./.env.example), including `TEAM_OBJECTS_MIN_CLIENT_VERSION` — an opt-in floor below which clients are refused when *writing* team vault objects (reads are never gated). Leave it unset until your users have updated.

Full self-hosting guide (env vars, reverse proxy, admin dashboard, updating) — [docs.voltius.app/self-hosting](https://docs.voltius.app/self-hosting/).
