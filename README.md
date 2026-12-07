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

One server is the default and all most installs need. Running several instances on one database is
optional: set `ALLOW_MULTIPLE_INSTANCES=true` on each and put a load balancer that checks `/ready` in
front. Each instance tells the others to reach it on port 8081 at the address it reaches the database
from; set `INTERNAL_URL` where they cannot. See
[docs/runbooks/deploy-server.md](./docs/runbooks/deploy-server.md), "Two instances".

Business customers who self-host receive a **commercial license exception** alongside their subscription, allowing private modifications without AGPLv3 obligations. See [COMMERCIAL_LICENSE.md](./COMMERCIAL_LICENSE.md).

All configuration knobs are documented inline in [`.env.example`](./.env.example), including `TEAM_OBJECTS_MIN_CLIENT_VERSION` — an opt-in floor below which clients are refused when *writing* team vault objects (reads are never gated). Leave it unset until your users have updated.

Full self-hosting guide (env vars, reverse proxy, admin dashboard, updating) — [docs.voltius.app/self-hosting](https://docs.voltius.app/self-hosting/).
