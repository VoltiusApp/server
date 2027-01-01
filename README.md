# Voltius Server

[![CI status](https://github.com/VoltiusApp/server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/VoltiusApp/server/actions/workflows/ci.yml)
[![Docker build status](https://github.com/VoltiusApp/server/actions/workflows/docker.yml/badge.svg?branch=main)](https://github.com/VoltiusApp/server/actions/workflows/docker.yml)
[![License: AGPLv3](https://img.shields.io/badge/license-AGPLv3-blue)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-docs.voltius.app-06b6d4)](https://docs.voltius.app/self-hosting/)

The sync server behind [Voltius](https://github.com/VoltiusApp/voltius), written in Rust. It handles accounts, sync between devices, teams and shared terminals.

Vault contents are encrypted on your devices before they reach the server, so it stores data it can't read. You can use the hosted service or run the server yourself. Self-hosting unlocks every paid feature and needs nothing but Docker.

## Quick start

```bash
git clone https://github.com/VoltiusApp/server voltius-server
cd voltius-server
echo "JWT_SECRET=$(openssl rand -hex 32)" > .env
docker compose up -d
```

The server listens on port 14372 and brings its own Postgres. In the app, open **Custom server URL** on the sign-in screen and enter `http://<your-host>:14372`. Before you open it to the internet, put a [reverse proxy with HTTPS](https://docs.voltius.app/self-hosting/quickstart/#behind-a-reverse-proxy) in front.

Or let Railway host it for you:

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/voltius-server?referralCode=_euqa6&utm_medium=integration&utm_source=template&utm_campaign=voltius-server)

## Documentation

| For | Page | What it covers |
|---|---|---|
| Self-hosting | [Self-hosting guide](https://docs.voltius.app/self-hosting/) | Setup, web portal, admin dashboard and updates |
| | [Settings](https://docs.voltius.app/self-hosting/environment/) | The settings for self-hosting, also commented in [`.env.example`](.env.example) |
| | [Several instances](https://docs.voltius.app/self-hosting/infrastructure/#running-several-instances) | Running two or more servers on one database |
| Development | [Development](docs/development.md) | Local setup, tests and common changes |
| | [Architecture](docs/architecture.md) | How the server is built and where things are in the code |
| Voltius production | [Runbooks](docs/runbooks) | [Release](docs/runbooks/release.md), [deploy](docs/runbooks/deploy-server.md), [monitoring](docs/runbooks/monitoring.md), [restoring the database](docs/runbooks/restore-database.md) and [rebuilding the host](docs/runbooks/bootstrap-host.md) |
| | [infra](infra/README.md) and [ansible](ansible/README.md) | DNS, tunnels, machines and host setup |

## Help and contributing

Report bugs in the [issue tracker](https://github.com/VoltiusApp/server/issues). Security problems go to the address in [SECURITY.md](SECURITY.md), not into an issue. If you want to change something, start with [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The server is licensed under the [AGPLv3](LICENSE). Voltius Business subscribers who self-host may keep their own modifications private, see [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md).
