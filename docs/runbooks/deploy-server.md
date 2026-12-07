# Deploying voltius-server

Production runs on the same host as the database, as the `voltius-server` container in the
`voltius` compose project, behind a Cloudflare tunnel and the `voltius-lb` load balancer (Caddy,
`Caddyfile` at the root of the tree). The image comes from GHCR; the host does not compile Rust.

| Port (loopback) | Reaches |
|---|---|
| `127.0.0.1:14372` | `voltius-lb`, which routes to every ready instance; the tunnel enters here |
| `127.0.0.1:14373` | `voltius-server` itself, for per-instance checks |

Merging or pushing a commit does not change production. Only a pull + recreate does.

## Where things live

| Thing | Location |
|---|---|
| Deployment tree | `/home/ubuntu/fourretout/voltius-server` |
| Compose project | `-p voltius -f compose.prod.yml` |
| Environment | `.env.prod` in that tree (untracked, gitignored, mode 600, must survive every operation) |
| Image | `ghcr.io/voltiusapp/voltius-server:sha-<short>` |

The tree is owned by `ubuntu`, which is in the `docker` group, so no command below needs `sudo`.
Read the path back off the container rather than trusting this document:

```sh
docker inspect voltius-server --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}'
```

## Images

`.github/workflows/docker.yml` publishes on every push to `main`: `latest`, `sha-<short>`, and the
branch name, as one multi-arch manifest covering `linux/amd64` and `linux/arm64`.

Deploy `sha-<short>`, never `latest`. `latest` is mutable and overlapping pushes race on it, so
`latest` cannot be rolled back to and cannot be reasoned about after the fact.

`SERVER_TAG` in `.env.prod` selects the tag. `compose.prod.yml` refuses to start without it.

## Deploy

1. Pick the commit and confirm the image exists with both architectures:

   ```sh
   SHA=$(git -C /home/ubuntu/fourretout/voltius-dev/server rev-parse --short=7 origin/main)
   docker buildx imagetools inspect ghcr.io/voltiusapp/voltius-server:sha-$SHA
   ```

2. Review what actually changes, including migrations:

   ```sh
   git -C /home/ubuntu/fourretout/voltius-dev/server diff --stat <deployed-sha>..$SHA
   ```

   `main` is the integration branch for this repo — `dev` is abandoned. Migrations run
   automatically at startup via `sqlx::migrate!`, so a migration in the diff means the recreate
   also changes the schema, and a rollback will not undo it. Migrations from 079 on passed the
   `migrations` workflow on their PR, but against `main` as it stood then, not against the deployed
   sha. When the range contains a migration, test the exact pairing before deploying, and wait for it
   to pass:

   ```sh
   gh workflow run migrations -R VoltiusApp/server -f deployed=<deployed-sha> -f target=$SHA
   gh run watch -R VoltiusApp/server "$(gh run list -R VoltiusApp/server -w migrations -e workflow_dispatch -L 1 --json databaseId --jq '.[0].databaseId')"
   ```

   A PR labelled `contract-migration` deliberately breaks compatibility: deploy it only once the
   release that expanded the object is running.

3. Pull first, so the download is not part of the outage window:

   ```sh
   cd /home/ubuntu/fourretout/voltius-server
   SERVER_TAG=sha-$SHA docker compose -p voltius --env-file .env.prod -f compose.prod.yml pull server
   ```

4. Record the tag you are leaving, for rollback, then set the new one in `.env.prod`:

   ```sh
   grep ^SERVER_TAG .env.prod
   ```

   Edit `SERVER_TAG=sha-<new>` in place. Do not rewrite the file wholesale; it holds every
   production secret.

5. Recreate and wait for health:

   ```sh
   docker compose -p voltius --env-file .env.prod -f compose.prod.yml up -d server
   docker inspect voltius-server --format '{{.State.Health.Status}}'
   ```

   `--env-file` is required. Without it compose prints a wall of "variable is not set" warnings and
   starts the server with empty secrets, which fails at the first authenticated request rather than
   at startup.

6. Once the checks under Verify pass, re-pack the secrets bundle (`bootstrap-host.md`, "The secrets
   bundle"). It carries `.env.prod`, so until then it names the tag you just left, and
   `ansible/migrate.yml` refuses to move a host whose bundle disagrees with the image it runs.

## The load balancer

`voltius-lb` stays up across server deploys: `up -d server` does not touch it. While the only
instance drains and restarts it holds incoming requests (up to 10 s, `lb_try_duration`) until
`/ready` answers again, so a deploy shows up as a few seconds of latency rather than errors. Open
SSE streams are closed by the drain and reconnect on their own.

Recreating `voltius-lb` itself (a `Caddyfile` change, a new Caddy image) cuts every open SSE
stream and terminal socket at once; the apps reconnect. Compose does not notice a changed
`Caddyfile` (it is a bind mount), so a plain `up -d lb` keeps the old config, and the next restart
of the container would load the new one unvalidated. Validate, then force the recreate right away:

```sh
docker run --rm -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" "$(docker inspect -f '{{.Config.Image}}' voltius-lb)" \
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose -p voltius --env-file .env.prod -f compose.prod.yml up -d --force-recreate lb
```

To take the load balancer out of the path, point the tunnel back at the server first:
`service = "http://voltius-server:8080"` in `infra/cloudflare/tunnel_api.tf`, then `tofu apply` in
`voltius-tofu/infra/cloudflare`. The server answers on its container port whatever its host port,
so that alone bypasses Caddy. Only if an older `compose.prod.yml` that publishes the server on
14372 must come back: `docker stop voltius-lb && docker rm voltius-lb` first, then `up -d server`
with that file; otherwise the server cannot bind 14372 and stays down.

The upstream list already names `voltius-server-b`. While it does not exist, Caddy counts it as
unhealthy and routes everything to `voltius-server`; turning on a second instance needs no
`Caddyfile` change.

Caddy trusts `X-Forwarded-For` from private ranges only (cloudflared on the `cloudflare` network,
loopback) and appends cloudflared's address; the server's `TRUSTED_PROXIES` must cover that
network so it keeps taking the caller's address.

## Verify

```sh
curl -fsS http://127.0.0.1:14373/ready
curl -fsS http://127.0.0.1:14372/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:14372/v1/billing/subscription
```

`/ready` on the instance must answer `"ready": true`. `/health` through the load balancer must
return 200. The unauthenticated billing call must return **401**: 401 proves the
route is registered and the secrets loaded, 404 means the route is missing from this image, and 500
means a secret is blank.

Confirm the image the container is actually running matches the manifest digest from step 1:

```sh
docker inspect voltius-server --format '{{.Image}}'
```

For reading `/metrics` and confirming `/health/deep` after the recreate, see `monitoring.md`.

If a migration shipped, confirm it applied:

```sh
docker exec voltius-db psql -U voltius -d voltius -t \
  -c "SELECT version, description, success FROM _sqlx_migrations ORDER BY version DESC LIMIT 2;"
```

## Rollback

Set `SERVER_TAG` back to the previous `sha-<short>` and repeat steps 3 and 5. The old image is
already in the local cache, so this is seconds.

A rollback reverts the binary, never the schema. If the deploy applied a migration, the older
binary must still work against the new schema — which is the reason to check that before deploying,
not after.

## Cutover from the old local-build setup — done 2026-09-21

Production now runs `ghcr.io/voltiusapp/voltius-server:sha-469337c`, with the deployment tree at
`bfd0f9a` and `SERVER_TAG` in `.env.dockhand`. The previous locally built image is kept as
`voltius-server:pre-ghcr-20260921` for rollback.

The cutover was deliberately content-neutral: `sha-469337c` is the same commit the running binary was
built from, verified by comparing `strings` output for `effective_seats`,
`team_member_permission_overrides` and the embedded `CREATE TABLE team_rotation_requests` — 1/1, 6/6,
1/1 against the old image. No migration ran (`Migrations applied successfully` with nothing new), and
`/health`, `/v1/billing/subscription` and `/v1/teams` answered 200, 401, 401 both locally and through
the tunnel at `https://api.voltius.app`.

The steps, for reference or for a second host:

1. Confirm the tree's tracked files are clean and at the commit whose image you are about to
   deploy. `git status --porcelain` in the tree shows untracked leftovers (`.env.prod` and its
   backups, `build.rs`, orphan `src/*.rs` files); those are expected and are not copied into a
   CI-built image.
2. Keep the last locally built image as a fallback: `docker tag voltius-server:latest voltius-server:pre-ghcr-<date>`.
3. Add `SERVER_TAG=sha-<short>` to `.env.prod`.
4. Update `compose.prod.yml` in the tree to this repo's version (`image:` instead of `build: .`).
5. Deploy as above.

Local builds took 13–17 minutes on this host's 2 cores, competing with the running server for CPU
the whole time. CI finishes sooner and the host no longer needs a Rust toolchain or a build cache.

## Move out of the dockhand volume — done 2026-10-18

Until 2026-10-18 the deployment tree lived at
`/var/lib/docker/volumes/dockhand_dockhand_data/_data/stacks/Docker/voltius`, root-owned, with the
environment in `.env.dockhand`: Dockhand had created the stack and the files stayed in its volume.
Dockhand was then retired from the host, and the tree was copied to
`/home/ubuntu/fourretout/voltius-server` — the layout `bootstrap-host.sh` and `ansible/` already
produce — owned by `ubuntu`, with the environment renamed to `.env.prod` (mode 600, byte-identical).

`docker compose config` gave the same output from both trees before the switch. The server was then
recreated with `--force-recreate --no-deps` on the same image (`sha-afe9104`), healthy after about
15 seconds, and `/health`, `/v1/billing/subscription` and `https://api.voltius.app/health/deep`
answered 200, 401 and 200. The container's compose labels now point at the new tree.

The old copy in the dockhand volume is stale from that moment. Do not deploy from it.
