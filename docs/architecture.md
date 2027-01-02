# Architecture

The server is one Rust binary built on [axum](https://github.com/tokio-rs/axum), with Postgres as its only dependency. It keeps no files on disk.

## What the server knows

The apps encrypt vault contents before uploading them. The server stores the encrypted data and the encrypted keys that go with it, but not the keys to open them. It does know what it needs to do its job, such as email addresses, handles, team names, members and roles, and devices. For a shared terminal it also knows who takes part and the name of the connection, which may contain a host name.

## Where things are

| Path | Contents |
|---|---|
| `src/main.rs` | Startup, background jobs and most routes |
| `src/routes/` | The handlers, one file per area |
| `src/auth/` | Password hashing, tokens and the middleware that checks them |
| `src/settings.rs` | Every setting, and the one place that reads them, from the environment or from what an admin saved in the dashboard |
| `src/permissions.rs`, `src/object_authz.rs`, `src/team_authority.rs` | Who may do what in a team |
| `src/entitlement.rs`, `src/self_host.rs` | Which plan applies to a user. On a self-hosted server, everything is unlocked. |
| `src/sync_notifier.rs` | Events sent to connected apps and between instances |
| `src/terminal_manager.rs`, `src/terminal_relay.rs` | Shared terminal sessions |
| `src/jobs.rs` | Periodic jobs, each running on one instance at a time |
| `src/test_support.rs` | Helpers for tests that need a database |
| `migrations/` | The database schema, applied at startup |

## How a request is checked

- Public routes such as sign-in and registration are rate-limited, most of them by IP address.
- On the hosted service a Business team can bring its own OpenID Connect provider (`src/team_sso.rs`). It may only
  speak for email domains the team proved with a DNS record, whose owners get an email when it goes missing, and its addresses are reached through
  `src/outside_http.rs`, which refuses private networks. When the team requires it, `require_company_sign_in` refuses the
  team's routes to members whose last company sign-in is too old; Owners always keep access. Shared terminals that are
  already open keep running.
- App routes need a valid token. `auth_middleware` checks it, and the handler then checks the team permission. The WebSocket of a shared terminal checks the token itself.
- `/v1/admin` and `/metrics` need the `ADMIN_SECRET` in the `X-Admin-Key` header. Without `ADMIN_SECRET` on the server, they are switched off.

A second listener on port 8081 is for other instances only. It must never be published.

## Events

When something changes, the server publishes a `SyncEvent` through Postgres (`pg_notify`). Every instance receives it and passes it on over `/v1/sync/stream` to the connected apps of the users it concerns. Some events are commands between instances and never leave the server, for example "end this terminal session".

## Several instances

More than one server can run on the same database. Anything two requests have to agree on is therefore stored in Postgres and not in memory. [CLAUDE.md](../CLAUDE.md) has the rule and the two exceptions, and [deploy-server.md](runbooks/deploy-server.md#two-instances) describes the setup.

## Health endpoints

| Endpoint | Answers |
|---|---|
| `/health` | Is the process running? Doesn't touch the database. |
| `/ready` | Should this instance get traffic? Load balancers should ask this one. |
| `/health/deep` | Does the database answer? Used by the status page. |

Details are in [monitoring.md](runbooks/monitoring.md).
