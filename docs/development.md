# Development

You need a stable [Rust](https://rustup.rs) toolchain, a C compiler with the OpenSSL headers (`build-essential pkg-config libssl-dev` on Debian and Ubuntu), and Docker for the database. On Windows, build and test in WSL or a container.

## Run it locally

Start a database:

```bash
docker run -d --name voltius-dev-db -p 5432:5432 \
  -e POSTGRES_USER=voltius -e POSTGRES_PASSWORD=voltius -e POSTGRES_DB=voltius \
  postgres:16-alpine
```

Then start the server:

```bash
export DATABASE_URL=postgres://voltius:voltius@localhost:5432/voltius
export JWT_SECRET=dev-secret
cargo run
```

It applies the migrations and listens on `http://localhost:8080`, unless `PORT` says otherwise. `curl http://localhost:8080/v1/meta` shows which features are on.

`docker compose up -d` runs the published image from GHCR, not your checkout.

## Tests

Many tests need a database. Without `TEST_DATABASE_URL` they are skipped and the run is still green, so always set it. Use a separate database that may be overwritten:

```bash
docker exec voltius-dev-db createdb -U voltius voltius_test
export TEST_DATABASE_URL=postgres://voltius:voltius@localhost:5432/voltius_test
export JWT_SECRET=ci-test-secret
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

CI runs the same two commands with the latest stable Rust. If clippy only complains there, run `rustup update`.

The code isn't formatted with rustfmt throughout, so `cargo fmt` would rewrite dozens of files you didn't touch. Format your own lines and leave the rest alone.

## Common changes

### A new setting

Add it to `src/settings.rs` and read it with `settings::get` or `settings::parsed`. Clippy rejects reading environment variables anywhere else. Then document it in `.env.example` and pass it through in `compose.yml` if self-hosters can set it, and in `compose.prod.yml` if the hosted service uses it. Otherwise it never reaches the container.

### A migration

Add the next number in `migrations/` and never change a file that has shipped. During a deploy the previous version of the server still runs on the new schema, so add columns first and remove old ones in a later release. The rules are in [CLAUDE.md](../CLAUDE.md), and the `migrations` workflow checks them.

### A periodic job

Give it its own key in `jobs::Job` and run it through `jobs::exclusive` or `jobs::spawn_every`, so two instances never run it at the same time. Running it twice must do no harm.

### An admin endpoint

Put it under `/v1/admin` and write an audit entry for everything that changes data. If the [admin dashboard](https://github.com/VoltiusApp/admin-dashboard) should use it, link the two pull requests.
