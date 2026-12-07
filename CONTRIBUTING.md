# Contributing to the Voltius server

Bug fixes and improvements are welcome. Everyone taking part in this project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting issues

- Search existing issues before opening a new one.
- Say whether you self-host or use the hosted service, which version or image tag you run, and how to reproduce the problem.
- For security vulnerabilities, **do not open a public issue**. See [SECURITY.md](SECURITY.md) for how to report them.

## Development setup

Copy `.env.example` to `.env`, fill in your values and start the stack with `docker compose up -d`. The self-hosting guide at [docs.voltius.app/self-hosting](https://docs.voltius.app/self-hosting/) explains every setting.

The tests need a Postgres database. CI points `TEST_DATABASE_URL` at a throwaway `postgres:16-alpine` container, and you can do the same locally.

## Before you open a pull request

- `cargo fmt` leaves nothing to change.
- `cargo clippy --all-targets -- -D warnings` passes.
- `cargo test --all-targets` passes.
- New migrations go into `migrations/` and never change one that has already shipped.
- State that more than one request must see (fan-out, presence, counters) goes into Postgres, not into an in-process map or channel. [CLAUDE.md](CLAUDE.md) explains why.

## Commit messages

Use the format `type(scope): short description`, for example `fix(team-sync): refuse vault-key writes without the current DEK`. Common types are `feat`, `fix`, `refactor`, `chore`, `docs` and `perf`. Keep the subject line under 72 characters.

## Pull requests

Open the pull request against `main` and keep it to one logical change. Explain what changes and why, and how you tested it.

## License

The server is licensed under the AGPLv3, see [LICENSE](LICENSE). By contributing you agree that your contribution is licensed the same way.
