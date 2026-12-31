# Contributing to the Voltius server

Bug fixes and improvements are welcome. Everyone taking part in this project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting issues

- Search existing issues before opening a new one.
- Say whether you self-host or use the hosted service, which version or image tag you run, and how to reproduce the problem.
- For security vulnerabilities, **do not open a public issue**. See [SECURITY.md](SECURITY.md) for how to report them.

## Development setup

[docs/development.md](docs/development.md) explains how to run the server and its tests locally and what to watch out for with settings, migrations and jobs. [docs/architecture.md](docs/architecture.md) shows how the server is built and where things are.

## Before you open a pull request

- Your own lines are formatted like rustfmt does it. Don't run `cargo fmt` over everything, it would rewrite files you didn't touch.
- `cargo clippy --locked --all-targets -- -D warnings` passes.
- `cargo test --locked --all-targets` passes.
- New environment variables are documented in `.env.example`, passed through in `compose.yml` if self-hosters can set them, and in `compose.prod.yml` if the hosted service uses them.
- New migrations go into `migrations/` and never change one that has already shipped.
- State that more than one request must see (fan-out, presence, counters) goes into Postgres, not into an in-process map or channel. [CLAUDE.md](CLAUDE.md) explains why.

## Commit messages

Use the format `type(scope): short description`, for example `fix(team-sync): refuse vault-key writes without the current DEK`. Common types are `feat`, `fix`, `refactor`, `chore`, `docs` and `perf`. Keep the subject line under 72 characters.

## Pull requests

Open the pull request against `main` and keep it to one logical change. Explain what changes and why, and how you tested it.

## License

The server is licensed under the AGPLv3, see [LICENSE](LICENSE). By contributing you agree that your contribution is licensed the same way.
