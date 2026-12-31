## What and why

<!-- What does this PR change, and why? Link the issue if there is one, for example "Fixes #123". -->

## Testing

<!-- What did you run or try? Mention anything that needs a migration or a new environment variable. -->

## Checklist

- [ ] My own lines are formatted, files I didn't touch are not reformatted
- [ ] `cargo clippy --locked --all-targets -- -D warnings` passes
- [ ] `cargo test --locked --all-targets` passes
- [ ] New environment variables are documented in `.env.example` and passed through in the compose files
- [ ] No new state shared between requests lives in process memory (see `CLAUDE.md`)
