# Releasing a version

Releases are for people who self-host. Production keeps running `sha-<short>`, see
[deploy-server.md](deploy-server.md).

| Image tag | Moves |
|---|---|
| `latest` | with every push to `main` |
| `stable` | with every release |
| `0.2.0` | never |
| `sha-<short>` | never |

## Steps

1. Raise `version` in `Cargo.toml`, run `cargo update -p voltius-server` so `Cargo.lock` follows, and
   merge that to `main`. Raise the minor version when people have to do something while updating, such as
   changing a setting, and the patch version otherwise.
2. Wait until the `docker` workflow has finished for that commit.
3. Tag it:

   ```sh
   git fetch origin
   git tag v0.2.0 <commit>
   git push origin v0.2.0
   ```

   Don't create the release on the GitHub website. It would be public before the check has run, and the
   workflow leaves an existing release alone, so the generated notes would be missing.

`.github/workflows/release.yml` then adds `0.2.0` and `stable` to the image that is already there and
creates the GitHub release. Nothing is rebuilt. The notes list the new settings in `.env.example`, the new
migrations and the merged pull requests since the last release, and can be edited afterwards.

## When it fails

Nothing has been published if the check at the start fails:

- **The tag is not `v<major>.<minor>.<patch>`, differs from `Cargo.toml` or is not on `main`.** Delete the
  tag (`git push origin :refs/tags/v0.2.0`), fix the cause and tag again.
- **The image does not exist.** The `docker` workflow has not finished or was red. Once it is green, run the
  failed release again in the Actions tab.

Push one tag at a time and wait for its run, because GitHub cancels a waiting run when another one joins
the queue. Running a release again is safe. It never changes a version that is already published, and leaves an
existing GitHub release as it is. Tagging an older commit with a lower version than the newest release
doesn't move `stable`.

## Security fixes

Release them right away. People on `stable` don't get a fix before that.
