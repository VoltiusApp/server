#!/usr/bin/env bash
# The steps of .github/workflows/release.yml, run from a full checkout of the tagged commit.
#
#   scripts/release.sh check <tag>            refuses a tag that can't be released, prints newest=true|false
#   scripts/release.sh image <tag> <newest>   adds the version, and `stable` if newest, to the commit's image
#   scripts/release.sh notes <tag>            prints the release notes
#
# `image` and `notes` need IMAGE, `notes` also needs GITHUB_REPOSITORY and a gh login.
# The backticks are Markdown.
# shellcheck disable=SC2016
set -euo pipefail

die() { echo "release: $*" >&2; exit 1; }

usage="usage: $0 check|image|notes <tag> [newest]"
command=${1:?$usage}
tag=${2:?$usage}
version=${tag#v}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "$tag is not v<major>.<minor>.<patch>"

release_tags() { git tag --list 'v*' --sort=-version:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$'; }

# The release before this one, empty for the first.
previous_tag() { release_tags | awk -v tag="$tag" 'last == tag { print } { last = $0 }'; }

check() {
  local crate
  crate=$(sed -nE '/^version = /{s/.*"(.*)".*/\1/p;q}' Cargo.toml)
  [ "$crate" = "$version" ] || die "$tag does not match version $crate in Cargo.toml"
  git merge-base --is-ancestor HEAD origin/main || die "$tag is not on main"
  if [ "$(release_tags | head -1)" = "$tag" ]; then echo "newest=true"; else echo "newest=false"; fi
}

digest() { docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'; }

image() {
  local newest=${1:?$usage} sha source revisions released
  sha=$(git rev-parse HEAD)
  source="$IMAGE:sha-${sha::7}"
  docker buildx imagetools inspect "$source" > /dev/null \
    || die "$source does not exist. Wait for the docker workflow on main, then run this again."

  # Seven characters can stand for two commits, so compare the whole one, for both architectures.
  revisions=$(docker buildx imagetools inspect "$source" --format '{{json .Image}}' \
    | jq -r '[.["linux/amd64", "linux/arm64"].config.Labels["org.opencontainers.image.revision"]] | unique | join(" ")')
  [ "$revisions" = "$sha" ] || die "$source was built from '$revisions', not from $sha"

  # A published version never changes. Running a release again is fine.
  if released=$(digest "$IMAGE:$version" 2>&1); then
    [ "$released" = "$(digest "$source")" ] || die "$IMAGE:$version is already published with another digest"
  elif [[ $released != *"not found"* ]]; then
    die "can't tell whether $IMAGE:$version exists: $released"
  fi

  local tags=(-t "$IMAGE:$version")
  [ "$newest" = true ] && tags+=(-t "$IMAGE:stable")
  docker buildx imagetools create "${tags[@]}" "$source"
}

# Names of the settings in .env.example at a commit, set or commented out.
settings() { git show "$1:.env.example" | sed -nE 's/^(# ?)?([A-Z][A-Z0-9_]+)=.*/\2/p' | sort -u; }

list() { sed 's/.*/- `&`/'; }

notes() {
  local previous added migrations
  previous=$(previous_tag)
  printf 'Image: `%s:%s`\n\n' "$IMAGE" "$version"
  if [ -z "$previous" ]; then
    echo "This is the first release with a version number. What changed before it is in the commit history."
    return
  fi

  added=$(comm -13 <(settings "$previous") <(settings HEAD))
  if [ -n "$added" ]; then
    printf '## New settings\n\n%s\n\n' "$(list <<< "$added")"
    printf '[`.env.example`](https://github.com/%s/blob/%s/.env.example) explains them. ' "$GITHUB_REPOSITORY" "$tag"
    printf 'Update your `compose.yml` too, otherwise they may not reach the server.\n\n'
  fi

  migrations=$(git diff --name-only --diff-filter=A "$previous" HEAD -- migrations/ | sed 's|^migrations/||')
  if [ -n "$migrations" ]; then
    printf '## Database migrations\n\nThey run on the first start and stay when you go back to an older version.\n\n'
    printf '%s\n\n' "$(list <<< "$migrations")"
  fi

  gh api "repos/$GITHUB_REPOSITORY/releases/generate-notes" \
    -f tag_name="$tag" -f previous_tag_name="$previous" --jq .body
}

case $command in
  check) check ;;
  image) image "${3:-}" ;;
  notes) notes ;;
  *) die "$usage" ;;
esac
