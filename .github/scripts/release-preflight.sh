#!/usr/bin/env bash
# Release preflight: the checks that decide whether a version may be released at
# all. The release workflow runs them before anything is built, created, signed
# or pushed, and again right before each push; ci.yml runs `versions` on every
# change so a version bump that misses a file fails at review, not at release.
#
#   release-preflight.sh versions                  tag grammar; manifest, chart and tag agree
#   release-preflight.sh ordering                  the version is above every other v* tag
#   release-preflight.sh release-absent            no release (draft or published) for the tag
#   release-preflight.sh registry-absent NAME REF  ghcr.io/NAME:REF does not exist
#
# Environment: TAG (default: v<manifest version>, which is what a dry run
# releases); CHART_DIR for `versions`; GH_TOKEN and GITHUB_REPOSITORY for
# `release-absent`; GH_TOKEN and GITHUB_ACTOR for `registry-absent`. `versions`
# writes version=, tag= and prerelease= to $GITHUB_OUTPUT when it is set.
set -euo pipefail

# The only versions this pipeline releases: X.Y.Z, or X.Y.Z-alpha.N, -beta.N or
# -rc.N, each number without a leading zero. Anything else is refused, so every
# released version has a total order (see version_key) and an unambiguous
# prerelease flag.
readonly VERSION_RE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.(0|[1-9][0-9]*))?$'

die() {
  echo "::error::$*" >&2
  exit 1
}

manifest_version() {
  sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | head -1
}

# A fixed-width key whose string order is the SemVer precedence of a version
# VERSION_RE accepts: alpha < beta < rc < the release itself.
version_key() {
  local rank
  [[ $1 =~ $VERSION_RE ]] || return 1
  case "${BASH_REMATCH[5]}" in
  alpha) rank=0 ;;
  beta) rank=1 ;;
  rc) rank=2 ;;
  *) rank=3 ;;
  esac
  printf '%010d.%010d.%010d.%d.%010d\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" \
    "${BASH_REMATCH[3]}" "$rank" "${BASH_REMATCH[6]:-0}"
}

is_prerelease() {
  [[ $1 =~ $VERSION_RE ]] && [ -n "${BASH_REMATCH[4]}" ]
}

# A top-level scalar of Chart.yaml, unquoted.
chart_field() {
  sed -n "s/^$1:[[:space:]]*//p" "$CHART_DIR/Chart.yaml" | head -1 | tr -d "\"'" | sed 's/[[:space:]]*$//'
}

tag() {
  echo "${TAG:-v$(manifest_version)}"
}

cmd_versions() {
  local tag version manifest chart_version app_version prerelease=false
  tag=$(tag)
  version=${tag#v}
  [[ $tag == v* && $version =~ $VERSION_RE ]] \
    || die "tag '$tag' is not vX.Y.Z or vX.Y.Z-alpha.N, -beta.N or -rc.N; this pipeline releases nothing else"
  is_prerelease "$version" && prerelease=true

  manifest=$(manifest_version)
  [ -n "$manifest" ] || die "could not read a version from Cargo.toml"
  [ "$manifest" = "$version" ] \
    || die "Cargo.toml says $manifest, which does not match the tag $tag"

  : "${CHART_DIR:?CHART_DIR is not set}"
  chart_version=$(chart_field version)
  app_version=$(chart_field appVersion)
  [ "$chart_version" = "$version" ] \
    || die "$CHART_DIR/Chart.yaml has version '$chart_version'; the chart version tracks the app version, so it must be $version"
  [ "$app_version" = "$tag" ] \
    || die "$CHART_DIR/Chart.yaml has appVersion '$app_version'; it names the image tag, so it must be $tag"

  echo "tag $tag: Cargo.toml $manifest, chart $chart_version, appVersion $app_version, prerelease $prerelease"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      echo "tag=$tag"
      echo "version=$version"
      echo "prerelease=$prerelease"
    } >>"$GITHUB_OUTPUT"
  fi
}

# Versions only increase: the version must be above every other v* tag, including
# tags whose release failed, because a tag is never moved or reused. On a dry run
# the tag must not exist yet; on a tag push it is the tag being released.
cmd_ordering() {
  local tag version key other other_key tags
  tag=$(tag)
  version=${tag#v}
  key=$(version_key "$version") || die "tag '$tag' is not a release version"
  tags=$(git ls-remote --refs --tags origin 'refs/tags/v*') || die "could not list the tags of origin"

  while read -r _ ref; do
    other=${ref#refs/tags/}
    if [ "$other" = "$tag" ]; then
      [ "${GITHUB_REF:-}" = "refs/tags/$tag" ] \
        || die "tag $tag already exists; a tag is never reused, so bump to the next version"
      continue
    fi
    if ! other_key=$(version_key "${other#v}"); then
      echo "::warning::ignoring tag $other: not a release version, so it has no place in the order"
      continue
    fi
    [[ $other_key < $key ]] \
      || die "tag $other is not below $tag; versions only increase, so release a version above $other"
  done <<<"$tags"
  echo "$tag is above every other release tag"
}

# Drafts are listed only to a token with push access, so this needs
# `contents: write` to be a real check.
cmd_release_absent() {
  local tag found
  tag=$(tag)
  found=$(gh api --paginate "repos/${GITHUB_REPOSITORY}/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$tag\") | \"\(.id) draft=\(.draft)\"") \
    || die "could not list the releases of ${GITHUB_REPOSITORY}"
  [ -z "$found" ] \
    || die "a release for $tag already exists ($found); one version is one set of bytes, so nothing is rebuilt or re-uploaded under it"
  echo "no release exists for $tag"
}

# ghcr.io/NAME:REF must not exist yet: pushing over an existing tag replaces what
# it points at. A registry that does not answer is a failure, not a "no". A
# registry that refuses this workflow read access is let through: write access
# implies read access, so a package this token cannot read is one the push below
# cannot overwrite either (it creates a new package, or is refused).
cmd_registry_absent() {
  local name=${1:?usage: registry-absent NAME REF} ref=${2:?usage: registry-absent NAME REF}
  local resp code token

  # `|| resp=...`, not `|| echo`: curl already writes 000 for a failed connection.
  resp=$(curl -sS --retry 3 --retry-connrefused --max-time 30 -w '\n%{http_code}' \
    -u "${GITHUB_ACTOR}:${GH_TOKEN}" \
    "https://ghcr.io/token?scope=repository:${name}:pull&service=ghcr.io") || resp=$'\n000'
  code=${resp##*$'\n'}
  case "$code" in
    200) ;;
    401 | 403)
      unreadable "$name" "$ref" "token endpoint HTTP $code"
      return 0
      ;;
    *) die "ghcr.io token endpoint returned HTTP $code for ${name} - INCONCLUSIVE, not a pass" ;;
  esac
  token=$(jq -r '.token // empty' <<<"${resp%$'\n'*}")
  [ -n "$token" ] || die "ghcr.io returned 200 with no token for ${name} - INCONCLUSIVE"

  code=$(curl -sS --retry 3 --retry-connrefused --max-time 30 -o /dev/null -w '%{http_code}' -I \
    -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://ghcr.io/v2/${name}/manifests/${ref}") || code=000
  case "$code" in
    404) echo "ghcr.io/${name}:${ref} does not exist" ;;
    200) die "ghcr.io/${name}:${ref} already exists; one version is one set of bytes, so it is never pushed again" ;;
    401 | 403) unreadable "$name" "$ref" "manifest HTTP $code" ;;
    *) die "ghcr.io returned HTTP $code for ${name}:${ref} - INCONCLUSIVE, not a pass" ;;
  esac
}

unreadable() {
  echo "::warning::this workflow cannot read ghcr.io/$1 ($3), so it cannot tell whether :$2 exists. Either the package does not exist yet (the push creates it), or it exists without Actions access for ${GITHUB_REPOSITORY:-this repository} and the push is refused with permission_denied. The fix for the second: Package settings -> Manage Actions access -> add this repository with the Write role."
}

main() {
  case "${1:-}" in
  versions) cmd_versions ;;
  ordering) cmd_ordering ;;
  release-absent) cmd_release_absent ;;
  registry-absent) cmd_registry_absent "${@:2}" ;;
  *) die "usage: $0 versions|ordering|release-absent|registry-absent NAME REF" ;;
  esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
