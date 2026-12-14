#!/usr/bin/env bash
# Exercises release-preflight.sh against fixtures: no network, no repository
# state. Run by ci.yml; run it locally with `.github/scripts/release-preflight-test.sh`.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=SCRIPTDIR/release-preflight.sh
. "$here/release-preflight.sh"

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# --- version grammar and order ----------------------------------------------

ordered=(0.0.2 0.1.0 1.0.0-alpha.1 1.0.0-alpha.2 1.0.0-alpha.10 1.0.0-beta.1 1.0.0-rc.1 1.0.0-rc.2 1.0.0 1.0.1 1.1.0 2.0.0-alpha.0 10.0.0)
for ((i = 1; i < ${#ordered[@]}; i++)); do
  lo=$(version_key "${ordered[i - 1]}") || fail "rejected ${ordered[i - 1]}"
  hi=$(version_key "${ordered[i]}") || fail "rejected ${ordered[i]}"
  [[ $lo < $hi ]] || fail "${ordered[i - 1]} does not sort below ${ordered[i]}"
done

for bad in 1.0 1.0.0.0 v1.0.0 01.0.0 1.01.0 1.0.0-rc.01 1.0.0-rc1 1.0.0-RC.1 1.0.0-rc 1.0.0-dev.1 1.0.0+build.1 1.0.0-rc.1+build ''; do
  if version_key "$bad" >/dev/null; then fail "accepted '$bad'"; fi
done

is_prerelease 1.0.0-alpha.1 || fail "1.0.0-alpha.1 is not a prerelease"
is_prerelease 1.0.0-rc.3 || fail "1.0.0-rc.3 is not a prerelease"
if is_prerelease 1.0.0; then fail "1.0.0 is a prerelease"; fi

# --- versions: manifest, chart and tag agree --------------------------------

FAKE_MANIFEST=
manifest_version() { echo "$FAKE_MANIFEST"; }

chart() { # chart <version> <appVersion>
  mkdir -p "$work/chart"
  printf 'apiVersion: v2\nname: fixture\ntype: application\nversion: %s\nappVersion: "%s"\n' "$1" "$2" >"$work/chart/Chart.yaml"
}

expect_versions() { # expect_versions ok|fail <tag> <manifest> <chart version> <appVersion> [prerelease]
  local want=$1 out rc=0
  FAKE_MANIFEST=$3
  chart "$4" "$5"
  : >"$work/out"
  out=$(TAG=$2 CHART_DIR="$work/chart" GITHUB_OUTPUT="$work/out" cmd_versions 2>&1) || rc=$?
  if [ "$want" = ok ]; then
    [ "$rc" -eq 0 ] || { fail "versions refused tag=$2 manifest=$3 chart=$4/$5: $out"; return; }
    grep -qx "prerelease=$6" "$work/out" || fail "tag $2: expected prerelease=$6, got $(cat "$work/out")"
    grep -qx "version=${2#v}" "$work/out" || fail "tag $2: version output missing"
  else
    [ "$rc" -ne 0 ] || fail "versions accepted tag=$2 manifest=$3 chart=$4/$5"
  fi
}

expect_versions ok v1.0.0-alpha.1 1.0.0-alpha.1 1.0.0-alpha.1 v1.0.0-alpha.1 true
expect_versions ok v1.0.0-rc.1 1.0.0-rc.1 1.0.0-rc.1 v1.0.0-rc.1 true
expect_versions ok v1.0.0 1.0.0 1.0.0 v1.0.0 false
expect_versions fail v1.0.0 0.0.2 1.0.0 v1.0.0           # manifest not bumped
expect_versions fail v1.0.0 1.0.0 0.1.0 v1.0.0           # chart version not bumped
expect_versions fail v1.0.0 1.0.0 1.0.0 v0.0.2           # appVersion not bumped
expect_versions fail v1.0.0 1.0.0 1.0.0 1.0.0            # appVersion without the v the image tag has
expect_versions fail 1.0.0 1.0.0 1.0.0 v1.0.0            # tag without v
expect_versions fail v1.0.0-RC1 1.0.0-RC1 1.0.0-RC1 v1.0.0-RC1

# No TAG: a dry run releases the manifest version.
FAKE_MANIFEST=1.2.3
chart 1.2.3 v1.2.3
: >"$work/out"
(unset TAG; CHART_DIR="$work/chart" GITHUB_OUTPUT="$work/out" cmd_versions >/dev/null 2>&1) \
  || fail "versions without TAG did not default to the manifest version"
grep -qx "tag=v1.2.3" "$work/out" || fail "versions without TAG: expected tag=v1.2.3"

# --- ordering: versions only increase ----------------------------------------

REMOTE_TAGS=
git() {
  [ "$1 $2" = "ls-remote --refs" ] || { echo "unexpected git $*" >&2; return 1; }
  local t
  for t in $REMOTE_TAGS; do printf '0000000000000000000000000000000000000000\trefs/tags/%s\n' "$t"; done
}

expect_ordering() { # expect_ordering ok|fail <tag> <GITHUB_REF> <remote tags...>
  local want=$1 tag=$2 ref=$3 out rc=0
  shift 3
  REMOTE_TAGS="$*"
  out=$(TAG=$tag GITHUB_REF=$ref cmd_ordering 2>&1) || rc=$?
  if [ "$want" = ok ]; then
    [ "$rc" -eq 0 ] || fail "ordering refused $tag over [$*]: $out"
  else
    [ "$rc" -ne 0 ] || fail "ordering accepted $tag over [$*]"
  fi
}

expect_ordering ok v1.0.0-alpha.1 refs/tags/v1.0.0-alpha.1 v0.0.2 v1.0.0-alpha.1
expect_ordering ok v1.0.0-alpha.1 refs/heads/main v0.0.2                     # dry run, not tagged yet
expect_ordering ok v1.0.0 refs/tags/v1.0.0 v0.0.2 v1.0.0-rc.1 v1.0.0-rc.2 v1.0.0
expect_ordering ok v1.0.0 refs/tags/v1.0.0 v0.0.2 v1.0.0 vnext               # vnext is not a release tag
expect_ordering fail v1.0.0-alpha.1 refs/heads/main v0.0.2 v1.0.0-alpha.1    # dry run of a version already tagged
expect_ordering fail v1.0.0-rc.1 refs/tags/v1.0.0-rc.1 v1.0.0 v1.0.0-rc.1    # below a released version
expect_ordering fail v1.0.0-alpha.2 refs/tags/v1.0.0-alpha.2 v1.0.0-alpha.10 v1.0.0-alpha.2
expect_ordering fail v0.0.2 refs/tags/v0.0.2 v0.0.2 v1.0.0-alpha.1

if [ "$failures" -gt 0 ]; then
  echo "$failures release-preflight check(s) failed" >&2
  exit 1
fi
echo "release-preflight: all checks pass"
