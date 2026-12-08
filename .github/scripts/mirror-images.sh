#!/usr/bin/env bash
# The image mirror (W-125): copies every image in .github/mirror-images.txt into the
# one repository ghcr.io/sessionlayer/mirror, by digest, so each copy keeps its
# upstream digest.
#
#   mirror-images.sh --list      print "<upstream> <mirror reference>" per entry
#   mirror-images.sh --check     validate the list: every entry pinned and well
#                                formed, no readable tag claimed by two images
#   mirror-images.sh --resolve   also confirm each upstream digest still resolves
#   mirror-images.sh --copy      copy every entry the mirror lacks, tag it, verify
#
# --resolve and --copy need crane on PATH; --copy also needs crane logged in to
# ghcr.io with write access to the organization's packages.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

LIST=${MIRROR_LIST:-.github/mirror-images.txt}
MIRROR=${MIRROR_REPOSITORY:-ghcr.io/sessionlayer/mirror}

die() { echo "::error::$*" >&2; exit 1; }

entries() { sed -e 's/#.*$//' -e 's/[[:space:]]*$//' -e '/^$/d' "$LIST"; }

# The readable tag: the image's owner (none for Docker Hub's official images), its
# name and its upstream tag.
#   docker.io/library/postgres:17-alpine@sha256:<hex>  ->  postgres-17-alpine
#   docker.io/kindest/node:v1.37.0@sha256:<hex>        ->  kindest-node-v1.37.0
#   docker.io/nagyesta/lowkey-vault@sha256:<hex>       ->  nagyesta-lowkey-vault
readable_tag() {
  local ref=${1%@*} path owner name tag=
  path=${ref#*/}
  owner=${path%%/*}
  name=${path##*/}
  case "$name" in *:*) tag=${name#*:}; name=${name%%:*} ;; esac
  case "$path" in library/*|"$name"|"$name:"*) owner= ;; esac
  echo "${owner:+$owner-}${name}${tag:+-$tag}"
}

# The tag that holds one digest for good: the readable tag and the digest's first
# twelve hex digits. Not sha256-<hex>: crane writes that form itself, as the OCI
# referrers tag for an image's attestations, on registries without the referrers API.
anchor_tag() {
  local hex=${1#*@sha256:}
  echo "$(readable_tag "$1")-${hex:0:12}"
}

# The upstream repository, without its tag or digest: what a readable tag stands for.
upstream_repository() {
  local ref=${1%@*} last
  last=${ref##*/}
  echo "${ref%/*}/${last%%:*}"
}

# Retries a command that talks to a registry: a single failed request must not
# fail the run.
retry() {
  local attempt
  for attempt in 1 2 3 4; do
    "$@" && return 0
    [ "$attempt" -lt 4 ] || return 1
    echo "::warning::'$*' failed (attempt $attempt of 4); retrying" >&2
    sleep $((attempt * 10))
  done
}

check() {
  local bad=0 line claims tag
  claims=$(mktemp)
  while IFS= read -r line; do
    if ! [[ "$line" =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$ ]]; then
      echo "::error::$LIST: not a fully qualified reference pinned by digest: $line"
      bad=1
      continue
    fi
    tag=$(readable_tag "$line")
    if ! [[ "$(anchor_tag "$line")" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
      echo "::error::$LIST: $line makes the invalid tag '$tag'"
      bad=1
    fi
    echo "$tag $(upstream_repository "$line")" >>"$claims"
  done < <(entries)
  [ -s "$claims" ] || { echo "::error::$LIST lists no image"; bad=1; }
  # Two digests of one image may share a readable tag (the later one keeps it; both
  # keep their sha256-<hex> tag). Two different images may not.
  tag=$(sort -u "$claims" | awk '{print $1}' | uniq -d | tr '\n' ' ')
  if [ -n "$tag" ]; then
    echo "::error::$LIST: different images would share the readable tag(s): $tag"
    bad=1
  fi
  rm -f "$claims"
  return "$bad"
}

case "${1:-}" in
  --list)
    entries | while IFS= read -r src; do echo "$src $MIRROR:$(anchor_tag "$src")@${src#*@}"; done
    ;;
  --check)
    check
    echo "$(entries | wc -l) images listed, all pinned by digest"
    ;;
  --resolve)
    check
    entries | while IFS= read -r src; do
      got=$(retry crane digest "$src") || die "$src does not resolve"
      [ "$got" = "${src#*@}" ] || die "$src resolves to $got"
      echo "resolves: $src"
    done
    ;;
  --copy)
    check
    entries | while IFS= read -r src; do
      digest=${src#*@}
      anchor=$(anchor_tag "$src")
      if [ "$(crane digest "$MIRROR@$digest" 2>/dev/null || true)" = "$digest" ]; then
        echo "present: $MIRROR@$digest"
      else
        # crane copies the manifest as it is, so a multi-platform index keeps its
        # digest and brings every platform's manifest and layers with it.
        retry crane copy "$src" "$MIRROR:$anchor" || die "could not copy $src"
      fi
      retry crane tag "$MIRROR@$digest" "$anchor" || die "could not tag $MIRROR:$anchor"
      retry crane tag "$MIRROR@$digest" "$(readable_tag "$src")" || die "could not tag $src's copy"
      got=$(retry crane digest "$MIRROR:$anchor") || die "$MIRROR:$anchor is missing after the copy"
      [ "$got" = "$digest" ] || die "$MIRROR:$anchor resolves to $got, not $digest"
      echo "mirrored: $src -> $MIRROR:$anchor@$digest"
    done
    ;;
  *)
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
