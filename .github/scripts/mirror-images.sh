#!/usr/bin/env bash
# The image mirror (W-125): copies every image in .github/mirror-images.txt into
# ghcr.io/sessionlayer/mirror/ by digest, so the copy has the upstream digest.
#
#   mirror-images.sh --list      print "<upstream> <mirror>" per entry (no network)
#   mirror-images.sh --check     validate the list: every entry pinned and well
#                                formed, no mirror path taken twice by one digest
#   mirror-images.sh --resolve   also confirm each upstream digest still resolves
#   mirror-images.sh --copy      copy every entry the mirror lacks, then verify it
#
# --resolve and --copy need crane on PATH; --copy also needs crane logged in to
# ghcr.io with write access to the organization's packages.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

LIST=${MIRROR_LIST:-.github/mirror-images.txt}
PREFIX=${MIRROR_PREFIX:-ghcr.io/sessionlayer/mirror}

die() { echo "::error::$*" >&2; exit 1; }

entries() { sed -e 's/#.*$//' -e 's/[[:space:]]*$//' -e '/^$/d' "$LIST"; }

# docker.io/library/postgres:17-alpine@sha256:<hex> -> postgres
mirror_path() {
  local ref=${1%@*} first
  ref=${ref%:*}
  first=${ref%%/*}
  case "$first" in *.*|*:*|localhost) ref=${ref#*/} ;; esac
  echo "${ref#library/}"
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
  local bad=0 line digest seen
  seen=$(mktemp)
  while IFS= read -r line; do
    if ! [[ "$line" =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$ ]]; then
      echo "::error::$LIST: not a fully qualified reference pinned by digest: $line"
      bad=1
      continue
    fi
    digest=${line#*@}
    echo "$(mirror_path "$line")@$digest" >>"$seen"
  done < <(entries)
  [ -s "$seen" ] || { echo "::error::$LIST lists no image"; bad=1; }
  if [ -n "$(sort "$seen" | uniq -d)" ]; then
    echo "::error::$LIST lists the same mirror image twice: $(sort "$seen" | uniq -d | tr '\n' ' ')"
    bad=1
  fi
  rm -f "$seen"
  return "$bad"
}

case "${1:-}" in
  --list)
    entries | while IFS= read -r src; do echo "$src $PREFIX/$(mirror_path "$src")@${src#*@}"; done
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
      dest="$PREFIX/$(mirror_path "$src")"
      if [ "$(crane digest "$dest@$digest" 2>/dev/null || true)" = "$digest" ]; then
        echo "present: $dest@$digest"
        continue
      fi
      # Tagged, so no copy is ever an untagged manifest a cleanup could take.
      retry crane copy "$src" "$dest:sha256-${digest#sha256:}" || die "could not copy $src"
      got=$(retry crane digest "$dest@$digest") || die "$dest@$digest is missing after the copy"
      [ "$got" = "$digest" ] || die "$dest@$digest resolves to $got"
      echo "copied: $src -> $dest@$digest"
    done
    ;;
  *)
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
