#!/usr/bin/env bash
# Fails when an image this repository pulls is not pinned by digest (`@sha256:`),
# so a moved, re-pushed or deleted tag cannot change what CI or a compose stack runs.
#
# Checked:
#   - Dockerfiles: FROM lines (through image ARG defaults) and `# syntax=` lines;
#   - YAML (compose files, workflows, manifests): `image:` and `container:` values,
#     and `uses: docker://` steps;
#   - test code: Testcontainers images in Java (`DockerImageName.parse`, container
#     constructors, `*Images*.java` constants) and in Rust (`GenericImage::new`, and
#     `*_IMAGE` / `*_TAG` string constants).
# Not checked, on purpose:
#   - images built in this checkout: `sessionlayer-*`, `sessionlayer/*` and
#     `localhost/*` names, and a Dockerfile's own build stages;
#   - SessionLayer's released images (`ghcr.io/sessionlayer/*`), which deploy
#     manifests name by release tag. The mirror of third-party images,
#     `ghcr.io/sessionlayer/mirror`, is not one of them: its references carry the
#     upstream digest like any other;
#   - references that are templated (`{{ }}`) or come from a variable (`$`).
# The same script is used in every SessionLayer repository; keep the copies identical.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

EXCLUDE=(':(exclude)third_party/**' ':(exclude)**/node_modules/**' ':(exclude)**/vendor/**')

# Shared by every rule below: is_ok(ref) decides whether a reference passes. Written
# for POSIX awk (CI runners use mawk): no interval expressions, quotes passed as -v q.
AWK_LIB='
function is_ok(ref) {
  gsub(/"/, "", ref); gsub(q, "", ref); sub(/[,;)]+$/, "", ref)
  if (ref == "" || ref ~ /[{$]/) return 1
  if (match(ref, /@sha256:[0-9a-f]+$/) && RLENGTH == 72) return 1
  if (ref == "ghcr.io/sessionlayer/mirror" || ref ~ /^ghcr\.io\/sessionlayer\/mirror[:@]/) return 0
  if (ref ~ /^(sessionlayer[-\/]|localhost\/|ghcr\.io\/sessionlayer\/)/) return 1
  return 0
}
function bad(ref) { printf "%s:%d: %s\n", FILENAME, FNR, ref; found = 1 }
'

out=$(mktemp)
trap 'rm -f "$out"' EXIT

# Dockerfiles.
git ls-files -z -- ':(glob)**/*Dockerfile*' ':(glob)**/*.dockerfile' ':(glob)**/Containerfile*' "${EXCLUDE[@]}" |
  xargs -0 -r awk -v q="'" "$AWK_LIB"'
    FNR == 1 { delete stage; delete arg }
    tolower($0) ~ /^#[ \t]*syntax[ \t]*=/ {
      ref = $0; sub(/^#[ \t]*[sS][yY][nN][tT][aA][xX][ \t]*=[ \t]*/, "", ref); sub(/[ \t].*/, "", ref)
      if (!is_ok(ref)) bad(ref)
      next
    }
    /^[ \t]*ARG[ \t]+[A-Za-z_][A-Za-z0-9_]*=/ {
      kv = $2; name = kv; sub(/=.*/, "", name); val = kv; sub(/^[^=]*=/, "", val); gsub(/"/, "", val); gsub(q, "", val)
      arg[name] = val
      next
    }
    toupper($1) == "FROM" {
      i = 2
      while ($i ~ /^--/) i++
      ref = $i
      if (toupper($(i + 1)) == "AS") stage[tolower($(i + 2))] = 1
      if (ref ~ /^\$/) {
        name = ref; gsub(/[${}]/, "", name)
        if (!(name in arg)) next
        ref = arg[name]
      }
      if (tolower(ref) == "scratch" || (tolower(ref) in stage)) next
      if (!is_ok(ref)) bad(ref)
    }
    END { exit found }' >>"$out" || true

# YAML: compose files, workflows, Kubernetes manifests and Helm values.
git ls-files -z -- '*.yml' '*.yaml' "${EXCLUDE[@]}" |
  xargs -0 -r awk -v q="'" "$AWK_LIB"'
    /^[ \t]*(-[ \t]+)?(image|container):[ \t]*[^ \t#|>{]/ {
      ref = $0; sub(/^[ \t]*(-[ \t]+)?(image|container):[ \t]*/, "", ref); sub(/[ \t]+#.*$/, "", ref); sub(/[ \t]+$/, "", ref)
      if (!is_ok(ref)) bad(ref)
    }
    /uses:[ \t]*[^ \t]*docker:\/\// {
      ref = $0; sub(/.*docker:\/\//, "", ref); sub(/[ \t].*$/, "", ref)
      if (!is_ok(ref)) bad("docker://" ref)
    }
    END { exit found }' >>"$out" || true

# Java test code: Testcontainers images.
git ls-files -z -- '*.java' "${EXCLUDE[@]}" |
  xargs -0 -r awk -v q="'" "$AWK_LIB"'
    {
      rest = $0
      while (match(rest, /(DockerImageName\.parse|new[ \t]+[A-Za-z]*Container(<[^>]*>)?)\([ \t]*"[^"]*"/)) {
        s = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
        sub(/^[^"]*"/, "", s); sub(/"$/, "", s)
        if (!is_ok(s)) bad(s)
      }
    }
    FILENAME ~ /Images[^\/]*\.java$/ && /String[ \t]+[A-Z0-9_]+[ \t]*=[ \t]*"/ {
      s = $0; sub(/^[^"]*"/, "", s); sub(/".*/, "", s)
      if (!is_ok(s)) bad(s)
    }
    END { exit found }' >>"$out" || true

# Rust test code: GenericImage::new("name", "tag") and *_IMAGE / *_TAG constants,
# whose value rustfmt may wrap onto the next line.
git ls-files -z -- '*.rs' "${EXCLUDE[@]}" |
  xargs -0 -r awk -v q="'" "$AWK_LIB"'
    FNR == 1 { if (prev_file != "") check(prev_file); prev_file = FILENAME; delete val; delete at; pending = "" }
    pending != "" {
      if (match($0, /"[^"]*"/)) { val[pending] = substr($0, RSTART + 1, RLENGTH - 2); at[pending] = FNR }
      pending = ""
    }
    /const[ \t]+[A-Z0-9_]*_(IMAGE|TAG)[ \t]*:[^=]*str[ \t]*=/ {
      name = $0; sub(/.*const[ \t]+/, "", name); sub(/[ \t]*:.*/, "", name)
      if (match($0, /=[ \t]*"[^"]*"/)) {
        s = substr($0, RSTART, RLENGTH); sub(/^=[ \t]*"/, "", s); sub(/"$/, "", s)
        val[name] = s; at[name] = FNR
      } else pending = name
    }
    {
      rest = $0
      while (match(rest, /GenericImage::new\([ \t]*"[^"]*"[ \t]*,[ \t]*"[^"]*"/)) {
        s = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
        sub(/^GenericImage::new\([ \t]*"/, "", s)
        img = s; sub(/".*/, "", img)
        tag = s; sub(/^[^"]*"[ \t]*,[ \t]*"/, "", tag); sub(/"$/, "", tag)
        if (!is_ok(img) && !is_ok(img ":" tag)) bad(img ":" tag)
      }
    }
    # An *_IMAGE constant with a *_TAG beside it is checked through the tag; a tag
    # passes when its image is built here.
    function check(file,   name, base, img) {
      for (name in val) {
        if (name ~ /_IMAGE$/) {
          base = name; sub(/_IMAGE$/, "", base)
          if ((base "_TAG") in val) continue
          if (val[name] ~ /[:\/@]/ && !is_ok(val[name])) { printf "%s:%d: %s\n", file, at[name], val[name]; found = 1 }
        } else {
          base = name; sub(/_TAG$/, "", base)
          img = ""
          if ((base "_IMAGE") in val) img = val[base "_IMAGE"]
          if (img != "" && is_ok(img)) continue
          if (!is_ok(val[name])) { printf "%s:%d: %s:%s\n", file, at[name], img, val[name]; found = 1 }
        }
      }
    }
    END { if (prev_file != "") check(prev_file); exit found }' >>"$out" || true

if [[ -s "$out" ]]; then
  echo "These images are not pinned by digest. Pin each to the digest of its tag's"
  echo "multi-platform index, keeping the tag for Dependabot and the reader, e.g."
  echo "  debian:13-slim@sha256:<digest>   (docker buildx imagetools inspect debian:13-slim)"
  echo
  sed 's/^/  /' "$out"
  exit 1
fi
echo "every image reference is pinned by digest"
