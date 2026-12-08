#!/usr/bin/env bash
# Installs crane (go-containerregistry) into $RUNNER_TEMP/bin, checksum-verified,
# and puts it on the job's PATH. Used by .github/workflows/mirror-images.yml.
set -euo pipefail
CRANE_VERSION=${CRANE_VERSION:-v0.22.1}
CRANE_SHA256=${CRANE_SHA256:-0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0}
bin="$RUNNER_TEMP/bin"
mkdir -p "$bin"
archive="$RUNNER_TEMP/crane.tar.gz"
curl -fsSL --retry 3 --retry-connrefused -o "$archive" \
  "https://github.com/google/go-containerregistry/releases/download/${CRANE_VERSION}/go-containerregistry_Linux_x86_64.tar.gz"
echo "${CRANE_SHA256}  $archive" | sha256sum -c -
tar -xzf "$archive" -C "$bin" crane
echo "$bin" >> "$GITHUB_PATH"
"$bin/crane" version
