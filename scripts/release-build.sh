#!/usr/bin/env bash
# Builds the release binaries inside the pinned build image.
#
#   scripts/release-build.sh <out-dir> [amd64|arm64]...
#
# Run from the repository root of the commit to build. For each architecture
# named (both when none is), writes <out-dir>/linux-<arch>/sessionlayer-gateway
# and <out-dir>/linux-<arch>/build-env.txt. Needs docker and git, and nothing
# else from the host.
#
# The release workflow runs this, and so does anyone who rebuilds a release:
# the image digest and the package snapshot below are the whole build
# environment. They live in the tagged commit, and the release's provenance
# attests that commit, so a rebuilder takes them from the tag, not from this
# copy. linux-amd64 is the release asset, and deploy/Dockerfile copies both
# binaries into the container image as they are, so the image runs the bytes
# that were built here. The host contributes nothing that reaches them:
#
# - the image fixes the toolchain, and the C startup objects and static
#   archives from its gcc and glibc. A runner image moving underneath the build
#   (ubuntu-latest became Ubuntu 26.04 between two releases) changes nothing.
#   The image runs as linux/amd64 on any host;
# - protoc, and for arm64 the aarch64 cross gcc and target glibc, come from the
#   Debian snapshot archive at a fixed timestamp. apt checks every index against
#   the archive's signed InRelease, so plain HTTP is fine. rustup adds the
#   aarch64 standard library of exactly the pinned toolchain release;
# - the source is mounted read-only at /build and built into /target, the same
#   paths in every container. SOURCE_DATE_EPOCH is the commit's timestamp, and
#   the build runs with --locked and CARGO_INCREMENTAL=0.
#
# Each architecture is built in a fresh container with an empty target
# directory and cargo registry, so calling this twice and comparing the digests
# is a real determinism check (CI and the release workflow do that).
set -euo pipefail

BUILD_IMAGE=rust:1.97.1-slim-trixie@sha256:8e8cf8f7fd54a2d23d5a743b3a03f56e26b6c774276c33fa0595111704ebb15c
APT_SNAPSHOT=20261206T000000Z
BIN=sessionlayer-gateway

OUT=${1:?usage: scripts/release-build.sh <out-dir> [amd64|arm64]...}
shift
ARCHES=("$@")
[ "${#ARCHES[@]}" -gt 0 ] || ARCHES=(amd64 arm64)
for arch in "${ARCHES[@]}"; do
	case "$arch" in
		amd64 | arm64) ;;
		*) echo "unsupported architecture: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
	esac
done
[ -f rust-toolchain.toml ] && [ -f Cargo.lock ] || { echo "run from the repository root" >&2; exit 2; }

# The image's toolchain must be the one the commit pins, or the build would
# silently use a different compiler than CI tests with.
CHANNEL=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
case "$BUILD_IMAGE" in
	"rust:${CHANNEL}-"*) ;;
	*) echo "rust-toolchain.toml pins $CHANNEL but BUILD_IMAGE is $BUILD_IMAGE" >&2; exit 1 ;;
esac

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)

for arch in "${ARCHES[@]}"; do
	mkdir -p "$OUT/linux-$arch"
	dir=$(cd "$OUT/linux-$arch" && pwd)
	docker run --rm --platform linux/amd64 \
		-v "$PWD:/build:ro" -v "$dir:/out" -w /build \
		-e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" -e APT_SNAPSHOT="$APT_SNAPSHOT" \
		-e CHANNEL="$CHANNEL" -e BIN="$BIN" -e BUILD_IMAGE="$BUILD_IMAGE" -e ARCH="$arch" \
		-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
		"$BUILD_IMAGE" bash -euo pipefail -c '
			export DEBIAN_FRONTEND=noninteractive
			mv /etc/apt/sources.list.d/debian.sources /etc/apt/debian.sources.live
			printf "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s trixie main\n" \
				"$APT_SNAPSHOT" >/etc/apt/sources.list

			# protoc: build.rs generates the CP<->GW gRPC stubs. For arm64,
			# libc6-dev-arm64-cross is the target sysroot; without it ring
			# compiles its C against the host headers and fails.
			case "$ARCH" in
				amd64)
					triple=x86_64-unknown-linux-gnu
					packages="protobuf-compiler"
					;;
				arm64)
					triple=aarch64-unknown-linux-gnu
					packages="protobuf-compiler gcc-aarch64-linux-gnu libc6-dev-arm64-cross"
					export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
						CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
						AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
					;;
			esac
			apt-get update -qq
			apt-get install -y -qq --no-install-recommends $packages >/dev/null

			# The image installs exactly this toolchain; the toolchain file would
			# also ask rustup for components the build does not use.
			export RUSTUP_TOOLCHAIN="$CHANNEL"
			rustc --version | grep -q "^rustc $CHANNEL " ||
				{ echo "the image has $(rustc --version), not $CHANNEL" >&2; exit 1; }
			[ "$ARCH" = amd64 ] || rustup target add --toolchain "$CHANNEL" "$triple"

			export CARGO_TARGET_DIR=/target CARGO_INCREMENTAL=0
			export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME/registry=/registry --remap-path-prefix=/target=/build/target"
			cargo build --quiet --release --locked --target "$triple" --bin "$BIN"
			cp "/target/$triple/release/$BIN" "/out/$BIN"

			{
				echo "image: $BUILD_IMAGE"
				echo "apt snapshot: $APT_SNAPSHOT"
				echo "SOURCE_DATE_EPOCH: $SOURCE_DATE_EPOCH"
				echo "target: $triple"
				echo "rustc: $(rustc --version)"
				echo "protoc: $(protoc --version)"
				if [ "$ARCH" = amd64 ]; then
					echo "gcc: $(gcc --version | head -1)"
					dpkg-query -W -f="pkg: \${Package} \${Version}\n" libc6 libc6-dev libgcc-14-dev protobuf-compiler 2>/dev/null || true
				else
					echo "gcc: $(aarch64-linux-gnu-gcc --version | head -1)"
					dpkg-query -W -f="pkg: \${Package} \${Version}\n" libc6-arm64-cross libc6-dev-arm64-cross \
						libgcc-14-dev-arm64-cross binutils-aarch64-linux-gnu protobuf-compiler 2>/dev/null || true
				fi
				echo "sha256: $(sha256sum "/out/$BIN" | cut -d" " -f1)"
			} >/out/build-env.txt
			chown "$HOST_UID:$HOST_GID" "/out/$BIN" /out/build-env.txt
		'
	echo "== linux-$arch"
	cat "$dir/build-env.txt"
done
