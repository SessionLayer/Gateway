# SessionLayer Gateway - hardened production image.
#
# Nothing is compiled here. scripts/release-build.sh builds the binaries inside
# its digest-pinned build image, and this file copies them in as they are, so
# the image runs exactly the bytes that were built and checked there: a
# release's linux/amd64 image carries the release asset itself, and the release
# workflow checks both platforms' binaries against the digests it built. Build
# them first, from the repository root:
#
#   scripts/release-build.sh dist          # both platforms; `dist amd64` for one
#   docker build -f deploy/Dockerfile -t sessionlayer/gateway:dev .
#
# The base image is pinned to its multi-arch INDEX digest. A per-platform
# manifest digest would resolve on one architecture and fail the build on the
# other; the human tag is kept alongside for legibility.

# An empty directory for the data volume, copied below with --chown so that only
# the directory itself is owned by the runtime user, and /var and /var/lib stay
# root's.
FROM scratch AS data
WORKDIR /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="SessionLayer Gateway" \
      org.opencontainers.image.description="Policy-enforced SSH proxy with session recording for the SessionLayer Zero-Trust platform." \
      org.opencontainers.image.source="https://github.com/SessionLayer/Gateway" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

ARG TARGETARCH
# --chmod because an artifact upload between workflow jobs drops the mode bits.
COPY --chmod=0755 dist/linux-${TARGETARCH}/sessionlayer-gateway /usr/local/bin/sessionlayer-gateway
# Owned by 65532, so an anonymous volume or a PVC without an fsGroup still lands
# writable for the runtime user.
COPY --from=data --chown=65532:65532 /data/ /var/lib/sessionlayer-gateway/

VOLUME ["/var/lib/sessionlayer-gateway"]

# uid 65532 cannot bind :22; listen high and front it with a Service/LB that maps
# 22 -> this port (see deploy/kubernetes/gateway.yaml). For a bind-:22 deployment
# use the systemd unit (deploy/systemd/), which drops privileges in-process after
# the bind - a path this image deliberately does not take, since a container that
# starts as root to drop later is a worse posture than one that is never root.
EXPOSE 2222 9444

# Numeric, so Kubernetes runAsNonRoot can enforce it with no /etc/passwd lookup.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/sessionlayer-gateway"]
CMD ["--config", "/etc/sessionlayer/gateway.json"]
