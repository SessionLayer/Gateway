# Gateway deployment assets

Container image, Kubernetes manifests, and systemd unit for the hardened
Gateway. See `docs/installation/gateway.md` in the
[Documentation](https://github.com/SessionLayer/Documentation) repo for the
deployment models, the `hardening` config block, and the fail-closed contract
these assets implement.

## Container image

`Dockerfile` compiles nothing. `scripts/release-build.sh` builds the binaries
inside a digest-pinned Rust build image, and `Dockerfile` copies them as they are
into `gcr.io/distroless/cc-debian12:nonroot`, which carries glibc, libgcc and
the CA roots and nothing else. A release's `linux/amd64` image carries the
release asset itself, and the release workflow checks both platforms' binaries
against the digests it built. The aarch64 binary is cross-compiled from amd64,
so neither architecture is built under emulation.

| Property | Value |
|---|---|
| Image | `ghcr.io/sessionlayer/gateway:<tag>`; there is no `:latest` |
| Platforms | `linux/amd64`, `linux/arm64` |
| User | `65532:65532`, numeric so `runAsNonRoot` needs no `/etc/passwd` lookup |
| Writable path | `/var/lib/sessionlayer-gateway`, declared as a `VOLUME` and owned by 65532 |
| Shell | none in the final layer |
| Ports | 2222 (SSH), 9444 (Agent transport) |
| Healthcheck | none; the probes in `kubernetes/gateway.yaml` are the real ones |

The image never binds port 22, because uid 65532 cannot. The Service maps 22 to
2222 instead. For a bind-:22 host deployment use the systemd unit in `systemd/`,
which starts as root, binds, then drops privileges in-process. Setting
`hardening.run_as_user` in a container config is a startup error: the process is
already unprivileged, so it has no root to drop.

Build from the repository root, not from `deploy/`. The first command needs only
Docker and writes `dist/linux-amd64/sessionlayer-gateway`; leave out `amd64` to
build both platforms:

```console
$ scripts/release-build.sh dist amd64
$ docker build -f deploy/Dockerfile -t sessionlayer/gateway:dev .
$ docker run --rm sessionlayer/gateway:dev --version
sessionlayer-gateway 1.0.0-rc.3
component:      SessionLayer Gateway
grpc-protocol:  1.1 - 1.1  (sessionlayer.controlplane.v1)
wire-protocol:  1.0 - 1.0  (contracts/wire/agent-gateway-v1.md)
```

The log goes to stdout, and is coloured only when stdout is a terminal. Under
`docker logs`, Kubernetes, journald or a log shipper it is plain text, so field
names grep as written:

```console
$ docker logs sessionlayer-gateway 2>&1 | grep 'semver='
2026-08-04T11:44:42.380809Z  INFO SessionLayer Gateway starting component=SessionLayer Gateway semver=1.0.0-rc.3 protocol_range=1.1-1.1 io_backend=Epoll cp_mtls_endpoint=https://127.0.0.1:9443
```

`CLICOLOR_FORCE=1` forces colour without a terminal, for a pager or viewer that
renders it, and `NO_COLOR=1` turns it off at a terminal. `CLICOLOR_FORCE` wins
when both are set.

### Running the published image

The release workflow publishes both platforms on a `v*` tag, signs the index and
every platform manifest with keyless cosign, and attaches an SPDX SBOM and SLSA
provenance. Set `TAG` to the release you deploy, then verify before you pull:

```bash
TAG=v1.0.0-rc.3

cosign verify \
  --certificate-identity-regexp '^https://github\.com/SessionLayer/Gateway/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/sessionlayer/gateway:$TAG"

gh attestation verify "oci://ghcr.io/sessionlayer/gateway:$TAG" \
  --repo SessionLayer/Gateway \
  --signer-workflow SessionLayer/Gateway/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"

docker pull "ghcr.io/sessionlayer/gateway:$TAG"
```

`--signer-workflow` and `--source-ref` are not optional. Without them
`gh attestation verify` accepts an attestation from any workflow in the
repository, which is a weaker claim than the one `cosign verify` above makes.
