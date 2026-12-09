# Install acceptance on kind (`tests/kind/`)

The fullstack harness (`tests/fullstack/`) runs the real binaries as host processes.
This one runs the real **images** through the real **charts**: the four Helm charts
from each repo's `deploy/helm/`, installed on a kind cluster the way an operator
installs them, with every chart's NetworkPolicy on and enforced (kindnet). A chart
default, a rendered config key, an image path or a policy rule that only breaks on a
real install breaks here.

`.github/workflows/kind-install.yml` builds the Control Plane, Gateway, Agent and
Dashboard images from their own `deploy/Dockerfile` in parallel jobs, then runs
`run.sh`. It runs nightly, on dispatch (with a ref per repo), and on PRs that touch
the charts, the Dockerfile or this harness. kind, kubectl and helm are pinned by
version and SHA-256 in the workflow, and the kind node image by digest, pulled from the
project's mirror, `ghcr.io/sessionlayer/mirror`. Dispatched with `release`, it
installs a published release instead of building one; see below.

## Installing a published release

Dispatch `kind-install` with `release` set to a release tag, for example
`v1.0.0-rc.1`. The run builds nothing and the ref inputs are unused. It installs
what an operator gets without any credential:

1. `DOCKER_CONFIG` points at an empty directory and `HELM_REGISTRY_CONFIG` at an
   empty file, so no step can present a registry credential.
2. Each of `ghcr.io/sessionlayer/{controlplane,gateway,agent,dashboard}:<release>` is
   resolved to its digest once, with a token from ghcr.io's anonymous endpoint. The
   linux/amd64 manifest that index names is pulled by its digest and tagged
   `<release>` locally (kind cannot load a multi-platform index of which only one
   platform was pulled). The digests and local image IDs are logged, and written to
   the run summary and to `release.txt` in the evidence.
3. `helm pull --untar` fetches each `oci://ghcr.io/sessionlayer/charts/sessionlayer-<name>`
   at the release without its `v` (`1.0.0-rc.1`). Each chart's `version` must equal
   that, and its `appVersion` the image tag, so the chart's default image is the one
   pulled in step 2.
4. `run.sh` runs as above with `CP_CHART`, `GATEWAY_CHART`, `AGENT_CHART` and
   `DASHBOARD_CHART` set to the pulled charts and the `*_IMAGE` variables to the
   pulled images, which it loads into kind as it loads built ones.

`harness_ref` takes `tests/kind` from another Gateway ref, for a release whose
charts predate this ref's harness values. Everything else in the run stays this
ref's own. With a release cut from the current `main`, leave it empty.

```bash
gh workflow run kind-install.yml -R SessionLayer/Gateway -f release=v1.0.0-rc.1
```

## What a run does

1. A one-node kind cluster; the four images plus the node sshd fixture are loaded.
2. Postgres (`manifests/postgres.yaml`) and SeaweedFS serving S3 over **HTTPS on
   443** from a per-run private CA (`manifests/seaweedfs.yaml`), both pinned by digest
   and pulled from the mirror.
3. The Control Plane chart, with OIDC off and the Basic escape hatch armed through
   its Secret. The first admin is claimed from the credential the pod log prints,
   as the chart's NOTES say; everything after that runs on a client-credentials
   bearer over a port-forward.
4. Over REST: the trust anchor and session CA are exported, the customer recording
   key is provisioned, the WORM default goes to compliance, a rule and a pin are
   created, and a Gateway enrollment token and an agent join token are minted.
5. The Gateway chart (enrolls with the token, uploads recordings over HTTPS with
   `ssh.recorder.uploadCa`), the node's sshd on the kind node's `127.0.0.1:22`, the
   Agent chart (token join, hostPath identity created with the `install -d` step
   from its NOTES), and the Dashboard chart, whose index, `/config.js` and CSP are
   checked.
6. NetworkPolicy must be enforced: from a pod no policy selects, the Control
   Plane's REST port answers and its gRPC port drops the connection.
7. The node is anchored over REST and must read healthy, owned by the Gateway.
8. Session 1: the runner's `ssh` through the Gateway NodePort and the Agent to the
   node. Its recording must be finalized in compliance mode and come back from the
   store over HTTPS, sealed.
9. Both the Gateway pod and the Agent pod are deleted. The draining Gateway pod
   must report unready within 6s, inside the 5s pre-drain grace plus the
   kubelet's reporting, so the load balancer stops sending it connections before
   it stops accepting them. Their tokens are spent, so
   the replacements must load the identity from their volumes (the Gateway PVC,
   the Agent hostPath); both logs are checked for that, and the Gateway's Control
   Plane record must be unchanged. The replacement Gateway starts while the old
   pod drains and holds the data-dir lock, so it must wait for the lock and come
   up with 0 restarts. Before each session the Agent's control channel
   must be registered on the Gateway pod now serving, which the Control Plane's
   node health cannot show right after a restart. Session 2 and its recording.
10. The Gateway Deployment is rolled. The identity store's exclusive lock means only
   `strategy: Recreate` can finish that rollout. Session 3 and its recording.

## Running it locally

It needs about 4 GB of free memory and `kind`, `kubectl`, `helm`, `docker`,
`openssl`, `ssh`, `curl`, `python3` and `java`.

Build each image from the root of its own repo, then run the harness from this one:

```bash
# in ControlPlane, Gateway, Agent and Dashboard respectively; where the Dockerfile
# copies from dist/, first build what it copies: scripts/release-build.sh dist amd64
docker build -t localhost/sessionlayer/<controlplane|gateway|agent|dashboard>:kind -f deploy/Dockerfile .

# in Gateway
CP_CHART=../ControlPlane/deploy/helm/sessionlayer-controlplane \
AGENT_CHART=../Agent/deploy/helm/sessionlayer-agent \
DASHBOARD_CHART=../Dashboard/deploy/helm/sessionlayer-dashboard \
  bash tests/kind/run.sh
```

| var | default | meaning |
|-----|---------|---------|
| `CP_CHART`, `AGENT_CHART`, `DASHBOARD_CHART` | (required) | chart directories |
| `GATEWAY_CHART` | this repo's chart | |
| `CP_IMAGE`, `GATEWAY_IMAGE`, `AGENT_IMAGE`, `DASHBOARD_IMAGE` | `localhost/sessionlayer/<name>:kind` | images already in the local docker daemon |
| `KIND_NODE_IMAGE` | the pinned kind v0.33.0 default | |
| `KIND_CLUSTER` | `sl-kind` | |
| `SL_KIND_WORKDIR` | `/tmp/sl-kind-<pid>` | scratch, wiped at start |
| `SL_KIND_EVIDENCE_DIR` | `$SL_KIND_WORKDIR/evidence` | pod logs, events and descriptions, written on every exit |
| `SL_KIND_IDP` | unset | sign in through an OpenID Provider double: `tests/fullstack/idp/oidc_double.py` runs on the runner, bound to the kind network's gateway address; the Control Plane gets `oidc.enabled` and one `extraEgress` rule to it, and the run checks the verification page is served. The release's red-team harness sets it; the nightly install does not |
| `SL_KIND_IDP_PORT` | `18190` | the IdP double's port |
| `KEEP_UP` | unset | leave the cluster running, and write `$SL_KIND_WORKDIR/kind-state.env` (mode 0600: names, the node address and SSH port, the admin client credential) for tooling that attaches to it, such as the release's red-team harness |
