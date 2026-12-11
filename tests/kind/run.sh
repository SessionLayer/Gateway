#!/usr/bin/env bash
#
# Install acceptance on Kubernetes: the four charts, as an operator installs them,
# on a kind cluster. Cross-repo, so NOT part of `cargo nextest`; the
# `kind-install` workflow builds the four images from their repos' own
# Dockerfiles and runs this. See README.md for the env interface.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GW_REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"

# ── inputs ────────────────────────────────────────────────────────────────────
CP_CHART="${CP_CHART:-}"
GATEWAY_CHART="${GATEWAY_CHART:-$GW_REPO/deploy/helm/sessionlayer-gateway}"
AGENT_CHART="${AGENT_CHART:-}"
DASHBOARD_CHART="${DASHBOARD_CHART:-}"
CP_IMAGE="${CP_IMAGE:-localhost/sessionlayer/controlplane:kind}"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-localhost/sessionlayer/gateway:kind}"
AGENT_IMAGE="${AGENT_IMAGE:-localhost/sessionlayer/agent:kind}"
DASHBOARD_IMAGE="${DASHBOARD_IMAGE:-localhost/sessionlayer/dashboard:kind}"
NODE_SSHD_IMAGE="localhost/sessionlayer/node-sshd:kind"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-ghcr.io/sessionlayer/mirror:kindest-node-v1.37.0-a1ed56cfb0e7@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"
CLUSTER="${KIND_CLUSTER:-sl-kind}"
KEEP_UP="${KEEP_UP:-}"
IDP="${SL_KIND_IDP:-}"
IDP_PORT="${SL_KIND_IDP_PORT:-18190}"
WORKDIR="${SL_KIND_WORKDIR:-/tmp/sl-kind-$$}"
EVIDENCE_DIR="${SL_KIND_EVIDENCE_DIR:-$WORKDIR/evidence}"

# ── fixed names ───────────────────────────────────────────────────────────────
NS=sessionlayer
CTX="kind-$CLUSTER"
NODE_NAME="$CLUSTER-control-plane"
# Release names equal to the chart names, so each chart's fullname is its plain name
# and the Gateway's default advertise URL is the endpoint values/agent.yaml names.
CP_RELEASE=sessionlayer-controlplane
GW_RELEASE=sessionlayer-gateway
AGENT_RELEASE=sessionlayer-agent
DASHBOARD_RELEASE=sessionlayer-dashboard
GW_NAME=gw-kind
NODE_LOGIN=deploy
CLIENT_IDENTITY=kind-user
BOOTSTRAP_USER=kind-install-operator
ADMIN_ID=kind-admin
IDP_CLIENT_ID=sessionlayer-kind

FS_CP_REST_PORT="${FS_CP_REST_PORT:-18180}"
FS_S3_PORT="${FS_S3_PORT:-18443}"
FS_DASHBOARD_PORT="${FS_DASHBOARD_PORT:-18181}"
FS_CP_WEB_PORT="${FS_CP_WEB_PORT:-18182}"
CP_REST="http://127.0.0.1:$FS_CP_REST_PORT"

PIDS=()
API_AUTH=()
SESSIONS_RUN=0
# The chart's readiness probe reports unready after periodSeconds x failureThreshold
# (2 x 2s), inside the 5s pre-drain grace; the extra second is the kubelet reporting.
DRAIN_UNREADY_BUDGET_MS="${DRAIN_UNREADY_BUDGET_MS:-6000}"
GW_UNREADY_MS=""
GW_RESTARTS_AFTER_DELETE=""

log()  { printf '[kind-install] %s\n' "$*"; }
ok()   { printf '[kind-install] OK: %s\n' "$*"; }
die()  { printf '[kind-install] FAIL: %b\n' "$*" >&2; exit 1; }

k() { kubectl --context "$CTX" -n "$NS" "$@"; }

# Everything the next person needs to see why a run failed, collected on every exit:
# a passing run's logs are the evidence that it passed.
collect_evidence() {
  mkdir -p "$EVIDENCE_DIR"
  kubectl config get-contexts "$CTX" >/dev/null 2>&1 || return 0
  k get all,pvc,networkpolicy,configmap -o wide > "$EVIDENCE_DIR/resources.txt" 2>&1 || true
  k get events --sort-by=.lastTimestamp > "$EVIDENCE_DIR/events.txt" 2>&1 || true
  k describe pods > "$EVIDENCE_DIR/pods-describe.txt" 2>&1 || true
  local pod container
  for pod in $(k get pods -o name 2>/dev/null); do
    for container in $(k get "$pod" -o jsonpath='{.spec.containers[*].name}' 2>/dev/null); do
      k logs "$pod" -c "$container" > "$EVIDENCE_DIR/${pod#pod/}.$container.log" 2>&1 || true
      k logs "$pod" -c "$container" --previous > "$EVIDENCE_DIR/${pod#pod/}.$container.previous.log" 2>/dev/null \
        || rm -f "$EVIDENCE_DIR/${pod#pod/}.$container.previous.log"
    done
  done
  kubectl --context "$CTX" -n kube-system logs -l app=kindnet --tail=-1 > "$EVIDENCE_DIR/kindnet.log" 2>&1 || true
  cp "$WORKDIR"/*.log "$EVIDENCE_DIR/" 2>/dev/null || true
  log "evidence in $EVIDENCE_DIR"
}

# With KEEP_UP, what follow-on tooling (the release's red-team harness) needs to attach to
# the cluster this run leaves up: names, addresses and the admin client credential. Mode
# 0600, in the workdir the next run wipes. The port-forwards die with this run.
write_state() {
  local var
  ( umask 077
    {
      for var in CTX NS CLUSTER NODE_NAME NODE_IP GW_NODE_PORT NODE_LOGIN CLIENT_IDENTITY \
          CP_RELEASE GW_RELEASE AGENT_RELEASE DASHBOARD_RELEASE GW_NAME \
          ADMIN_ID ADMIN_SECRET BOOTSTRAP_USER BOOTSTRAP_PASSWORD \
        IDP_ISSUER IDP_PID IDP_FRONT_PID IDP_CA_FILE IDP_CLIENT_ID IDP_CLIENT_SECRET CP_WEB; do
        printf 'KIND_%s=%q\n' "$var" "${!var:-}"
      done
      printf 'KIND_CLIENT_KEY=%q\nKIND_PKI_DIR=%q\n' "$WORKDIR/client_key" "$WORKDIR/pki"
    } > "$WORKDIR/kind-state.env" )
}

cleanup() {
  local rc=$?
  set +e
  collect_evidence
  local pid
  for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null; done
  if [[ -n "$KEEP_UP" ]]; then
    write_state
    log "KEEP_UP set: cluster '$CLUSTER' left running (kubectl --context $CTX -n $NS ...); state in $WORKDIR/kind-state.env"
  else
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
  fi
  [[ $rc -eq 0 ]] || log "the run FAILED (exit $rc); see $EVIDENCE_DIR"
  exit $rc
}

# ── REST helpers (the same shapes as tests/fullstack/run.sh) ──────────────────
use_basic_credential()   { API_AUTH=(-u "$BOOTSTRAP_USER:$BOOTSTRAP_PASSWORD"); }
use_machine_credential() { API_AUTH=(-H "Authorization: Bearer $ADMIN_TOKEN"); }

api() {
  local method="$1" path="$2" body="${3:-}"
  local args=(-s -w $'\n%{http_code}' -X "$method" "$CP_REST$path" "${API_AUTH[@]}")
  if [[ -n "$body" ]]; then args+=(-H 'Content-Type: application/json' -d "$body"); fi
  curl "${args[@]}"
}

api_ok() {
  local out code
  out="$(api "$@")" || die "curl could not reach $1 $2"
  code="$(printf %s "$out" | tail -1)"
  [[ "$code" == 2?? ]] || die "$1 $2 -> HTTP $code: $(printf %s "$out" | sed '$d')"
  printf %s "$out" | sed '$d'
}

api_ok_eventually() {
  local deadline=$((SECONDS + 180)) out code
  while :; do
    out="$(api GET "$1")"
    code="$(printf %s "$out" | tail -1)"
    if [[ "$code" == 2?? ]]; then printf %s "$out" | sed '$d'; return 0; fi
    [[ $SECONDS -lt $deadline ]] || die "GET $1 never became available (last HTTP $code): $(printf %s "$out" | sed '$d')"
    sleep 2
  done
}

# A `%` prefix marks a raw JSON value (number, list, boolean) rather than a string.
json() {
  python3 - "$@" <<'PY'
import json, sys
args = sys.argv[1:]
print(json.dumps({k: (json.loads(v[1:]) if v.startswith('%') else v)
                  for k, v in zip(args[::2], args[1::2])}))
PY
}

json_list() { python3 -c 'import json,sys;print(json.dumps(sys.argv[1:]))' "$@"; }

json_get() {
  printf %s "$1" | python3 -c '
import json, sys
v = json.load(sys.stdin).get(sys.argv[1])
sys.stdout.write("" if v is None else (v if isinstance(v, str) else json.dumps(v)))' "$2"
}

# Runs `kubectl port-forward` in the background and waits until a probe URL answers.
# A Service target resolves to one pod for the life of the forward.
port_forward() {
  local target="$1" ports="$2" probe="$3" log_file="$4"
  k port-forward "$target" "$ports" > "$log_file" 2>&1 &
  local pid=$! deadline=$((SECONDS + 60))
  PIDS+=("$pid")
  until curl -sk -o /dev/null "$probe" 2>/dev/null; do
    kill -0 "$pid" 2>/dev/null || die "port-forward to $target exited:\n$(cat "$log_file")"
    [[ $SECONDS -lt $deadline ]] || die "port-forward to $target never answered on $probe"
    sleep 1
  done
  LAST_PF_PID="$pid"
}

pod_of() { k get pods -l "app.kubernetes.io/name=$1" -o jsonpath='{.items[0].metadata.name}'; }

# ── preflight and cluster ─────────────────────────────────────────────────────
preflight() {
  local tool
  for tool in kind kubectl helm docker openssl ssh ssh-keygen curl python3 java ${IDP:+keytool}; do
    command -v "$tool" >/dev/null || die "missing required tool: $tool"
  done
  [[ -d "$CP_CHART" ]] || die "CP_CHART must point at the Control Plane chart (got '$CP_CHART')"
  [[ -d "$AGENT_CHART" ]] || die "AGENT_CHART must point at the Agent chart (got '$AGENT_CHART')"
  [[ -d "$DASHBOARD_CHART" ]] || die "DASHBOARD_CHART must point at the Dashboard chart (got '$DASHBOARD_CHART')"
  [[ -d "$GATEWAY_CHART" ]] || die "GATEWAY_CHART does not exist: $GATEWAY_CHART"
  local image
  for image in "$CP_IMAGE" "$GATEWAY_IMAGE" "$AGENT_IMAGE" "$DASHBOARD_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 || die "image $image is not in the local docker daemon"
  done
  rm -rf "$WORKDIR"; mkdir -p "$WORKDIR"
  log "workdir $WORKDIR; kind $(kind version | awk '{print $2}'); helm $(helm version --short)"
}

create_cluster() {
  log "creating kind cluster '$CLUSTER' ($KIND_NODE_IMAGE)"
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" \
    --config "$SCRIPT_DIR/kind-config.yaml" --wait 180s
  kubectl --context "$CTX" create namespace "$NS" >/dev/null
  NODE_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NODE_NAME")"
  KIND_NET_CIDR="$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' \
    | tr ' ' '\n' | grep -v ':' | grep . | head -1)"
  [[ -n "$NODE_IP" && -n "$KIND_NET_CIDR" ]] || die "could not read the kind node address or network"
  ok "cluster up: node $NODE_NAME at $NODE_IP on $KIND_NET_CIDR"
}

load_images() {
  log "building the node sshd fixture ($NODE_SSHD_IMAGE)"
  docker build -q -t "$NODE_SSHD_IMAGE" "$GW_REPO/tests/fixtures/sshd" >/dev/null \
    || die "node sshd fixture build failed"
  log "loading the images into the kind node"
  kind load docker-image --name "$CLUSTER" \
    "$CP_IMAGE" "$GATEWAY_IMAGE" "$AGENT_IMAGE" "$DASHBOARD_IMAGE" "$NODE_SSHD_IMAGE"
  ok "images loaded"
}

image_repo() { printf %s "${1%:*}"; }
image_tag()  { printf %s "${1##*:}"; }

# ── per-run secrets and PKI ───────────────────────────────────────────────────
# One private CA per run (worm-ca.pem): it issues the WORM store's certificate and, with
# SL_KIND_IDP, the TLS front's.
make_material() {
  local D="$WORKDIR/pki"
  mkdir -p "$D"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=sessionlayer kind CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$D/worm-ca.key" -out "$D/worm-ca.pem" 2>/dev/null
  issue_cert seaweedfs "DNS:seaweedfs.$NS.svc,DNS:seaweedfs.$NS.svc.cluster.local,DNS:seaweedfs"

  PG_OWNER_PASSWORD="$(openssl rand -hex 16)"
  CP_RUNTIME_PASSWORD="$(openssl rand -hex 16)"
  WORM_ACCESS_KEY="sessionlayer-kind"
  WORM_SECRET_KEY="$(openssl rand -hex 20)"
  BOOTSTRAP_PASSWORD="$(openssl rand -hex 24)"
  IDP_CLIENT_SECRET="$(openssl rand -hex 20)"
  bcrypt_bootstrap_password
  ok "per-run CA, store certificate and credentials generated"
}

# issue_cert NAME SUBJECT_ALT_NAMES: a server certificate from the run's CA, as
# $WORKDIR/pki/NAME.crt and NAME.key.
issue_cert() {
  local D="$WORKDIR/pki" name="$1"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
    -keyout "$D/$name.key" -out "$D/$name.csr" 2>/dev/null
  cat > "$D/$name.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$2
EOF
  openssl x509 -req -in "$D/$name.csr" -CA "$D/worm-ca.pem" -CAkey "$D/worm-ca.key" \
    -CAcreateserial -days 2 -extfile "$D/$name.ext" -out "$D/$name.crt" 2>/dev/null \
    || die "could not issue the $name certificate"
}

# The escape hatch takes a bcrypt hash. It is computed with the Control Plane's own
# spring-security-crypto, lifted out of the jar inside the image under test, so no
# static credential lives here and no bcrypt tool is needed on the runner.
bcrypt_bootstrap_password() {
  local D="$WORKDIR/escape-hatch" cid
  mkdir -p "$D"
  cid="$(docker create "$CP_IMAGE")"
  docker cp "$cid:/app/controlplane.jar" "$D/controlplane.jar" >/dev/null
  docker rm "$cid" >/dev/null
  python3 - "$D/controlplane.jar" "$D" <<'PY'
import os, posixpath, sys, zipfile
jar, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(jar) as z:
    found = [n for n in z.namelist() if '/spring-security-crypto-' in n and n.endswith('.jar')]
    if not found:
        raise SystemExit('spring-security-crypto is not inside the Control Plane jar')
    open(os.path.join(out, posixpath.basename(found[0])), 'wb').write(z.read(found[0]))
PY
  cat > "$D/BcryptHash.java" <<'JAVA'
public final class BcryptHash {
	public static void main(String[] args) {
		System.out.println(org.springframework.security.crypto.bcrypt.BCrypt
				.hashpw(args[0], org.springframework.security.crypto.bcrypt.BCrypt.gensalt(10)));
	}
}
JAVA
  BOOTSTRAP_PASSWORD_HASH="$(java -cp "$D"/spring-security-crypto-*.jar "$D/BcryptHash.java" "$BOOTSTRAP_PASSWORD")" \
    || die "could not compute the escape-hatch password hash"
  [[ "$BOOTSTRAP_PASSWORD_HASH" == \$2* ]] || die "not a bcrypt hash: $BOOTSTRAP_PASSWORD_HASH"
}

# ── dependencies: Postgres and the HTTPS WORM store ───────────────────────────
install_postgres() {
  log "installing Postgres"
  k create secret generic sl-postgres --from-literal=password="$PG_OWNER_PASSWORD" >/dev/null
  k apply -f "$SCRIPT_DIR/manifests/postgres.yaml" >/dev/null
  k rollout status deploy/postgres --timeout=300s >/dev/null || die "Postgres never became ready"
  ok "Postgres ready (postgres.$NS.svc:5432)"
}

install_seaweedfs() {
  log "installing SeaweedFS (S3 over HTTPS on 443)"
  local D="$WORKDIR/pki"
  WORM_ACCESS_KEY="$WORM_ACCESS_KEY" WORM_SECRET_KEY="$WORM_SECRET_KEY" python3 -c '
import json, os
print(json.dumps({"identities": [{"name": "sessionlayer",
    "credentials": [{"accessKey": os.environ["WORM_ACCESS_KEY"], "secretKey": os.environ["WORM_SECRET_KEY"]}],
    "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}))' > "$D/s3.json"
  k create secret generic sl-seaweedfs-config --from-file=s3.json="$D/s3.json" >/dev/null
  k create secret tls sl-seaweedfs-tls --cert="$D/seaweedfs.crt" --key="$D/seaweedfs.key" >/dev/null
  k apply -f "$SCRIPT_DIR/manifests/seaweedfs.yaml" >/dev/null
  k rollout status deploy/seaweedfs --timeout=300s >/dev/null || die "SeaweedFS never became ready"
  WORM_POD_IP="$(k get pod -l app.kubernetes.io/name=seaweedfs -o jsonpath='{.items[0].status.podIP}')"
  WORM_SVC_IP="$(k get svc seaweedfs -o jsonpath='{.spec.clusterIP}')"
  [[ -n "$WORM_POD_IP" && -n "$WORM_SVC_IP" ]] || die "could not read the WORM store's addresses"
  # The one CA bundle both charts read: the Gateway's ssh.recorder.uploadCa and
  # the Control Plane's recording.worm.tls.caBundle.
  k create configmap sl-worm-ca --from-file=ca.pem="$D/worm-ca.pem" >/dev/null
  ok "SeaweedFS ready (https://seaweedfs.$NS.svc, pod $WORM_POD_IP)"
}

# ── the Control Plane chart ───────────────────────────────────────────────────
# SL_KIND_IDP: an OpenID Provider double (tests/fullstack/idp/oidc_double.py) on the
# runner's loopback. The chart takes only https:// for the issuer and the redirect URI, so
# tls_front.py serves both with a certificate from the run's CA:
#   - the issuer on the kind network's gateway address, which the Control Plane pod
#     (through one extraEgress rule) and the runner both reach, in front of the double;
#   - the redirect URI's origin, CP_WEB, on loopback, in front of the REST port-forward.
#     The Control Plane derives the sign-in pages' origin from the redirect URI, so a
#     browser signs in there.
# The Control Plane trusts the run's CA through its JVM trust store (install_controlplane).
# Off by default: the nightly install runs without an IdP. With KEEP_UP the double and the
# front outlive this run (their pids are in the state file); otherwise cleanup stops them.
start_idp() {
  local D="$WORKDIR/pki" inner=$((IDP_PORT + 1)) deadline
  IDP_HOST="$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' \
    | tr ' ' '\n' | grep -v ':' | grep . | head -1)"
  [[ -n "$IDP_HOST" ]] || die "could not read the kind network's gateway address for the IdP"
  IDP_ISSUER="https://$IDP_HOST:$IDP_PORT"
  IDP_CA_FILE="$D/worm-ca.pem"
  CP_WEB="https://127.0.0.1:$FS_CP_WEB_PORT"
  issue_cert tls-front "IP:$IDP_HOST,IP:127.0.0.1"
  setsid python3 "$GW_REPO/tests/fullstack/idp/oidc_double.py" "$inner" "$IDP_CLIENT_ID" \
    "$IDP_CLIENT_SECRET" "$CP_WEB/v1/auth/callback" "$WORKDIR/idp" "$WORKDIR/idp-requests.log" \
    "$IDP_ISSUER" 127.0.0.1 > "$WORKDIR/idp.log" 2>&1 < /dev/null &
  IDP_PID=$!
  setsid python3 "$SCRIPT_DIR/tls_front.py" "$D/tls-front.crt" "$D/tls-front.key" \
    "$IDP_HOST:$IDP_PORT=127.0.0.1:$inner" "127.0.0.1:$FS_CP_WEB_PORT=127.0.0.1:$FS_CP_REST_PORT" \
    > "$WORKDIR/tls-front.log" 2>&1 < /dev/null &
  IDP_FRONT_PID=$!
  [[ -n "$KEEP_UP" ]] || PIDS+=("$IDP_PID" "$IDP_FRONT_PID")
  deadline=$((SECONDS + 30))
  until curl -sf --cacert "$IDP_CA_FILE" -o /dev/null "$IDP_ISSUER/.well-known/openid-configuration"; do
    kill -0 "$IDP_PID" 2>/dev/null || die "the IdP double exited:\n$(cat "$WORKDIR/idp.log")"
    kill -0 "$IDP_FRONT_PID" 2>/dev/null || die "the TLS front exited:\n$(cat "$WORKDIR/tls-front.log")"
    [[ $SECONDS -lt $deadline ]] || die "the IdP double never answered at $IDP_ISSUER"
    sleep 1
  done
  ok "IdP double serving $IDP_ISSUER over TLS, certificate from the run's CA"
}

# The chart has no CA setting for the IdP: the Control Plane reads it with the JVM's
# default trust. So a PKCS12 trust store holding the run's CA becomes that default, through
# java.toolOptions, mounted from a ConfigMap through extraVolumes. Nothing else in this
# install uses the default trust; the WORM store's client trusts recording.worm.tls.caBundle
# alone. The store's password guards nothing secret, only a public certificate.
idp_trust_values() {
  local D="$WORKDIR/pki" password tool_options
  password="$(openssl rand -hex 16)"
  keytool -importcert -noprompt -alias sessionlayer-kind-ca -file "$IDP_CA_FILE" \
    -keystore "$D/idp-truststore.p12" -storetype PKCS12 -storepass "$password" > "$WORKDIR/keytool.log" 2>&1 \
    || die "keytool could not build the trust store:\n$(cat "$WORKDIR/keytool.log")"
  k create configmap sl-idp-trust --from-file=truststore.p12="$D/idp-truststore.p12" >/dev/null
  # The chart's own JVM options stay; the trust store is added to them.
  tool_options="$(helm show values "$CP_CHART" | sed -n 's/^  toolOptions: *//p' | tr -d '"' | head -1)"
  cat <<EOF
java:
  toolOptions: "$tool_options -Djavax.net.ssl.trustStore=/etc/sessionlayer/idp-trust/truststore.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=$password"
extraVolumes:
  - name: idp-trust
    configMap: {name: sl-idp-trust}
extraVolumeMounts:
  - {name: idp-trust, mountPath: /etc/sessionlayer/idp-trust, readOnly: true}
EOF
}

install_controlplane() {
  log "installing the Control Plane chart"
  local oidc_secret=()
  [[ -n "$IDP" ]] && oidc_secret=(--from-literal=SESSIONLAYER_OIDC_CLIENT_SECRET="$IDP_CLIENT_SECRET")
  k create secret generic sl-controlplane-secrets \
    --from-literal=SPRING_FLYWAY_PASSWORD="$PG_OWNER_PASSWORD" \
    --from-literal=SPRING_FLYWAY_PLACEHOLDERS_CPRUNTIMEPASSWORD="$CP_RUNTIME_PASSWORD" \
    --from-literal=SPRING_R2DBC_PASSWORD="$CP_RUNTIME_PASSWORD" \
    --from-literal=SESSIONLAYER_CA_LOCAL_KEK_BASE64="$(openssl rand -base64 32)" \
    --from-literal=SESSIONLAYER_RECORDING_WORM_ACCESS_KEY="$WORM_ACCESS_KEY" \
    --from-literal=SESSIONLAYER_RECORDING_WORM_SECRET_KEY="$WORM_SECRET_KEY" \
    --from-literal=SESSIONLAYER_RESTSECURITY_BASICAUTH_ENABLED=true \
    --from-literal=SESSIONLAYER_RESTSECURITY_BASICAUTH_USERNAME="$BOOTSTRAP_USER" \
    --from-literal=SESSIONLAYER_RESTSECURITY_BASICAUTH_PASSWORDHASH="$BOOTSTRAP_PASSWORD_HASH" \
    --from-literal=SESSIONLAYER_RESTSECURITY_BASICAUTH_ALLOWEDCIDRS="127.0.0.1/32,::1/128" \
    "${oidc_secret[@]}" >/dev/null
  # The NetworkPolicy names the WORM store by address, and the Agent DaemonSet by the
  # node range, because a hostNetwork pod is invisible to a podSelector.
  cat > "$WORKDIR/controlplane-run.yaml" <<EOF
image:
  repository: $(image_repo "$CP_IMAGE")
  tag: $(image_tag "$CP_IMAGE")
networkPolicy:
  wormCidrs: ["$WORM_POD_IP/32", "$WORM_SVC_IP/32"]
  extraGrpcIngressCidrs: ["$KIND_NET_CIDR"]
EOF
  if [[ -n "$IDP" ]]; then
    cat >> "$WORKDIR/controlplane-run.yaml" <<EOF
  extraEgress:
    - to: [{ipBlock: {cidr: "$IDP_HOST/32"}}]
      ports: [{protocol: TCP, port: $IDP_PORT}]
oidc:
  enabled: true
  issuer: "$IDP_ISSUER"
  clientId: "$IDP_CLIENT_ID"
  redirectUri: "$CP_WEB/v1/auth/callback"
EOF
    idp_trust_values >> "$WORKDIR/controlplane-run.yaml"
  fi
  helm --kube-context "$CTX" install "$CP_RELEASE" "$CP_CHART" -n "$NS" \
    -f "$SCRIPT_DIR/values/controlplane.yaml" -f "$WORKDIR/controlplane-run.yaml" \
    --wait --timeout 10m > "$WORKDIR/helm-controlplane.log" 2>&1 \
    || die "helm install of the Control Plane failed:\n$(cat "$WORKDIR/helm-controlplane.log")"
  ok "Control Plane chart installed and ready ($(k get deploy "$CP_RELEASE" -o jsonpath='{.status.readyReplicas}') replicas)"
  port_forward "svc/controlplane" "$FS_CP_REST_PORT:8080" "$CP_REST/v1/healthz" "$WORKDIR/pf-controlplane.log"
  if [[ -n "$IDP" ]]; then
    # Through the TLS front, as a browser reaches it. The page's CSP names the IdP's origin
    # only once the Control Plane has read the IdP's discovery document, over TLS, trusting
    # the run's CA.
    local deadline=$((SECONDS + 60)) headers=""
    until headers="$(curl -s --cacert "$IDP_CA_FILE" -D - -o /dev/null "$CP_WEB/v1/auth/verify")"
        grep -qE '^HTTP/[0-9.]+ 200' <<<"$headers" && grep -qiF "form-action 'self' $IDP_ISSUER;" <<<"$headers"; do
      [[ $SECONDS -lt $deadline ]] \
        || die "OIDC is on, but $CP_WEB/v1/auth/verify does not name the IdP $IDP_ISSUER in its CSP, so the Control Plane has not read its discovery document:\n$headers\n$(k logs "deploy/$CP_RELEASE" 2>&1 | grep -iE 'oidc|ssl|tls|pkix|certificate' | tail -10)"
      sleep 2
    done
    ok "OIDC on: the sign-in pages are served at $CP_WEB, and the Control Plane reads the IdP double at $IDP_ISSUER over TLS"
  fi
}

printed_bootstrap_credential() {
  k logs -l app.kubernetes.io/name=sessionlayer-controlplane --tail=-1 2>/dev/null \
    | sed -n 's/.*FIRST-ADMIN BOOTSTRAP CREDENTIAL (shown once): \([A-Za-z0-9_-]*\).*/\1/p' | head -1
}

# The chart's NOTES: with no bootstrap.adminSubject the first admin credential is
# printed once to the pod log, and the operator claims it.
claim_first_admin() {
  local deadline=$((SECONDS + 180)) credential="" resp code
  until credential="$(printed_bootstrap_credential)"; [[ -n "$credential" ]]; do
    [[ $SECONDS -lt $deadline ]] || die "no first-admin bootstrap credential in the Control Plane pod logs"
    sleep 2
  done
  resp="$(curl -s -w $'\n%{http_code}' -X POST "$CP_REST/v1/bootstrap/claim" -H 'Content-Type: application/json' \
    -d "$(json credential "$credential" subject "$BOOTSTRAP_USER")")"
  code="$(printf %s "$resp" | tail -1)"
  [[ "$code" == 200 ]] || die "the bootstrap claim was refused (HTTP $code): $(printf %s "$resp" | sed '$d')"
  use_basic_credential
  api_ok GET /v1/operator-settings >/dev/null
  ok "first admin claimed from the credential printed in the pod log"
}

provision_admin_service_account() {
  local created credential roles sa_id role_id resp
  created="$(api_ok POST /v1/service-accounts \
    "$(json name "$ADMIN_ID" description "kind install admin" authMethod client_secret)")"
  sa_id="$(json_get "$created" id)"
  [[ -n "$sa_id" ]] || die "the service-account response carried no id: $created"
  credential="$(api_ok POST "/v1/service-accounts/$sa_id/credentials" "$(json credentialType client_secret)")"
  ADMIN_SECRET="$(json_get "$credential" clientSecret)"
  [[ -n "$ADMIN_SECRET" ]] || die "the credential response carried no client secret"
  roles="$(api_ok GET /v1/roles)"
  role_id="$(printf %s "$roles" | python3 -c '
import json, sys
for role in json.load(sys.stdin).get("items") or []:
    if role.get("name") == sys.argv[1]:
        print(role["id"])
        break' platform-admin)"
  [[ -n "$role_id" ]] || die "no platform-admin role: $roles"
  api_ok POST /v1/role-bindings "$(json roleId "$role_id" subjectKind user subject "$ADMIN_ID")" >/dev/null
  # A service account's principal is sa:<name>, never its bare name. The bare-name
  # binding serves a Control Plane built before that namespace existed (cp_ref), and
  # names no principal on one built after it.
  api_ok POST /v1/role-bindings "$(json roleId "$role_id" subjectKind user subject "sa:$ADMIN_ID")" >/dev/null
  resp="$(curl -s "$CP_REST/v1/oauth2/token" -u "$ADMIN_ID:$ADMIN_SECRET" --data-urlencode grant_type=client_credentials)"
  ADMIN_TOKEN="$(json_get "$resp" access_token)"
  [[ -n "$ADMIN_TOKEN" ]] || die "could not mint the admin machine token: $resp"
  use_machine_credential
  api_ok GET /v1/operator-settings >/dev/null
  ok "machine identity '$ADMIN_ID' bound to platform-admin; its bearer is in use from here"
}

# The mTLS anchor the Gateway and the Agent pin, distributed as the ConfigMap both
# charts read, and the session CA line the node's sshd trusts.
export_trust_material() {
  local D="$WORKDIR" anchor ca served computed
  anchor="$(api_ok_eventually /v1/cas/mtls/trust-anchor)"
  printf %s "$anchor" | python3 -c 'import sys,json;sys.stdout.write(json.load(sys.stdin)["pem"])' > "$D/cp-ca.pem"
  served="$(json_get "$anchor" fingerprintSha256)"
  computed="$(openssl x509 -in "$D/cp-ca.pem" -outform der | sha256sum | cut -d' ' -f1)"
  [[ "$served" == "$computed" ]] || die "trust-anchor fingerprint mismatch: served=$served computed=$computed"
  k create configmap sl-cp-trust-anchor --from-file=ca.pem="$D/cp-ca.pem" >/dev/null

  ca="$(api_ok_eventually /v1/cas/session/public-key)"
  SESSION_CA_LINE="$(json_get "$ca" opensshPublicKey)"
  [[ -n "$SESSION_CA_LINE" ]] || die "no session CA public key was exported: $ca"
  ok "trust anchor (sha256 $served) and session CA exported over REST"
}

provision_recording_key() {
  local D="$WORKDIR" pub fingerprint settings provisioned updated
  openssl ecparam -name prime256v1 -genkey -noout -out "$D/customer_key.pem" 2>/dev/null
  openssl ec -in "$D/customer_key.pem" -pubout -outform DER 2>/dev/null > "$D/customer_pub.der"
  pub="$(base64 -w0 < "$D/customer_pub.der")"
  fingerprint="$(sha256sum "$D/customer_pub.der" | cut -d' ' -f1)"
  settings="$(api_ok GET /v1/operator-settings)"
  provisioned="$(api_ok PUT /v1/operator-settings/recording-customer-key \
    "$(json publicKey "$pub" sealAlgorithm ecies_p256 version "%$(json_get "$settings" version)")")"
  [[ "$(json_get "$provisioned" fingerprintSha256)" == "$fingerprint" ]] \
    || die "the stored key fingerprint is not the key that was submitted"
  settings="$(api_ok GET /v1/operator-settings)"
  updated="$(api_ok PUT /v1/operator-settings "$(printf %s "$settings" | python3 -c '
import json, sys
current = json.load(sys.stdin)
body = {field: current[field]
        for field in ("auditRetentionDays", "recordingRetentionDays", "otpTtlSeconds",
                      "defaultMaxSessionSeconds", "defaultIdleTimeoutSeconds",
                      "defaultMaxConcurrentSessions")
        if current.get(field) is not None}
body["defaultWormMode"] = "compliance"
body["version"] = current["version"]
print(json.dumps(body))')")"
  [[ "$(json_get "$updated" defaultWormMode)" == compliance ]] || die "the WORM default did not move to compliance"
  ok "customer recording key provisioned (sha256 $fingerprint); WORM default compliance"
}

create_grants() {
  local D="$WORKDIR" fingerprint
  api_ok POST /v1/rules "$(IDENTITY="$CLIENT_IDENTITY" LOGIN="$NODE_LOGIN" python3 -c '
import json, os
print(json.dumps({"name": "kind-allow",
                  "identitySelector": {"identities": [os.environ["IDENTITY"]]},
                  "nodeLabelSelector": {},
                  "principals": [os.environ["LOGIN"]],
                  "ttlSeconds": 3600,
                  "capabilities": ["shell", "exec"],
                  "effect": "allow"}))')" >/dev/null
  rm -f "$D/client_key" "$D/client_key.pub"; ssh-keygen -t ed25519 -N '' -f "$D/client_key" -q
  fingerprint="$(ssh-keygen -lf "$D/client_key.pub" | awk '{print $2}')"
  api_ok POST /v1/pins "$(json fingerprint "$fingerprint" identity "$CLIENT_IDENTITY" \
    principals "%$(json_list "$NODE_LOGIN")" ttlSeconds %3600)" >/dev/null
  ok "grant and pin created ($CLIENT_IDENTITY -> $NODE_LOGIN, $fingerprint)"
}

issue_enrollment_credentials() {
  local minted
  minted="$(api_ok POST /v1/gateway-enrollment-tokens "$(json gatewayName "$GW_NAME" ttlSeconds %7200)")"
  GW_ENROLL_TOKEN="$(json_get "$minted" token)"
  [[ -n "$GW_ENROLL_TOKEN" ]] || die "the Gateway enrollment-token mint returned no token: $minted"
  minted="$(api_ok POST /v1/join-tokens "$(json nodeName "$NODE_NAME" ttlSeconds %3600)")"
  AGENT_JOIN_TOKEN="$(json_get "$minted" token)"
  [[ -n "$AGENT_JOIN_TOKEN" ]] || die "the agent join-token mint returned no token: $minted"
  ok "single-use Gateway enrollment token ($GW_NAME) and agent join token ($NODE_NAME) minted"
}

# ── the Gateway chart ─────────────────────────────────────────────────────────
install_gateway() {
  log "installing the Gateway chart"
  # The client reaches the NodePort from the runner over the kind network, and the
  # Local traffic policy keeps that address, so the allowlist names the kind network.
  cat > "$WORKDIR/gateway-run.yaml" <<EOF
image:
  repository: $(image_repo "$GATEWAY_IMAGE")
  tag: $(image_tag "$GATEWAY_IMAGE")
bootstrap:
  enrollmentToken: "$GW_ENROLL_TOKEN"
ssh:
  sourceIpAllowlist: ["$KIND_NET_CIDR"]
networkPolicy:
  wormCidrs: ["$WORM_POD_IP/32", "$WORM_SVC_IP/32"]
EOF
  helm --kube-context "$CTX" install "$GW_RELEASE" "$GATEWAY_CHART" -n "$NS" \
    -f "$SCRIPT_DIR/values/gateway.yaml" -f "$WORKDIR/gateway-run.yaml" \
    --wait --timeout 5m > "$WORKDIR/helm-gateway.log" 2>&1 \
    || die "helm install of the Gateway failed:\n$(cat "$WORKDIR/helm-gateway.log")"
  GW_NODE_PORT="$(k get svc "$GW_RELEASE" -o jsonpath='{.spec.ports[?(@.name=="ssh")].nodePort}')"
  [[ -n "$GW_NODE_PORT" ]] || die "the Gateway Service has no ssh NodePort"
  grep -qF "enrolling with the Control Plane" <<<"$(k logs "deploy/$GW_RELEASE")" \
    || die "the first Gateway pod did not enrol with the token:\n$(k logs "deploy/$GW_RELEASE" | tail -30)"
  ok "Gateway enrolled as '$GW_NAME' and ready; SSH on $NODE_IP:$GW_NODE_PORT"
}

# ── the node: its sshd, then the Agent chart ──────────────────────────────────
start_node_sshd() {
  local D="$WORKDIR"
  rm -f "$D/node_host_key" "$D/node_host_key.pub"
  ssh-keygen -t ed25519 -N '' -f "$D/node_host_key" -q
  NODE_HOSTKEY_LINE="$(awk '{print $1" "$2}' "$D/node_host_key.pub")"
  NODE_HOSTKEY_FP="$(ssh-keygen -lf "$D/node_host_key.pub" | awk '{print $2}')"
  k create secret generic sl-node-sshd-host-key \
    --from-file=ssh_host_ed25519_key="$D/node_host_key" \
    --from-file=ssh_host_ed25519_key.pub="$D/node_host_key.pub" >/dev/null
  k create configmap sl-node-sshd --from-literal=trusted_user_ca.pub="$SESSION_CA_LINE" >/dev/null
  k apply -f "$SCRIPT_DIR/manifests/node-sshd.yaml" >/dev/null
  k wait --for=condition=Ready pod/node-sshd --timeout=120s >/dev/null \
    || die "the node's sshd never listened on 127.0.0.1:22:\n$(k logs node-sshd 2>&1 | tail -20)"
  ok "node sshd on $NODE_NAME 127.0.0.1:22 (host key $NODE_HOSTKEY_FP)"
}

install_agent() {
  log "installing the Agent chart"
  # The step the chart's NOTES give for persistence.type: Directory.
  docker exec "$NODE_NAME" install -d -o 65532 -g 65532 -m 0700 /var/lib/sessionlayer-agent
  k create secret generic sl-agent-join --from-literal=token="$AGENT_JOIN_TOKEN" >/dev/null
  cat > "$WORKDIR/agent-run.yaml" <<EOF
image:
  repository: $(image_repo "$AGENT_IMAGE")
  tag: $(image_tag "$AGENT_IMAGE")
EOF
  helm --kube-context "$CTX" install "$AGENT_RELEASE" "$AGENT_CHART" -n "$NS" \
    -f "$SCRIPT_DIR/values/agent.yaml" -f "$WORKDIR/agent-run.yaml" \
    --wait --timeout 5m > "$WORKDIR/helm-agent.log" 2>&1 \
    || die "helm install of the Agent failed:\n$(cat "$WORKDIR/helm-agent.log")"
  # A DaemonSet's --wait tolerates maxUnavailable pods, which on one node is all of them.
  k rollout status "ds/$AGENT_RELEASE" --timeout=180s >/dev/null || die "the Agent DaemonSet never rolled out"
  ok "Agent chart installed"
}

node_view() {
  NODES_BODY="$(api_ok GET /v1/nodes)"
  printf %s "$NODES_BODY" | NAME="$1" python3 -c '
import json, os, sys
want = os.environ["NAME"]
body = json.load(sys.stdin)
listed = body.get("nodes")
if listed is None:
    raise SystemExit("GET /v1/nodes has no `nodes` array: %r" % body)
for node in listed:
    if node.get("name") == want:
        print(node["id"], node.get("health") or "-", node.get("owningGateway") or "-")
        break'
}

await_node_health() {
  local deadline=$((SECONDS + ${2:-180})) view
  while :; do
    view="$(node_view "$NODE_NAME")"
    read -r NODE_ID NODE_HEALTH NODE_OWNER <<<"${view:-- - -}"
    [[ "$NODE_HEALTH" != "$1" ]] || return 0
    [[ $SECONDS -lt $deadline ]] || die "node '$NODE_NAME' never reported health=$1 (last: health=$NODE_HEALTH owningGateway=$NODE_OWNER)\n--- agent log ---\n$(k logs "ds/$AGENT_RELEASE" 2>&1 | tail -30)"
    sleep 2
  done
}

# The Agent's join creates the node with no host anchor; the operator pins the key.
anchor_and_await_healthy_node() {
  await_node_health unhealthy
  grep -qF "no persisted identity - joining the platform" <<<"$(k logs "ds/$AGENT_RELEASE")" \
    || die "the first Agent pod did not join with the token:\n$(k logs "ds/$AGENT_RELEASE" | tail -30)"
  api_ok PUT "/v1/nodes/$NODE_ID/host-anchors" "$(json pinnedHostKey "$NODE_HOSTKEY_LINE")" >/dev/null
  await_node_health healthy
  [[ "$NODE_OWNER" == "$GW_NAME" ]] || die "node is healthy but owned by '$NODE_OWNER', not '$GW_NAME'"
  ok "node $NODE_NAME joined, anchored, healthy, owningGateway=$GW_NAME"
  await_agent_on_gateway
}

# ── the Dashboard chart ───────────────────────────────────────────────────────
install_dashboard() {
  log "installing the Dashboard chart"
  cat > "$WORKDIR/dashboard-run.yaml" <<EOF
image:
  repository: $(image_repo "$DASHBOARD_IMAGE")
  tag: $(image_tag "$DASHBOARD_IMAGE")
EOF
  helm --kube-context "$CTX" install "$DASHBOARD_RELEASE" "$DASHBOARD_CHART" -n "$NS" \
    -f "$SCRIPT_DIR/values/dashboard.yaml" -f "$WORKDIR/dashboard-run.yaml" \
    --wait --timeout 5m > "$WORKDIR/helm-dashboard.log" 2>&1 \
    || die "helm install of the Dashboard failed:\n$(cat "$WORKDIR/helm-dashboard.log")"
  local base="http://127.0.0.1:$FS_DASHBOARD_PORT" headers csp config
  port_forward "svc/$DASHBOARD_RELEASE" "$FS_DASHBOARD_PORT:80" "$base/" "$WORKDIR/pf-dashboard.log"
  headers="$(curl -s -D - -o /dev/null "$base/")"
  grep -qE '^HTTP/[0-9.]+ 200' <<<"$headers" || die "the Dashboard did not serve its index:\n$headers"
  csp="$(grep -i '^content-security-policy:' <<<"$headers" || true)"
  grep -qF "connect-src 'self' http://localhost:8080" <<<"$csp" \
    || die "the Dashboard's CSP does not allow the configured Control Plane:\n$headers"
  grep -qF "https://seaweedfs.$NS.svc" <<<"$csp" \
    || die "the Dashboard's CSP does not allow the configured object store:\n$headers"
  config="$(curl -sf "$base/config.js")" || die "the Dashboard served no /config.js"
  grep -qF "http://localhost:8080" <<<"$config" || die "/config.js does not carry the Control Plane URL:\n$config"
  ok "Dashboard serves its bundle, /config.js and a CSP naming the configured endpoints"
}

# The charts' policies are only worth having installed if something enforces them.
# From a pod no policy selects, the Control Plane's REST port (open to every peer)
# must answer and its gRPC port (Gateways, Agents and node ranges only) must not:
# a dropped connect times out, where an unenforced policy would let the TLS
# handshake start.
assert_network_policy_enforced() {
  local pod rc=0
  pod="$(pod_of seaweedfs)"
  k exec "$pod" -- curl -s -o /dev/null --max-time 10 "http://controlplane.$NS.svc:8080/v1/healthz" \
    || die "a pod could not reach the Control Plane REST port, which the chart leaves open"
  k exec "$pod" -- curl -sk -o /dev/null --connect-timeout 5 "https://controlplane.$NS.svc:9443/" || rc=$?
  [[ $rc -eq 28 ]] \
    || die "a pod outside the Control Plane's gRPC ingress rule reached port 9443 (curl exit $rc); NetworkPolicy is not enforced"
  ok "NetworkPolicy enforced: the Control Plane's gRPC port drops a pod its policy does not name"
}

# ── sessions and recordings ───────────────────────────────────────────────────
# A session reaches the node only over the Agent's control channel to the Gateway pod
# serving it, so that channel has to be registered on the CURRENT pod. After a
# restart the Control Plane can still read the node as healthy from the previous
# pod's channel, and the Agent may first have attached to the old pod while it
# drained, so neither is the signal.
await_agent_on_gateway() {
  local pod deadline=$((SECONDS + 180))
  pod="$(pod_of sessionlayer-gateway)"
  until grep -qF "agent control channel registered" <<<"$(k logs "$pod" 2>/dev/null)"; do
    [[ $SECONDS -lt $deadline ]] \
      || die "the Agent never registered its control channel on Gateway pod $pod\n--- gateway ---\n$(k logs "$pod" 2>&1 | tail -30)\n--- agent ---\n$(k logs "ds/$AGENT_RELEASE" 2>&1 | tail -30)"
    sleep 2
  done
  ok "the Agent's control channel is registered on Gateway pod $pod"
}

run_session() {
  local label="$1" marker out
  SESSIONS_RUN=$((SESSIONS_RUN + 1))
  marker="KIND_SESSION_${SESSIONS_RUN}_$$"
  log "session $SESSIONS_RUN ($label): ssh $NODE_LOGIN%$NODE_NAME@$NODE_IP:$GW_NODE_PORT"
  out="$(ssh -p "$GW_NODE_PORT" -i "$WORKDIR/client_key" -o IdentitiesOnly=yes \
      -o PreferredAuthentications=publickey -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 \
      "$NODE_LOGIN%$NODE_NAME@$NODE_IP" "echo $marker; hostname" 2>&1)" \
    || die "session $SESSIONS_RUN failed:\n$out\n--- gateway ---\n$(k logs "deploy/$GW_RELEASE" 2>&1 | tail -30)\n--- agent ---\n$(k logs "ds/$AGENT_RELEASE" 2>&1 | tail -30)"
  grep -qx "$marker" <<<"$out" || die "session $SESSIONS_RUN did not return its marker: $out"
  # The node's sshd shares the kind node's UTS namespace, so the command ran there.
  grep -qx "$NODE_NAME" <<<"$out" || die "session $SESSIONS_RUN did not run on $NODE_NAME: $out"
  LAST_MARKER="$marker"
  ok "session $SESSIONS_RUN ran on $NODE_NAME through the Gateway and the Agent"
}

# Recording is mandatory, so each session has to leave a finalized object, uploaded by
# the Gateway over HTTPS against the CA from ssh.recorder.uploadCa. The export is
# fetched from the store itself through a port-forward, with the URL's own host kept
# for TLS and for the signature.
assert_recordings() {
  local want="$SESSIONS_RUN" deadline=$((SECONDS + 120)) listing="" count=0 latest url size
  while :; do
    listing="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY")"
    count="$(printf %s "$listing" | python3 -c '
import json, sys
print(sum(1 for r in json.load(sys.stdin).get("items") or [] if r.get("status") == "finalized"))')"
    [[ "$count" -lt "$want" ]] || break
    [[ $SECONDS -lt $deadline ]] \
      || die "$count finalized recording(s) for $want session(s):\n$listing\n--- gateway ---\n$(k logs "deploy/$GW_RELEASE" 2>&1 | grep -i -E 'record|upload|worm' | tail -20)"
    sleep 2
  done
  [[ "$count" == "$want" ]] || die "expected $want finalized recordings, found $count: $listing"
  latest="$(printf %s "$listing" | python3 -c '
import json, sys
items = [r for r in json.load(sys.stdin).get("items") or [] if r.get("status") == "finalized"]
print(json.dumps(max(items, key=lambda r: r.get("startedAt") or r.get("createdAt") or "")))')"
  [[ "$(json_get "$latest" wormMode)" == compliance ]] \
    || die "the recording's WORM mode is '$(json_get "$latest" wormMode)', expected compliance"
  url="$(json_get "$(api_ok POST "/v1/recordings/$(json_get "$latest" id)/export")" url)"
  [[ "$url" == "https://seaweedfs.$NS.svc/"* ]] || die "the export URL is not on the HTTPS store: $url"
  if [[ -z "${S3_PF_PID:-}" ]]; then
    port_forward "svc/seaweedfs" "$FS_S3_PORT:443" "https://127.0.0.1:$FS_S3_PORT/" "$WORKDIR/pf-seaweedfs.log"
    S3_PF_PID="$LAST_PF_PID"
  fi
  rm -f "$WORKDIR/recording.bin"
  curl -sf --cacert "$WORKDIR/pki/worm-ca.pem" --connect-to "seaweedfs.$NS.svc:443:127.0.0.1:$FS_S3_PORT" \
    -o "$WORKDIR/recording.bin" "$url" || die "the export URL did not serve the object"
  size="$(wc -c < "$WORKDIR/recording.bin")"
  [[ "$size" == "$(json_get "$latest" sizeBytes)" && "$size" -gt 0 ]] \
    || die "exported object is $size bytes; the record says $(json_get "$latest" sizeBytes)"
  ! grep -qa "$LAST_MARKER" "$WORKDIR/recording.bin" || die "session plaintext found in the stored recording"
  ok "$count finalized recording(s); the latest ($size bytes, compliance) came back over HTTPS sealed"
}

gateway_ids() {
  api_ok GET "/v1/gateways?name=$GW_NAME" | python3 -c '
import json, sys
print(" ".join(sorted(g["id"] for g in json.load(sys.stdin).get("items") or [])))'
}

# A replacement pod has only the identity on its volume to go on: the Gateway's
# enrollment token and the Agent's join token are both spent, so a pod that lost the
# identity cannot come back. Each must load its identity, not enrol again.
assert_identity_loaded() {
  local what="$1" target="$2" loaded="$3" enrolled="$4" logs deadline=$((SECONDS + 60))
  until logs="$(k logs "$target" 2>&1)"; grep -qF "$loaded" <<<"$logs"; do
    [[ $SECONDS -lt $deadline ]] || die "the replacement $what pod did not load a persisted identity:\n$(tail -30 <<<"$logs")"
    sleep 2
  done
  ! grep -qF "$enrolled" <<<"$logs" || die "the replacement $what pod enrolled again instead of loading its identity"
}

# Milliseconds from the delete until the pod's Ready condition reads False; fails if
# the pod is gone first.
await_unready() {
  local pod="$1" since="$2" ready deadline=$((SECONDS + 60))
  while [[ $SECONDS -lt $deadline ]]; do
    ready="$(k get pod "$pod" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" || return 1
    if [[ "$ready" == False ]]; then
      echo $(( $(date +%s%3N) - since ))
      return 0
    fi
    sleep 0.2
  done
  return 1
}

restart_both_pods() {
  local gw_old agent_old gw_new agent_new ids_before ids_after
  gw_old="$(pod_of sessionlayer-gateway)"
  agent_old="$(pod_of sessionlayer-agent)"
  ids_before="$(gateway_ids)"
  log "deleting the Gateway pod ($gw_old) and the Agent pod ($agent_old)"
  local deleted_at unready_ms
  deleted_at="$(date +%s%3N)"
  k delete pod "$gw_old" "$agent_old" --wait=false >/dev/null
  # The drain flips /readyz at once; the kubelet has to report the pod unready inside
  # the 5s pre-drain grace, or the load balancer keeps sending it connections after it
  # has stopped accepting them.
  unready_ms="$(await_unready "$gw_old" "$deleted_at")" \
    || die "the draining Gateway pod never reported unready"
  (( unready_ms <= DRAIN_UNREADY_BUDGET_MS )) \
    || die "the draining Gateway pod took ${unready_ms}ms to report unready, past the ${DRAIN_UNREADY_BUDGET_MS}ms the pre-drain grace allows"
  ok "the draining Gateway pod reported unready ${unready_ms}ms after the delete"
  GW_UNREADY_MS="$unready_ms"
  k wait --for=delete "pod/$gw_old" "pod/$agent_old" --timeout=240s >/dev/null \
    || die "the deleted pods never went away"
  k rollout status "deploy/$GW_RELEASE" --timeout=300s >/dev/null || die "the Gateway Deployment never recovered"
  k rollout status "ds/$AGENT_RELEASE" --timeout=300s >/dev/null || die "the Agent DaemonSet never recovered"
  k wait --for=condition=Ready pod -l app.kubernetes.io/name=sessionlayer-gateway --timeout=300s >/dev/null \
    || die "the replacement Gateway pod never became ready:\n$(k logs "deploy/$GW_RELEASE" 2>&1 | tail -30)"
  gw_new="$(pod_of sessionlayer-gateway)"
  agent_new="$(pod_of sessionlayer-agent)"
  [[ "$gw_new" != "$gw_old" && "$agent_new" != "$agent_old" ]] || die "the pods were not replaced"
  assert_identity_loaded Gateway "pod/$gw_new" "loaded persisted mTLS identity" "enrolling with the Control Plane"
  assert_identity_loaded Agent "pod/$agent_new" "loaded persisted mTLS identity" "no persisted identity - joining the platform"
  ids_after="$(gateway_ids)"
  [[ -n "$ids_before" && "$ids_after" == "$ids_before" ]] \
    || die "the Gateway's Control Plane record changed across the restart: before '$ids_before', after '$ids_after'"
  # The old pod drains while its replacement starts, and holds the data-dir lock
  # until it exits. The replacement waits for the lock rather than exiting, so it
  # must come up on its first start.
  GW_RESTARTS_AFTER_DELETE="$(k get pod "$gw_new" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  if [[ "$GW_RESTARTS_AFTER_DELETE" != 0 ]]; then
    k logs "$gw_new" --previous > "$WORKDIR/gateway-replacement-previous.log" 2>&1 || true
    die "the replacement Gateway restarted $GW_RESTARTS_AFTER_DELETE time(s) instead of waiting for the data-dir lock:\n$(tail -20 "$WORKDIR/gateway-replacement-previous.log")"
  fi
  await_node_health healthy
  [[ "$NODE_OWNER" == "$GW_NAME" ]] || die "after the restart the node is owned by '$NODE_OWNER', not '$GW_NAME'"
  await_agent_on_gateway
  ok "both pods replaced ($gw_new, $agent_new); both loaded their persisted identities; node healthy again"
}

# A pod delete is not a rollout, so it does not exercise the Deployment strategy. A
# rollout does: the identity store takes an exclusive lock on the data dir, so a surge
# pod beside the old one could never start and a rolling update would never finish.
# Recreate removes the old pod first.
rollout_gateway() {
  local before after
  before="$(pod_of sessionlayer-gateway)"
  log "rolling the Gateway Deployment (strategy $(k get deploy "$GW_RELEASE" -o jsonpath='{.spec.strategy.type}'))"
  k rollout restart "deploy/$GW_RELEASE" >/dev/null
  k rollout status "deploy/$GW_RELEASE" --timeout=300s >/dev/null \
    || die "the Gateway rollout never finished:\n$(k get pods -o wide)\n$(k logs "deploy/$GW_RELEASE" 2>&1 | tail -30)"
  k wait --for=delete "pod/$before" --timeout=120s >/dev/null 2>&1 || true
  after="$(pod_of sessionlayer-gateway)"
  [[ "$after" != "$before" ]] || die "the rollout did not replace the Gateway pod"
  assert_identity_loaded Gateway "pod/$after" "loaded persisted mTLS identity" "enrolling with the Control Plane"
  await_node_health healthy
  await_agent_on_gateway
  ok "Gateway rolled to $after under Recreate and loaded its identity"
}

# The kubelet probes from the node's address, which the SSH allowlist leaves out.
# Probes on the SSH port were refused and logged as blocked_source every time;
# every SSH client this run starts is allowlisted, so none may appear.
assert_no_blocked_probes() {
  local logs
  logs="$(k logs "deploy/$GW_RELEASE" 2>&1)"
  ! grep -q 'blocked_source' <<<"$logs" \
    || die "the Gateway refused connections from outside its allowlist; the probes still reach the SSH port:\n$(grep 'blocked_source' <<<"$logs" | tail -5)"
  ok "no connection hit the SSH allowlist: the probes use the readiness port"
}

report() {
  cat <<EOF

========================================================
  KIND + HELM INSTALL ACCEPTANCE PASSED
========================================================
  Cluster     : kind $CLUSTER ($KIND_NODE_IMAGE), NetworkPolicy enforced
  Charts      : $CP_RELEASE, $GW_RELEASE, $AGENT_RELEASE, $DASHBOARD_RELEASE
  Images      : $CP_IMAGE, $GATEWAY_IMAGE, $AGENT_IMAGE, $DASHBOARD_IMAGE
  Store       : SeaweedFS S3 over HTTPS (private CA), object lock compliance
  Sessions    : $SESSIONS_RUN, each through the Gateway NodePort and the Agent to $NODE_NAME,
                each leaving a finalized recording uploaded over HTTPS
  Restart     : Gateway and Agent pods deleted; both loaded their persisted identities
                (the replacement Gateway waited for the data-dir lock: 0 restarts)
  Drain       : the deleted Gateway pod reported unready after ${GW_UNREADY_MS}ms
  Rollout     : Gateway Deployment rolled under Recreate
EOF
}

main() {
  trap cleanup EXIT
  preflight
  create_cluster
  load_images
  make_material
  [[ -n "$IDP" ]] && start_idp
  install_postgres
  install_seaweedfs
  install_controlplane

  claim_first_admin
  provision_admin_service_account
  export_trust_material
  provision_recording_key
  create_grants
  issue_enrollment_credentials

  install_gateway
  start_node_sshd
  install_agent
  install_dashboard
  assert_network_policy_enforced
  anchor_and_await_healthy_node

  run_session "first install"
  assert_recordings

  restart_both_pods
  run_session "after deleting both pods"
  assert_recordings

  rollout_gateway
  run_session "after a Gateway rollout"
  assert_recordings
  assert_no_blocked_probes

  report
}
main "$@"
