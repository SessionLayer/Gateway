#!/usr/bin/env bash
#
# Cross-repo, so NOT part of `cargo nextest` - run it (under the build lock on a
# small box) via: flock /tmp/sl-build.lock bash tests/fullstack/run.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GW_REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"

TOPOLOGY="${TOPOLOGY:-core}"
FS_PG_PORT="${FS_PG_PORT:-55432}"
FS_S3_PORT="${FS_S3_PORT:-59000}"
FS_CP_MTLS_PORT="${FS_CP_MTLS_PORT:-19443}"
FS_CP_REST_PORT="${FS_CP_REST_PORT:-18080}"
# The second Control Plane replica (same database) and the load balancer in front of both
# replicas' mTLS ports, for the lock, quarantine and replica legs.
FS_CP_B_MTLS_PORT="${FS_CP_B_MTLS_PORT:-29443}"
FS_CP_B_REST_PORT="${FS_CP_B_REST_PORT:-28080}"
FS_CP_LB_PORT="${FS_CP_LB_PORT:-19444}"
FS_GW_SSH_PORT="${FS_GW_SSH_PORT:-12201}"
# PID-suffixed by default: a FIXED shared workdir (the same class of hazard as the
# /etc/hosts mapping below) means one run's preflight (rm -rf "$WORKDIR") silently
# deletes a peer's still-in-flight logs, and the loser never errors - it just carries on
# with no evidence. An explicit SL_FS_WORKDIR override opts back into a fixed
# path deliberately (e.g. a CI job that only ever runs one at a time and wants a
# predictable artifact-upload path); nothing here relies on a PRIOR run's WORKDIR
# surviving - preflight wipes it unconditionally regardless of whether the path is fixed
# or unique, and KEEP_UP's "surviving state" is the docker volumes/Gateway identity in the
# CP's database, not this directory. preflight() logs the resolved path so it never has
# to be guessed at.
WORKDIR="${SL_FS_WORKDIR:-/tmp/sl-fullstack-$$}"
WAIT_SECS="${WAIT_SECS:-300}"
GW_NAME="${GW_NAME:-gw-fullstack}"
NODE_NAME="${NODE_NAME:-web-01}"
NODE_LOGIN="${NODE_LOGIN:-deploy}"
FS_NODE_PORT="${FS_NODE_PORT:-12222}"
FS_NODE_NETMODE="${FS_NODE_NETMODE:-}"
if [[ -z "$FS_NODE_NETMODE" ]]; then
  [[ "$TOPOLOGY" == all ]] && FS_NODE_NETMODE=bridge || FS_NODE_NETMODE=loopback
fi
DENY_LOGIN="${DENY_LOGIN:-dba}"
# ── TOPOLOGY=agent ───────────────────────────────────────────────────────────
# The Gateway's agent-facing transport, which the Agent dials OUT to. Bound on all
# interfaces (not loopback) so the dial-out reaches the Gateway whichever network
# the node container is on; the Agent verifies the leaf by the Gateway's NAME,
# which is the dNSName SAN the CP stamps into it.
FS_GW_AGENT_PORT="${FS_GW_AGENT_PORT:-12444}"
AGENT_NODE_CONTAINER="sl-fs-agent-node"
FS_AGENT_NODE_PORT="${FS_AGENT_NODE_PORT:-12223}"
AGENT_NODE_IMAGE="sessionlayer-gw-fullstack-agentnode:test"
UNJOINED_NODE="${UNJOINED_NODE:-agent-unjoined}"
# The join and identity-lifecycle legs (W-91). Two more nodes join by OIDC workload token
# and by operator mTLS certificate, each in its own container with its own sshd port; a
# third container runs a clone of the token-joined node's data dir. The agent identity TTL
# is shortened for this topology so renewal happens while the run is in progress.
AGENT_OIDC_NODE="${AGENT_OIDC_NODE:-agent-oidc}"
AGENT_MTLS_NODE="${AGENT_MTLS_NODE:-agent-mtls}"
AGENT_OIDC_CONTAINER="sl-fs-agent-oidc"
AGENT_MTLS_CONTAINER="sl-fs-agent-mtls"
AGENT_CLONE_CONTAINER="sl-fs-agent-clone"
FS_AGENT_OIDC_NODE_PORT="${FS_AGENT_OIDC_NODE_PORT:-12224}"
FS_AGENT_MTLS_NODE_PORT="${FS_AGENT_MTLS_NODE_PORT:-12225}"
FS_AGENT_CLONE_NODE_PORT="${FS_AGENT_CLONE_NODE_PORT:-12226}"
FS_AGENT_IDP_PORT="${FS_AGENT_IDP_PORT:-18998}"
AGENT_IDP_ISSUER="https://idp.fullstack.test"
AGENT_IDP_AUDIENCE="sessionlayer-agents"
AGENT_IDENTITY_TTL="PT90S"
AGENT_CERT_BACKDATE="PT10S"
AGENT_OPERATOR_CA_PEM=""
AGENT_RENEWED_GENERATION=""
AGENT_RESTART_GENERATION=""
GW_MAX_DECISION_TTL_SECS="${GW_MAX_DECISION_TTL_SECS:-8}"
DECRYPT_BIN="${DECRYPT_BIN:-$GW_REPO/target/debug/examples/decrypt_recording}"
CLIENT_IDENTITY="${CLIENT_IDENTITY:-fullstack-user}"
MARKER="FULLSTACK_OK_$$"
KEEP_UP="${KEEP_UP:-}"
DRAIN_SESSION_ENDED=""
DRAIN_PROCESS_EXITED=""
KEYVAULT_HOSTNAME="${KEYVAULT_HOSTNAME:-sl.vault.azure.net}"
# /etc/hosts is host-level state shared by every run on the box, so "did I
# add it" (a single process-local boolean) is not enough to decide "may I remove it" -
# run A adding it and run B correctly declining to re-add it does not mean B is done with
# it when A finishes first. Reference-counted instead: each run registers a marker file
# named after its own PID under KEYVAULT_HOSTS_REFS_DIR while it depends on the mapping,
# and the mapping is removed only when that directory is empty. KEYVAULT_HOSTS_LOCK makes
# "check/add/register" and "deregister/check/remove" atomic across concurrent processes.
KEYVAULT_HOSTS_LOCK="/tmp/sl-fullstack-keyvault-hosts.lock"
KEYVAULT_HOSTS_REFS_DIR="/tmp/sl-fullstack-keyvault-hosts.refs"
KEYVAULT_FAULT_MODE_ARMED=""
KMS_IMAGE="${KMS_IMAGE:-ghcr.io/sessionlayer/mirror:nsmithuk-local-kms-3-360d7377b6f3@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60}"
KMS_CONTAINER="sl-fs-kms"
# FIXED ports, unlike the Key Vault double's OS-assigned one. The Control Plane's
# endpoint-override is bound at CP boot, and assert_kms_fail_closed stops and restarts
# KMS - which is exactly when docker hands a `0` host port a different number.
# FS_KMS_PORT is the endpoint the Control Plane is given: the request log
# (kms/request_log_proxy.py) in front of local-kms, which listens on FS_KMS_BACKEND_PORT.
FS_KMS_PORT="${FS_KMS_PORT:-14566}"
FS_KMS_BACKEND_PORT="${FS_KMS_BACKEND_PORT:-14567}"
KMS_REGION="${KMS_REGION:-us-east-1}"
KMS_ACCOUNT_ID="${KMS_ACCOUNT_ID:-000000000000}"
# A Vault dev server backs the user-facing CA for the user-certificate leg: the image the
# Control Plane's own Vault ITs pin (Vault 2.2.2). FIXED port, like KMS: the Control Plane's
# sessionlayer.ca.vault.address is bound at boot. Dev mode serves plain HTTP on loopback,
# which the Control Plane accepts only with allow-insecure-endpoint=true (dev/test only).
VAULT_IMAGE="${VAULT_IMAGE:-ghcr.io/sessionlayer/mirror:hashicorp-vault-2.2.2-dfa48c2fa2b0@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6}"
VAULT_CONTAINER="sl-fs-vault"
FS_VAULT_PORT="${FS_VAULT_PORT:-18200}"
VAULT_ADDR="http://127.0.0.1:$FS_VAULT_PORT"
VAULT_ROOT_TOKEN=""
VAULT_CP_TOKEN_FILE=""
# Vault writes a userpass login's key id as userpass-<name>. The capture is the identity,
# and the pattern anchors the identity's own shape, not just the auth mount's prefix.
VAULT_KEY_ID_PATTERN='^userpass-([a-z][a-z0-9-]*)$'
VAULT_USER_MOUNT="ssh-users"
VAULT_UNTRUSTED_MOUNT="ssh-untrusted"
VAULT_USER_TOKEN=""
KMS_ENDPOINT="http://127.0.0.1:${FS_KMS_PORT}"
KMS_ACCESS_KEY_ID="${KMS_ACCESS_KEY_ID:-test}"
KMS_SECRET_ACCESS_KEY="${KMS_SECRET_ACCESS_KEY:-test}"
KMS_BASELINE_GETPUBKEY=0
KMS_PUBKEYS_BEFORE_ADOPTION=0
KMS_REQUEST_LOG=""
KMS_PROXY_PID=""
# preflight does `rm -rf "$WORKDIR"`, so a run pointed at a fixed WORKDIR via
# SL_FS_WORKDIR can delete a prior run's logs before anyone reads them. The
# timestamp+PID suffix makes the evidence path unique per run regardless of how
# SL_FS_EVIDENCE_DIR is overridden, so two runs can never collide.
EVIDENCE_DIR="${SL_FS_EVIDENCE_DIR:-/tmp/sl-fullstack-evidence}/$(date -u +%Y%m%dT%H%M%SZ)-$$"

# The Control Plane's default WORM bucket and credentials (sessionlayer.recording.worm.*),
# which seaweedfs/s3.json grants.
S3_ENDPOINT="http://127.0.0.1:${FS_S3_PORT}"
WORM_BUCKET="sessionlayer-recordings"
S3_ACCESS_KEY="sessionlayer"
S3_SECRET_KEY="sessionlayer-dev-secret"

# 127.0.0.1 rather than `localhost`: the Basic escape hatch is CIDR-gated on the peer
# address, so a `localhost` that resolved to ::1 would be judged against a rule the
# operator did not think they were writing.
CP_REST="http://127.0.0.1:${FS_CP_REST_PORT}"
CP_REST_B="http://127.0.0.1:${FS_CP_B_REST_PORT}"
CP_B_PID=""
HA_LOCK_TEARDOWN_SECS=""
HA_QUARANTINE_TEARDOWN_SECS=""
HA_KILL_NEW_SESSION_SECS=""
HA_KILL_LOCK_TEARDOWN_SECS=""
# The IdP-groups leg's OpenID Provider double (idp/oidc_double.py) and what the Control
# Plane is told about it.
FS_IDP_PORT="${FS_IDP_PORT:-19555}"
IDP_ISSUER="http://127.0.0.1:${FS_IDP_PORT}"
IDP_CLIENT_ID="sessionlayer-fullstack"
IDP_CLIENT_SECRET=""
IDP_DOMAIN="fullstack.test"
# The break-glass operator: an identity no rule grants anything, with break-glass
# credentials only.
BG_IDENTITY="breakglass@$IDP_DOMAIN"
# The lock feed's periodic resync while the groups leg runs, and the slack on top of it for
# a teardown: a snapshot going stale is no event of its own, so the next resync is what
# carries it to the Gateway.
GROUPS_RESYNC_SECS=5
GROUPS_TEARDOWN_MARGIN_SECS=10
# Arguments the groups leg adds to the Control Plane; empty before and after it.
CP_EXTRA_FLAGS=()
GROUPS_CP_LOG=""
GROUPS_RULE_IDS=()
GROUPS_LOCK_IDS=()
GROUPS_LOCK_ID=""
# Client containers that hold a session open, removed by name on any exit.
CLIENT_CONTAINERS=()
GROUPS_DEVICE_ALLOW_SECS=""
GROUPS_LOCK_TEARDOWN_SECS=""
GROUPS_UNKNOWN_TEARDOWN_SECS=""
GROUPS_STALE_TEARDOWN_SECS=""
ADMIN_ID="e2e-admin"
ADMIN_SECRET=""
ADMIN_TOKEN=""
BOOTSTRAP_USER="${BOOTSTRAP_USER:-fs-install-operator}"
BOOTSTRAP_PASSWORD=""
BOOTSTRAP_PASSWORD_HASH=""

NODE_IMAGE="sessionlayer-gw-fullstack-node:test"
CLIENT_IMAGE="sessionlayer-gw-fullstack-client:test"
# OpenSSH's software FIDO2 authenticator, built into the client image: a real ecdsa-sk or
# ed25519-sk key whose assertions carry exactly the flags it was enrolled with.
SK_PROVIDER="/usr/local/lib/sk-dummy.so"
NODE_CONTAINER="sl-fs-node"

COMPOSE=(docker compose -f "$SCRIPT_DIR/infra-compose.yml")
export FS_PG_PORT FS_S3_PORT   # consumed by infra-compose.yml

log()  { printf '\033[36m[fs-e2e]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[fs-e2e] OK:\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[fs-e2e] FAIL:\033[0m %s\n' "$*" >&2; exit 1; }

PATH_ORIGINAL="$PATH"

# A failed run is exactly the outcome whose logs matter most, and exactly the one most
# likely to be produced on a shared box where a second run's preflight (rm -rf
# "$WORKDIR") can delete this run's WORKDIR before anyone reads it - a run that dies
# here left no way to recover what it had already proven. Copy the durable evidence out
# unconditionally, before anything else in cleanup, so it survives regardless of rc,
# KEEP_UP, or a concurrent run.
preserve_evidence() {
  local rc="$1"
  mkdir -p "$EVIDENCE_DIR" 2>/dev/null || return 0
  cp -p "$WORKDIR"/cp.log "$WORKDIR"/gateway.log "$EVIDENCE_DIR/" 2>/dev/null || true
  cp -p "$WORKDIR"/keyvault/requests.log "$WORKDIR"/keyvault/double.log "$EVIDENCE_DIR/" 2>/dev/null || true
  cp -p "$WORKDIR"/kms/kms.env "$WORKDIR"/kms/cp-insecure-endpoint.log "$WORKDIR"/kms/cp-endpoint-override-refused.log "$EVIDENCE_DIR/" 2>/dev/null || true
  cp -p "$WORKDIR"/kms/requests.log "$EVIDENCE_DIR/kms-requests.log" 2>/dev/null || true
  cp -p "$WORKDIR"/cp-groups*.log "$WORKDIR"/groups/idp-*.log "$EVIDENCE_DIR/" 2>/dev/null || true
  # The systemd leg's Gateway logs to the journal, under a unit name unique to this run.
  if [[ -n "${SYSTEMD_INSTALLED:-}" ]]; then
    systemd_journal > "$EVIDENCE_DIR/gateway-systemd.log"
  fi
  # local-kms's own output lives inside the container, so it has to be pulled out before
  # teardown removes it. The explicit PATH is not decoration: a die() inside a rest-only
  # operator step leaves the docker stub on PATH, and this runs before cleanup restores it.
  PATH="$PATH_ORIGINAL" docker logs "$KMS_CONTAINER" > "$EVIDENCE_DIR/local-kms.log" 2>&1 || true
  PATH="$PATH_ORIGINAL" docker logs "$VAULT_CONTAINER" > "$EVIDENCE_DIR/vault.log" 2>&1 || true
  echo "$rc" > "$EVIDENCE_DIR/exit-code.txt"
  log "evidence preserved (rc=$rc): $EVIDENCE_DIR"
}

PIDS=()
cleanup() {
  local rc=$?
  preserve_evidence "$rc"
  # Unconditional, even under KEEP_UP: a die() partway through
  # assert_keyvault_wrong_key_rejected must not leave the double signing with the wrong
  # key for whoever inspects or reuses it next. Best-effort - the double may already be
  # gone (e.g. assert_keyvault_fail_closed stopped it first in the same run).
  if [[ -n "$KEYVAULT_FAULT_MODE_ARMED" && -n "${KEYVAULT_URL:-}" ]]; then
    curl -sk "$KEYVAULT_URL/_test/fault-mode?mode=none" >/dev/null 2>&1 || true
  fi
  PATH="$PATH_ORIGINAL"   # teardown needs docker; the operator-flow shims must never block it
  # Also unconditional: a lock the groups leg left behind would refuse sessions to whoever
  # inspects or reuses this stack next.
  local lock_id
  for lock_id in "${GROUPS_LOCK_IDS[@]:-}"; do
    [[ -n "$lock_id" ]] && api DELETE "/v1/locks/$lock_id" >/dev/null 2>&1 || true
  done
  if [[ ${#CLIENT_CONTAINERS[@]} -gt 0 ]]; then
    docker rm -f "${CLIENT_CONTAINERS[@]}" >/dev/null 2>&1 || true
  fi
  if [[ -n "$KEEP_UP" ]]; then
    log "KEEP_UP set - leaving CP/Gateway/infra/node up for inspection (rc=$rc)"
    return
  fi
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  teardown_systemd_gateway
  docker rm -f "$NODE_CONTAINER" "$AGENT_NODE_CONTAINER" "$KMS_CONTAINER" "$VAULT_CONTAINER" \
    "$AGENT_OIDC_CONTAINER" "$AGENT_MTLS_CONTAINER" "$AGENT_CLONE_CONTAINER" >/dev/null 2>&1 || true
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  release_keyvault_hostname
}
trap cleanup EXIT

# ── the no-database guard ────────────────────────────────────────────────────
# The claim under test is that an operator can complete a first install holding an API
# credential and nothing else, so every operator step runs with the database made
# unreachable. Shadowing the host `psql` binary is not enough on its own: this harness
# reaches Postgres as `docker compose exec postgres psql`, which resolves `psql` INSIDE
# the container and sails straight past a host-PATH stub. So the phases that are pure
# REST shadow `docker` as well, and `db_fixture` - a shell function, which bypasses PATH
# entirely - refuses to run at all while any operator phase is open.
SHIM_NO_DB=""
SHIM_NO_DOCKER=""
OPERATOR_PHASE=""

install_operator_shims() {
  SHIM_NO_DB="$WORKDIR/shim-no-db"
  SHIM_NO_DOCKER="$WORKDIR/shim-no-docker"
  mkdir -p "$SHIM_NO_DB" "$SHIM_NO_DOCKER"
  local tool
  for tool in psql pg_dump pg_restore pg_isready; do shim_stub "$SHIM_NO_DB/$tool"; done
  for tool in docker docker-compose; do shim_stub "$SHIM_NO_DOCKER/$tool"; done
  PATH="$SHIM_NO_DB:$PATH"
}

shim_stub() {
  printf '#!/bin/sh\necho "FAIL: $(basename "$0") was invoked inside the first-install operator flow" >&2\nexit 97\n' > "$1"
  chmod +x "$1"
}

operator_step() {
  PATH="${PATH#"$SHIM_NO_DOCKER":}"
  OPERATOR_PHASE="$1"
  if [[ "${2:-}" == rest-only ]]; then PATH="$SHIM_NO_DOCKER:$PATH"; fi
  log "operator step - no database credential available: $1"
}

operator_flow_end() {
  PATH="${PATH#"$SHIM_NO_DOCKER":}"
  OPERATOR_PHASE=""
  ok "the first install completed end to end with no database credential used at any point"
}

db_fixture() {
  [[ -z "$OPERATOR_PHASE" ]] \
    || die "the harness reached for the database during the operator step '$OPERATOR_PHASE' - the first install is not API-only"
  "${COMPOSE[@]}" exec -T postgres psql -U sessionlayer -d sessionlayer -v ON_ERROR_STOP=1 "$@"
}

API_AUTH=()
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

# Cold-start provisioning (the CA rows, the operator-settings singleton) can still be
# running when /v1/healthz goes green, so the readiness gate is the API serving what the
# install actually needs rather than a row count.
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

# Request bodies are built by python3, never by splicing shell values into a JSON string:
# a fingerprint, an OpenSSH key line and a base64 SPKI all carry characters that would
# break a hand-built body. A `%` prefix marks a value that is raw JSON - a number, a
# list, a boolean - rather than a string.
json() {
  python3 - "$@" <<'PY'
import json, sys
args = sys.argv[1:]
print(json.dumps({k: (json.loads(v[1:]) if v.startswith('%') else v)
                  for k, v in zip(args[::2], args[1::2])}))
PY
}

json_list() { python3 -c 'import json,sys;print(json.dumps(sys.argv[1:]))' "$@"; }

# A session id comes from the Gateway and is a random v4 UUID, so the id-keyset cursor
# the sessions API pages by is stable but NOT chronological - "the last item" is an
# arbitrary session. Order by when the session started instead.
latest_session_id() {
  api_ok GET "/v1/sessions?identity=$CLIENT_IDENTITY" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items") or []
print(max(items, key=lambda s: s["startedAt"])["id"] if items else "")'
}

session_ids() {
  api_ok GET "/v1/sessions?identity=$CLIENT_IDENTITY" \
    | python3 -c 'import json,sys;print(" ".join(s["id"] for s in json.load(sys.stdin).get("items") or []))'
}

json_get() {
  printf %s "$1" | python3 -c '
import json, sys
v = json.load(sys.stdin).get(sys.argv[1])
sys.stdout.write("" if v is None else (v if isinstance(v, str) else json.dumps(v)))' "$2"
}

# ── preflight: inputs + toolchain (wipes WORKDIR, installs the PATH shims) ───
preflight() {
  command -v docker  >/dev/null || die "docker is required"
  command -v openssl >/dev/null || die "openssl is required"
  command -v ssh-keygen >/dev/null || die "ssh-keygen is required"
  command -v curl    >/dev/null || die "curl is required (the whole operator flow is REST)"
  command -v python3 >/dev/null || die "python3 is required (JSON request bodies + responses)"
  command -v java    >/dev/null || die "java is required (the CP jar, and the escape-hatch hash)"
  command -v keytool >/dev/null || die "keytool is required (the Key Vault double's TLS keystore + CP truststore)"
  [[ -n "${CP_JAR:-}" ]] || die "CP_JAR must point at the real controlplane boot jar"
  [[ -f "$CP_JAR" ]]     || die "CP_JAR does not exist: $CP_JAR"
  case "$TOPOLOGY" in
    core|all) : ;;
    agent)
      [[ -n "${AGENT_BIN:-}" ]] || die "TOPOLOGY=agent needs AGENT_BIN pointing at the real sessionlayer-agent binary"
      [[ -x "$AGENT_BIN" ]]     || die "AGENT_BIN is not executable: $AGENT_BIN" ;;
    *) die "unknown TOPOLOGY '$TOPOLOGY' (core|agent|all)" ;;
  esac
  rm -rf "$WORKDIR"; mkdir -p "$WORKDIR"
  install_operator_shims
  ok "preflight: CP_JAR=$CP_JAR TOPOLOGY=$TOPOLOGY workdir=$WORKDIR (psql shadowed for the whole run)"
}

build_artifacts() {
  if [[ -z "${GATEWAY_BIN:-}" ]]; then
    log "building the Gateway binary (cargo build -p gateway)"
    ( cd "$GW_REPO" && CARGO_INCREMENTAL=0 cargo build -p gateway >/dev/null 2>&1 ) \
      || die "gateway build failed (run 'cargo build -p gateway' to see why)"
    GATEWAY_BIN="$GW_REPO/target/debug/sessionlayer-gateway"
  fi
  [[ -x "$GATEWAY_BIN" ]] || die "GATEWAY_BIN not executable: $GATEWAY_BIN"

  if [[ ! -x "$DECRYPT_BIN" ]]; then
    log "building the recording decrypt-prover (cargo build -p gateway-core --example decrypt_recording)"
    ( cd "$GW_REPO" && CARGO_INCREMENTAL=0 cargo build -p gateway-core --example decrypt_recording >/dev/null 2>&1 ) \
      || die "decrypt_recording example build failed (run 'cargo build -p gateway-core --example decrypt_recording')"
  fi
  [[ -x "$DECRYPT_BIN" ]] || die "DECRYPT_BIN not executable: $DECRYPT_BIN"

  build_image_once "$NODE_IMAGE"   "$GW_REPO/tests/fixtures/sshd"       "node"
  build_image_once "$CLIENT_IMAGE" "$GW_REPO/tests/fixtures/ssh-client" "ssh-client"
  ok "gateway=$GATEWAY_BIN; node+client images ready"
}

build_image_once() {
  if [[ -z "${FS_FORCE_BUILD:-}" ]] && docker image inspect "$1" >/dev/null 2>&1; then
    log "reusing existing $3 image ($1); set FS_FORCE_BUILD=1 to rebuild"
    return
  fi
  log "building the $3 fixture image ($1)"
  docker build -q -t "$1" "$2" >/dev/null || die "$3 image build failed"
}

start_infra() {
  log "starting infra (Postgres :$FS_PG_PORT + SeaweedFS S3 :$FS_S3_PORT)"
  "${COMPOSE[@]}" up -d --wait || die "infra failed to become healthy"
  ok "infra healthy"
}

# Served from KEYVAULT_HOSTNAME so a real vault's WWW-Authenticate challenge can be
# satisfied (see ensure_keyvault_hostname) - the CN/SAN must name that same host, or
# the CP's own hostname verification refuses the connection before the challenge is
# ever reached.
#
# A standalone HTTPS double of the Azure Key Vault key/crypto surface, plus a
# truststore the CP jar can use to validate it. Copy (never replace) the JDK's own
# cacerts: handing the CP a truststore holding ONLY our double's cert would silently
# strip every other trust anchor the process needs.
build_keyvault_trust_material() {
  local D="$1" java_home cacerts
  keytool -genkeypair -alias keyvault-double -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
      -keystore "$D/keyvault-double.p12" -storetype PKCS12 -storepass "$KV_STOREPASS" -keypass "$KV_STOREPASS" \
      -dname "CN=$KEYVAULT_HOSTNAME" -ext "san=dns:$KEYVAULT_HOSTNAME,ip:127.0.0.1" -validity 3650 \
      >/dev/null 2>&1 || die "keytool could not generate the Key Vault double's TLS keystore"
  keytool -exportcert -alias keyvault-double -keystore "$D/keyvault-double.p12" -storetype PKCS12 \
      -storepass "$KV_STOREPASS" -rfc -file "$D/keyvault-double.pem" \
      >/dev/null 2>&1 || die "keytool could not export the Key Vault double's certificate"

  java_home="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home *= *//p' | head -1)"
  cacerts="$java_home/lib/security/cacerts"
  [[ -f "$cacerts" ]] || die "could not locate the JDK cacerts truststore under $java_home"
  cp "$cacerts" "$D/keyvault-truststore"
  chmod u+w "$D/keyvault-truststore"
  keytool -importcert -noprompt -trustcacerts -alias keyvault-double -keystore "$D/keyvault-truststore" \
      -storepass changeit -file "$D/keyvault-double.pem" \
      >/dev/null 2>&1 || die "keytool could not import the Key Vault double's cert into the CP truststore"
}

# The real Key Vault SDK challenge policy only attaches a bearer token when the request
# host is the challenge's `resource` host or a subdomain of it (see keyvault/README.md)
# - an IP literal can be neither, so the double MUST be served from a real hostname.
# Idempotent (a developer machine, or this box, may already carry the mapping) and
# guarded: a failure to add it means this leg cannot run at all, so it dies loudly
# naming exactly why, rather than silently falling back to an IP.
#
# Concurrency-safe: add + register-as-a-user happen inside one flock'd critical section,
# so a second run either observes the mapping already correctly in place (and just adds
# its own ref) or genuinely races nobody. The subshell can't call die() itself - `exit N`
# there only ends the subshell under `set -e`, not the script - so it signals failure via
# exit code and the outer function calls die() after inspecting it.
ensure_keyvault_hostname() {
  mkdir -p "$KEYVAULT_HOSTS_REFS_DIR"
  local rc=0
  (
    flock -x 9
    resolved="$(getent hosts "$KEYVAULT_HOSTNAME" 2>/dev/null | awk '{print $1; exit}')"
    if [[ -n "$resolved" && "$resolved" != "127.0.0.1" ]]; then
      exit 2
    fi
    if [[ -z "$resolved" ]]; then
      printf '127.0.0.1 %s\n' "$KEYVAULT_HOSTNAME" | sudo -n tee -a /etc/hosts >/dev/null 2>&1 || exit 3
    fi
    : > "$KEYVAULT_HOSTS_REFS_DIR/$$"
  ) 9>"$KEYVAULT_HOSTS_LOCK" || rc=$?
  case "$rc" in
    0) ;;
    2) die "$KEYVAULT_HOSTNAME already resolves to something other than 127.0.0.1 - refusing to shadow an existing, unrelated hosts/DNS entry for this name" ;;
    3) die "could not add '127.0.0.1 $KEYVAULT_HOSTNAME' to /etc/hosts (needs passwordless sudo) - the Key Vault double must be served from a hostname a real vault's WWW-Authenticate challenge resource can be a parent of, which no IP literal can ever be" ;;
    *) die "ensure_keyvault_hostname: unexpected internal failure (exit $rc)" ;;
  esac
  ok "hosts: $KEYVAULT_HOSTNAME resolves to 127.0.0.1 (this run registered as a user of the mapping)"
}

release_keyvault_hostname() {
  (
    flock -x 9
    rm -f "$KEYVAULT_HOSTS_REFS_DIR/$$"
    if [[ -z "$(ls -A "$KEYVAULT_HOSTS_REFS_DIR" 2>/dev/null)" ]]; then
      sudo -n sed -i "\#^127\.0\.0\.1 ${KEYVAULT_HOSTNAME//./\\.}\$#d" /etc/hosts 2>/dev/null || true
    fi
  ) 9>"$KEYVAULT_HOSTS_LOCK" 2>/dev/null || true
}

# Start the double BEFORE the CP, so the CP's azure.vault-uri and the
# truststore that must trust it are both ready at CP boot. These CP properties are
# passed unconditionally, while the active session CA is still 'local' (see start_cp) -
# proving that merely configuring Key Vault changes nothing until a CA is rotated onto
# it (adopt_session_ca_onto_keyvault, run later).
start_keyvault_double() {
  log "starting the Key Vault double (standalone HTTPS double of the Azure Key Vault key/crypto REST surface)"
  ensure_keyvault_hostname
  local D="$WORKDIR/keyvault"
  mkdir -p "$D"
  KV_STOREPASS="$(openssl rand -hex 16)"
  build_keyvault_trust_material "$D"

  java "$SCRIPT_DIR/keyvault/KeyVaultDouble.java" \
      --keystore "$D/keyvault-double.p12" --storepass "$KV_STOREPASS" --hostname "$KEYVAULT_HOSTNAME" \
      --key-name session-ca --request-log "$D/requests.log" \
      > "$D/double.log" 2>&1 &
  KV_PID=$!; PIDS+=("$KV_PID")

  local deadline=$((SECONDS + 60))
  until KEYVAULT_URL="$(sed -n 's/^KEYVAULT_URL=//p' "$D/double.log" | head -1)"; [[ -n "$KEYVAULT_URL" ]]; do
    kill -0 "$KV_PID" 2>/dev/null || { cat "$D/double.log" >&2; die "the Key Vault double exited during startup"; }
    [[ $SECONDS -lt $deadline ]] || { cat "$D/double.log" >&2; die "the Key Vault double never printed KEYVAULT_URL"; }
    sleep 1
  done
  KEY_ID="$(sed -n 's/^KEY_ID=//p' "$D/double.log" | head -1)"
  MSI_ENDPOINT="$(sed -n 's/^MSI_ENDPOINT=//p' "$D/double.log" | head -1)"
  PUBKEY_SPKI_B64="$(sed -n 's/^PUBKEY_SPKI_B64=//p' "$D/double.log" | head -1)"
  [[ -n "$KEY_ID" && -n "$MSI_ENDPOINT" && -n "$PUBKEY_SPKI_B64" ]] \
    || die "the Key Vault double did not print KEY_ID/MSI_ENDPOINT/PUBKEY_SPKI_B64"
  KEYVAULT_REQUEST_LOG="$D/requests.log"
  KEYVAULT_TRUSTSTORE="$D/keyvault-truststore"

  local ready_deadline=$((SECONDS + 15))
  until curl -sk -o /dev/null "$KEY_ID" && curl -s -o /dev/null "$MSI_ENDPOINT"; do
    [[ $SECONDS -lt $ready_deadline ]] || die "the Key Vault double never became reachable at $KEYVAULT_URL / $MSI_ENDPOINT"
    sleep 1
  done
  # The two readiness probes just above are the ONLY expected lines until rotation -
  # assert_keyvault_untouched_before_rotation asserts nothing more accumulates before then.
  KEYVAULT_BASELINE_LINES="$(wc -l < "$KEYVAULT_REQUEST_LOG")"
  ok "Key Vault double up: $KEYVAULT_URL (key=$KEY_ID); managed-identity endpoint: $MSI_ENDPOINT"
}

# The AWS KMS leg runs against local-kms (nsmithuk/local-kms): real P-256 key generation
# and real ECDSA_SHA_256 DIGEST signing over the real AWS JSON protocol, so the Control
# Plane's genuine SDK path is exercised. local-kms does not authenticate requests, so the
# harness drives it with plain JSON calls; the Control Plane still signs each of its own
# with SigV4, as the SDK always does.
#
# Every call - the Control Plane's and the harness's - goes through kms/request_log_proxy.py
# on FS_KMS_PORT, which logs one `<target> => <status>` line per request to
# $KMS_REQUEST_LOG. That file is the counter every assertion in this leg is judged against;
# local-kms's own output cannot be, because it logs nothing for a successful GetPublicKey.
start_kms() {
  log "starting local-kms on 127.0.0.1:$FS_KMS_PORT (real P-256 key generation, real ECDSA signing, real AWS protocol)"
  mkdir -p "$WORKDIR/kms"
  KMS_REQUEST_LOG="$WORKDIR/kms/requests.log"
  : > "$KMS_REQUEST_LOG"
  kms_run_container
  kms_proxy_start
  kms_wait_ready
  kms_create_key
  # Reading the baseline through kms_await_count also proves the counter mechanism itself
  # on every run: the harness has just made a GetPublicKey call, so if the request log ever
  # stops recording it, this dies here naming that, rather than every later assertion
  # silently counting zero forever.
  KMS_BASELINE_GETPUBKEY="$(kms_await_count kms_get_public_key_count 1)" \
    || die "the KMS request log did not record the harness's own GetPublicKey - it is not a usable call counter, so this leg cannot prove what signed anything"
  ok "local-kms up with a P-256 SIGN_VERIFY CA key ($KMS_BASELINE_GETPUBKEY GetPublicKey baseline, all the harness's own)"
}

# A fresh container has an empty key store. Given a seed file, local-kms imports the keys
# in it at startup - which is how assert_kms_wrong_key_rejected puts different key material
# behind a key id that already exists.
kms_run_container() {
  local seed=()
  [[ -n "${1:-}" ]] && seed=(-v "$1:/init/seed.yaml:ro")
  docker rm -f "$KMS_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$KMS_CONTAINER" -p "127.0.0.1:${FS_KMS_BACKEND_PORT}:8080" \
    -e KMS_REGION="$KMS_REGION" -e KMS_ACCOUNT_ID="$KMS_ACCOUNT_ID" "${seed[@]}" \
    "$KMS_IMAGE" >/dev/null \
    || die "could not start the local-kms container ($KMS_IMAGE) on 127.0.0.1:$FS_KMS_BACKEND_PORT"
}

kms_proxy_start() {
  python3 "$SCRIPT_DIR/kms/request_log_proxy.py" "$FS_KMS_PORT" "$FS_KMS_BACKEND_PORT" "$KMS_REQUEST_LOG" \
    >> "$WORKDIR/kms/proxy.log" 2>&1 &
  KMS_PROXY_PID=$!; PIDS+=("$KMS_PROXY_PID")
}

# KMS down means the Control Plane's endpoint refuses connections outright, so the SDK gets
# a connection refused rather than a slow timeout: the request log in front goes down with
# the container. Its file stays, so every count keeps reading true while KMS is down.
kms_stop() {
  if [[ -n "$KMS_PROXY_PID" ]]; then
    kill "$KMS_PROXY_PID" 2>/dev/null || true
    wait "$KMS_PROXY_PID" 2>/dev/null || true
    KMS_PROXY_PID=""
  fi
  docker stop "$KMS_CONTAINER" >/dev/null || die "could not stop the local-kms container"
}

# Bring KMS back after a deliberate stop. `docker start` cannot revive a container that has
# been removed, and one stopped on purpose is a prime candidate for a prune, so a fresh
# container is the fallback - one that has lost every key the old one held. Callers create
# a fresh key either way.
kms_restart() {
  docker start "$KMS_CONTAINER" >/dev/null 2>&1 \
    || { log "the stopped KMS container no longer exists - re-creating it"; kms_run_container; }
  [[ -n "$KMS_PROXY_PID" ]] || kms_proxy_start
  kms_wait_ready
}

# One KMS API call through the request log. Prints the response body; fails on non-200.
kms_call() {
  local out code
  out="$(curl -s -w $'\n%{http_code}' -X POST "$KMS_ENDPOINT/" \
    -H "X-Amz-Target: TrentService.$1" -H 'Content-Type: application/x-amz-json-1.1' -d "$2")" || return 1
  code="$(printf %s "$out" | tail -1)"
  printf %s "$out" | sed '$d'
  [[ "$code" == 200 ]]
}

# Readiness is a real KMS call answered through the request log, never a sleep: it needs
# both the proxy listening and local-kms serving behind it.
kms_wait_ready() {
  local deadline=$((SECONDS + WAIT_SECS))
  until kms_call ListKeys '{}' >/dev/null 2>&1; do
    docker ps -q --filter "name=$KMS_CONTAINER" | grep -q . \
      || { docker logs "$KMS_CONTAINER" 2>&1 | tail -40 >&2; die "the local-kms container exited during startup"; }
    [[ -z "$KMS_PROXY_PID" ]] || kill -0 "$KMS_PROXY_PID" 2>/dev/null \
      || { tail -40 "$WORKDIR/kms/proxy.log" >&2; die "the KMS request log proxy exited during startup"; }
    [[ $SECONDS -lt $deadline ]] \
      || { docker logs "$KMS_CONTAINER" 2>&1 | tail -40 >&2; die "local-kms never answered ListKeys on $KMS_ENDPOINT"; }
    sleep 1
  done
}

kms_create_key() {
  local created
  created="$(kms_call CreateKey '{"KeySpec":"ECC_NIST_P256","KeyUsage":"SIGN_VERIFY"}' 2>&1)" \
    || die "kms CreateKey failed: $created"
  KMS_KEY_ARN="$(printf %s "$created" | python3 -c 'import json,sys;print(json.load(sys.stdin)["KeyMetadata"]["Arn"])')" \
    || die "could not read a key ARN out of the CreateKey response: $created"
  kms_read_public_key
}

# Reads KMS_KEY_ARN's public half as KMS reports it, and records the pair. Recorded from
# here rather than from the caller so that EVERY key this run adopts is kept: a run that
# recovers from a KMS outage adopts a second one, and which ARN each session was signed
# under is the whole point of keeping this - the same scraping discipline the Key Vault
# double's KEY=value banner gets.
kms_read_public_key() {
  local public
  public="$(kms_call GetPublicKey "$(json KeyId "$KMS_KEY_ARN")" 2>&1)" \
    || die "kms GetPublicKey failed: $public"
  KMS_PUBKEY_SPKI_B64="$(printf %s "$public" | python3 -c 'import json,sys;print(json.load(sys.stdin)["PublicKey"])')" \
    || die "could not read a public key out of the GetPublicKey response: $public"
  [[ "$KMS_KEY_ARN" == "arn:aws:kms:$KMS_REGION:$KMS_ACCOUNT_ID:key/"* ]] \
    || die "the key's ARN is outside the region/account the Control Plane is anchored to: $KMS_KEY_ARN"
  printf 'KMS_ENDPOINT=%s\nKMS_KEY_ARN=%s\nKMS_PUBKEY_SPKI_B64=%s\n' \
    "$KMS_ENDPOINT" "$KMS_KEY_ARN" "$KMS_PUBKEY_SPKI_B64" >> "$WORKDIR/kms/kms.env"
  log "KMS_ENDPOINT=$KMS_ENDPOINT"
  log "KMS_KEY_ARN=$KMS_KEY_ARN"
  log "KMS_PUBKEY_SPKI_B64=$KMS_PUBKEY_SPKI_B64"
}

kms_restart_with_fresh_key() {
  kms_restart
  kms_create_key
}

# The `=> 200` is not decoration: a refused Sign (a wrong-length digest earns a
# ValidationException) is logged with the same target and a 4xx, and counting it would
# read as a signature that never happened.
kms_request_log() { cat "$KMS_REQUEST_LOG" 2>/dev/null; }
kms_sign_count()           { kms_request_log | grep -cE ' TrentService\.Sign => 200$' || true; }
kms_get_public_key_count() { kms_request_log | grep -cE ' TrentService\.GetPublicKey => 200$' || true; }

# The request log is written before each response is relayed, so a call that has returned
# is already counted. The poll stays as a bound rather than a single read regardless: a
# false negative here would be indistinguishable from the Control Plane never having
# reached KMS at all, which is exactly the finding this leg exists to make trustworthy.
kms_await_count() {
  local deadline=$((SECONDS + 20)) n
  while :; do
    n="$("$1")"
    [[ "${n:-0}" -ge "$2" ]] && { printf %s "$n"; return 0; }
    [[ $SECONDS -lt $deadline ]] || { printf %s "$n"; return 1; }
    sleep 1
  done
}

# An endpoint-override redirects every KMS call the Control Plane makes - including the read
# that establishes the CA's pinned public key, which is why the pinning verification cannot
# bound a redirect it was itself bootstrapped through, and including the credentials SigV4
# signs each request with. So it is a trust-root decision, not a local convenience, and it
# is gated twice: setting one at all needs allow-endpoint-override, and a plaintext one
# needs allow-insecure-endpoint on top of that.
#
# Both gates are exercised, in the order the Control Plane evaluates them, because they fail
# for different reasons and one passing says nothing about the other: omitting both must be
# refused for the override itself, and permitting the override with a plaintext URL must
# still be refused for the scheme. A single case would leave whichever gate it did not reach
# unproven while looking like full coverage.
#
# Booting the real jar is what makes this a proof: the property binding, the validation and
# the context failure are all the real ones, where a guard exercised only through a test's
# own ApplicationContextRunner passes just as happily when the production wiring is absent.
assert_cp_refuses_insecure_kms_endpoint() {
  # Owned by ControlPlane's AwsKmsProperties, not by anything this repo controls, so both are
  # known to drift: when one moves, re-read that class and update the string rather than the
  # shape of this check. Matched on the property each gate names, never on a URL or an ARN.
  kms_boot_must_fail "no allow-endpoint-override" \
    "sessionlayer.ca.aws.allow-endpoint-override=true (dev/test only)" \
    "cp-endpoint-override-refused.log"
  kms_boot_must_fail "an override permitted but the endpoint plaintext" \
    "must use https unless sessionlayer.ca.aws.allow-insecure-endpoint=true" \
    "cp-insecure-endpoint.log" \
    --sessionlayer.ca.aws.allow-endpoint-override=true
}

kms_boot_must_fail() {
  local what="$1" expect="$2" out="$WORKDIR/kms/$3" rc=0
  shift 3
  log "boot guard: the Control Plane must refuse to start with $what"
  SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK=true \
  SESSIONLAYER_MTLS_SERVER_PORT="$FS_CP_MTLS_PORT" \
  SERVER_PORT="$FS_CP_REST_PORT" \
  SESSIONLAYER_RECORDING_WORM_ENDPOINT="$S3_ENDPOINT" \
  SPRING_R2DBC_URL="r2dbc:postgresql://localhost:${FS_PG_PORT}/sessionlayer" \
  SPRING_R2DBC_USERNAME="sessionlayer" SPRING_R2DBC_PASSWORD="sessionlayer" \
  SPRING_FLYWAY_URL="jdbc:postgresql://localhost:${FS_PG_PORT}/sessionlayer" \
  SPRING_FLYWAY_USER="sessionlayer" SPRING_FLYWAY_PASSWORD="sessionlayer" \
  AWS_ACCESS_KEY_ID="$KMS_ACCESS_KEY_ID" AWS_SECRET_ACCESS_KEY="$KMS_SECRET_ACCESS_KEY" AWS_REGION="$KMS_REGION" \
    timeout "$WAIT_SECS" java -jar "$CP_JAR" \
      --sessionlayer.ca.aws.enabled=true \
      --sessionlayer.ca.aws.region="$KMS_REGION" \
      --sessionlayer.ca.aws.account-id="$KMS_ACCOUNT_ID" \
      --sessionlayer.ca.aws.endpoint-override="$KMS_ENDPOINT" \
      "$@" \
      > "$out" 2>&1 || rc=$?
  [[ $rc -ne 0 ]] \
    || die "the Control Plane started and exited cleanly with $what; see $out"
  # 124 is `timeout` killing a Control Plane that came up anyway - the exact failure this
  # guard exists to prevent. A bare rc!=0 check would read that kill as a refusal and pass,
  # which is the failure shape worth naming rather than simplifying away: a check that
  # cannot tell the outcome it wants from the outcome it fears does not stop passing when
  # the guard breaks, it just stops meaning anything. Do not collapse these two tests.
  [[ $rc -ne 124 ]] \
    || die "the Control Plane neither refused $what nor exited - it was still running when the timeout killed it; see $out"
  grep -q "$expect" "$out" \
    || die "the Control Plane exited (rc=$rc) but not visibly for '$what' - the gate that refused is not the one under test; see $out"
  ok "boot guard: $what failed the application context (rc=$rc)"
}

arm_bootstrap_escape_hatch() {
  local D="$WORKDIR/escape-hatch"
  mkdir -p "$D"
  BOOTSTRAP_PASSWORD="$(openssl rand -hex 24)"
  python3 - "$CP_JAR" "$D" <<'PY'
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
  use_basic_credential
  ok "escape hatch armed for '$BOOTSTRAP_USER' from deployment configuration (127.0.0.1 only)"
}

# The Control Plane's Vault credential is a token whose policy grants exactly what the
# vault backend documents - read on a mount's CA key, roles and issuers, update on its sign
# endpoints - so the run also proves that policy is enough. The Control Plane re-reads the
# token file on every call. The root token stays with the harness, which plays the operator
# (mounts, CA keys, roles, users) and, for the leg itself, the user.
VAULT_CP_POLICY='path "+/config/ca" { capabilities = ["read"] }
path "+/roles/+" { capabilities = ["read"] }
path "+/issuer/+" { capabilities = ["read"] }
path "+/sign/+" { capabilities = ["update"] }
'

start_vault() {
  log "starting a Vault dev server on $VAULT_ADDR to back the user-facing CA"
  local D="$WORKDIR/vault" deadline token
  mkdir -p "$D" && chmod 700 "$D"
  VAULT_ROOT_TOKEN="fs-root-$(openssl rand -hex 16)"
  docker rm -f "$VAULT_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$VAULT_CONTAINER" --cap-add=IPC_LOCK -p "127.0.0.1:${FS_VAULT_PORT}:8200" \
    "$VAULT_IMAGE" server -dev "-dev-root-token-id=$VAULT_ROOT_TOKEN" -dev-listen-address=0.0.0.0:8200 >/dev/null \
    || die "could not start the Vault container ($VAULT_IMAGE) on $VAULT_ADDR"
  deadline=$((SECONDS + 60))
  until curl -sf "$VAULT_ADDR/v1/sys/health" >/dev/null 2>&1; do
    [[ $SECONDS -lt $deadline ]] || die "Vault never became healthy:\n$(docker logs "$VAULT_CONTAINER" 2>&1 | tail -20)"
    sleep 1
  done
  vault_admin POST sys/policies/acl/sessionlayer-control-plane "$(json policy "$VAULT_CP_POLICY")" >/dev/null
  token="$(vault_admin POST auth/token/create \
    "$(json policies "%$(json_list sessionlayer-control-plane)" no_default_policy %true ttl 4h)" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')" \
    || die "could not create the Control Plane's Vault token"
  VAULT_CP_TOKEN_FILE="$D/cp-token"
  ( umask 077; printf '%s\n' "$token" > "$VAULT_CP_TOKEN_FILE" )
  ok "Vault up; the Control Plane holds a token limited to the vault backend's documented policy"
}

# One Vault HTTP API call: vault_call TOKEN METHOD PATH [JSON]. Prints the body; fails on a
# non-2xx status, printing Vault's answer to stderr.
vault_call() {
  local token="$1" method="$2" path="$3" args=() out code
  [[ -n "${4:-}" ]] && args=(--data "$4")
  [[ -n "$token" ]] && args+=(-H "X-Vault-Token: $token")
  out="$(curl -sS -X "$method" "${args[@]}" -w '\n%{http_code}' "$VAULT_ADDR/v1/$path")" || return 1
  code="$(printf %s "$out" | tail -1)"
  out="$(printf %s "$out" | sed '$d')"
  [[ "$code" == 2?? ]] || { echo "Vault: $method $path -> HTTP $code: $out" >&2; return 1; }
  printf %s "$out"
}

vault_admin() { vault_call "$VAULT_ROOT_TOKEN" "$@" || die "Vault refused the operator's $1 $2"; }

# What the operator sets up for users to sign their own keys: an SSH engine with its own EC
# P-256 CA key, and a role that derives the key id from the signing token's display name -
# never from the request (allow_user_key_ids=false) - and lets a user ask only for the node
# login as a principal. HashiCorp Vault holds one key per mount; on a server with issuers
# (OpenBao) the role would also pin issuer_ref to the issuer's id.
vault_user_ca_mount() {
  local mount="$1"
  vault_admin POST "sys/mounts/$mount" '{"type":"ssh"}' >/dev/null
  vault_admin POST "$mount/config/ca" '{"generate_signing_key":true,"key_type":"ec","key_bits":256}' >/dev/null
  vault_admin POST "$mount/roles/users" "$(json key_type ca allow_user_certificates %true \
    allowed_users "$NODE_LOGIN" allow_user_key_ids %false key_id_format '{{token_display_name}}' \
    allowed_extensions permit-pty default_extensions '%{"permit-pty":""}' ttl 10m)" >/dev/null
}

cp_key_service_flags() {
  [[ "$TOPOLOGY" == agent ]] && return 0
  printf '%s\n' \
    "--sessionlayer.ca.vault.enabled=true" \
    "--sessionlayer.ca.vault.address=$VAULT_ADDR" \
    "--sessionlayer.ca.vault.allow-insecure-endpoint=true" \
    "--sessionlayer.ca.vault.auth.method=token" \
    "--sessionlayer.ca.vault.auth.token-file=$VAULT_CP_TOKEN_FILE" \
    "--sessionlayer.ca.vault.user-cert.key-id-pattern=$VAULT_KEY_ID_PATTERN" \
    "--sessionlayer.ca.azure.enabled=true" \
    "--sessionlayer.ca.azure.vault-uri=$KEYVAULT_URL" \
    "--sessionlayer.ca.azure.credential=managed-identity" \
    "--sessionlayer.ca.aws.enabled=true" \
    "--sessionlayer.ca.aws.region=$KMS_REGION" \
    "--sessionlayer.ca.aws.account-id=$KMS_ACCOUNT_ID" \
    "--sessionlayer.ca.aws.endpoint-override=$KMS_ENDPOINT" \
    "--sessionlayer.ca.aws.allow-endpoint-override=true" \
    "--sessionlayer.ca.aws.allow-insecure-endpoint=true"
}

# Starts one Control Plane process against the shared database. Every replica gets the same
# configuration; only the ports and the log differ. The log is appended to, so a restart
# that reuses a log file keeps what the earlier process wrote.
launch_cp() {
  local mtls_port="$1" rest_port="$2" log_file="$3"
  local ca_flags=() jvm_flags=() join_flags=()
  mapfile -t ca_flags < <(cp_key_service_flags)
  mapfile -t join_flags < <(cp_agent_join_flags)
  # The operator CA is a multi-line PEM, so it is one argument of its own rather than a
  # line of the list above.
  [[ -n "$AGENT_OPERATOR_CA_PEM" ]] \
    && join_flags+=("--sessionlayer.agent-join.mtls.operator-ca-pem=$AGENT_OPERATOR_CA_PEM")
  [[ -n "${KEYVAULT_TRUSTSTORE:-}" ]] && jvm_flags=(
    "-Djavax.net.ssl.trustStore=$KEYVAULT_TRUSTSTORE"
    -Djavax.net.ssl.trustStorePassword=changeit
  )
  SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK=true \
  SESSIONLAYER_MTLS_SERVER_PORT="$mtls_port" \
  SERVER_PORT="$rest_port" \
  SESSIONLAYER_RECORDING_WORM_ENDPOINT="$S3_ENDPOINT" \
  SPRING_R2DBC_URL="r2dbc:postgresql://localhost:${FS_PG_PORT}/sessionlayer" \
  SPRING_R2DBC_USERNAME="sessionlayer" SPRING_R2DBC_PASSWORD="sessionlayer" \
  SPRING_FLYWAY_URL="jdbc:postgresql://localhost:${FS_PG_PORT}/sessionlayer" \
  SPRING_FLYWAY_USER="sessionlayer" SPRING_FLYWAY_PASSWORD="sessionlayer" \
  IDENTITY_ENDPOINT="${MSI_ENDPOINT:-}" IDENTITY_HEADER="fs-e2e-keyvault-double" \
  AWS_ACCESS_KEY_ID="${KMS_ACCESS_KEY_ID:-}" AWS_SECRET_ACCESS_KEY="${KMS_SECRET_ACCESS_KEY:-}" AWS_REGION="${KMS_REGION:-}" \
    java \
      "${jvm_flags[@]}" \
      -jar "$CP_JAR" \
      --sessionlayer.rest-security.basic-auth.enabled=true \
      --sessionlayer.rest-security.basic-auth.username="$BOOTSTRAP_USER" \
      --sessionlayer.rest-security.basic-auth.password-hash="$BOOTSTRAP_PASSWORD_HASH" \
      --sessionlayer.rest-security.basic-auth.allowed-cidrs=127.0.0.1/32,::1/128 \
      "${ca_flags[@]}" \
      "${join_flags[@]}" \
      "${CP_EXTRA_FLAGS[@]}" \
      >> "$log_file" 2>&1 &
  LAUNCHED_CP_PID=$!; PIDS+=("$LAUNCHED_CP_PID")
}

# Waits for a Control Plane launched by launch_cp to answer /v1/healthz.
await_cp_healthy() {
  local rest="$1" pid="$2" log_file="$3"
  local deadline=$((SECONDS + WAIT_SECS))
  until curl -sf "$rest/v1/healthz" >/dev/null 2>&1; do
    kill -0 "$pid" 2>/dev/null || { tail -60 "$log_file" >&2; die "CP process exited during startup ($log_file)"; }
    [[ $SECONDS -lt $deadline ]] || { tail -60 "$log_file" >&2; die "CP never became healthy ($log_file)"; }
    sleep 2
  done
}

# The agent topology's Control Plane accepts all three join methods and issues agent
# identities with a 90s TTL (10s backdate), so the renew-ahead loop - which fires at 2/3 of
# the certificate's window - renews every minute or so while the run is in progress. The
# OIDC issuer is the minimal IdP prepare_agent_join_material serves; the operator CA is
# passed by launch_cp. The core topology gets none of this.
cp_agent_join_flags() {
  [[ "$TOPOLOGY" == agent ]] || return 0
  printf '%s\n' \
    "--sessionlayer.agent-join.identity-cert-ttl=$AGENT_IDENTITY_TTL" \
    "--sessionlayer.agent-join.cert-backdate=$AGENT_CERT_BACKDATE" \
    "--sessionlayer.agent-join.oidc.enabled=true" \
    "--sessionlayer.agent-join.oidc.issuer=$AGENT_IDP_ISSUER" \
    "--sessionlayer.agent-join.oidc.jwks-uri=http://127.0.0.1:$FS_AGENT_IDP_PORT/jwks.json" \
    "--sessionlayer.agent-join.oidc.audience=$AGENT_IDP_AUDIENCE" \
    "--sessionlayer.agent-join.oidc.allowed-algs=RS256" \
    "--sessionlayer.agent-join.mtls.enabled=true"
}

start_cp() {
  log "starting the real Control Plane jar (mTLS :$FS_CP_MTLS_PORT, REST :$FS_CP_REST_PORT)"
  # azure.enabled/vault-uri are set unconditionally, from boot, while every CA is
  # still 'local' - the first session below (still local) is the proof that configuring
  # Key Vault support changes nothing until a CA is actually rotated onto it.
  #
  # credential=managed-identity + IDENTITY_ENDPOINT/IDENTITY_HEADER: the vault's own
  # WWW-Authenticate challenge means the CP's credential must actually obtain a token, and
  # this is the shape that needs no real Entra tenant - msal4j's App Service managed-
  # identity source is a plain, unauthenticated-to-us GET, never the tenant/authority-
  # validated OAuth2 path the other credential kinds would need. It is also the credential
  # documented as the production recommendation (no secret to leak or rotate), not a
  # test-only shortcut.
  #
  # aws.* is set unconditionally from boot for the same reason azure.* is, and there is no
  # credential property to set: the SDK's default chain resolves the AWS_* variables below,
  # which is the one place a credential belongs. allow-insecure-endpoint is the deliberate
  # opt-in a plaintext local KMS endpoint requires - assert_cp_refuses_insecure_kms_endpoint
  # has already proven, against this same jar, that omitting it refuses the boot.
  arm_bootstrap_escape_hatch
  launch_cp "$FS_CP_MTLS_PORT" "$FS_CP_REST_PORT" "$WORKDIR/cp.log"
  CP_PID="$LAUNCHED_CP_PID"
  await_cp_healthy "$CP_REST" "$CP_PID" "$WORKDIR/cp.log"
  ok "Control Plane healthy (log: $WORKDIR/cp.log)"
}

printed_bootstrap_credential() {
  sed -n 's/.*FIRST-ADMIN BOOTSTRAP CREDENTIAL (shown once): \([A-Za-z0-9_-]*\).*/\1/p' "$WORKDIR/cp.log" | head -1
}

# Something has to be first, and this is it. Deployment configuration arms the Basic
# escape hatch; the Control Plane prints a one-time bootstrap credential to its log on a
# first boot; the operator reads it out of the log and claims it, naming the escape-hatch
# username as the subject, which binds platform-admin to that name. Reading a log the
# operator already owns is not a database credential, and the claim endpoint itself needs
# no credential at all - which is why this call does not carry one.
claim_first_admin() {
  operator_step "bootstrap the first admin" rest-only
  local deadline=$((SECONDS + 180)) credential="" resp code
  # The printed credential is also the readiness signal for the operator-settings
  # singleton: the bootstrap runner creates the row before it arms anything.
  until credential="$(printed_bootstrap_credential)"; [[ -n "$credential" ]]; do
    kill -0 "$CP_PID" 2>/dev/null || die "the Control Plane exited before printing a bootstrap credential"
    [[ $SECONDS -lt $deadline ]] || die "no first-admin bootstrap credential was printed - is this database really fresh?"
    sleep 2
  done
  resp="$(curl -s -w $'\n%{http_code}' -X POST "$CP_REST/v1/bootstrap/claim" -H 'Content-Type: application/json' \
    -d "$(json credential "$credential" subject "$BOOTSTRAP_USER")")"
  code="$(printf %s "$resp" | tail -1)"
  [[ "$code" == 200 ]] || die "the bootstrap claim was refused (HTTP $code): $(printf %s "$resp" | sed '$d')"

  api_ok GET /v1/operator-settings > "$WORKDIR/settings-at-install.json"
  ok "first admin bootstrapped: '$BOOTSTRAP_USER' claimed the printed credential and resolves platform-admin"
}

provision_admin_service_account() {
  operator_step "create the admin machine identity" rest-only
  local created credential roles sa_id role_id
  created="$(api_ok POST /v1/service-accounts \
    "$(json name "$ADMIN_ID" description "full-stack first-install admin" authMethod client_secret)")"
  sa_id="$(json_get "$created" id)"
  [[ -n "$sa_id" ]] || die "the service-account response carried no id: $created"

  credential="$(api_ok POST "/v1/service-accounts/$sa_id/credentials" "$(json credentialType client_secret)")"
  ADMIN_SECRET="$(json_get "$credential" clientSecret)"
  [[ -n "$ADMIN_SECRET" ]] || die "the credential response carried no client secret: $credential"

  roles="$(api_ok GET /v1/roles)"
  role_id="$(printf %s "$roles" | python3 -c '
import json, sys
for role in json.load(sys.stdin).get("items") or []:
    if role.get("name") == sys.argv[1]:
        print(role["id"])
        break' platform-admin)"
  [[ -n "$role_id" ]] || die "the bootstrap claim created no platform-admin role: $roles"
  # A service account's principal is sa:<name>, never its bare name, so no account can be
  # named into a person's bindings. The bare-name binding serves a Control Plane built
  # before that namespace existed and names no principal on one built after it.
  api_ok POST /v1/role-bindings "$(json roleId "$role_id" subjectKind user subject "sa:$ADMIN_ID")" >/dev/null
  api_ok POST /v1/role-bindings "$(json roleId "$role_id" subjectKind user subject "$ADMIN_ID")" >/dev/null

  mint_admin_token
  api_ok GET /v1/operator-settings >/dev/null
  ok "machine identity '$ADMIN_ID' created over REST, bound to platform-admin, and now in use"
}

# Mint a machine bearer from the public client-credentials endpoint. Request and response
# are OAuth2 snake_case; the Control Plane self-signs and self-verifies with a key
# regenerated per boot, so this has to be re-run after any Control Plane restart.
# RFC 6749 §4.4.2: a form-encoded client-credentials request, the client authenticating with
# HTTP Basic (client_secret_basic, §2.3.1). The token endpoint refuses a JSON body.
mint_admin_token() {
  local resp
  resp="$(curl -s "$CP_REST/v1/oauth2/token" -u "$ADMIN_ID:$ADMIN_SECRET" \
    --data-urlencode grant_type=client_credentials)"
  ADMIN_TOKEN="$(json_get "$resp" access_token)"
  [[ -n "$ADMIN_TOKEN" ]] || die "could not mint the admin machine token: $resp"
  use_machine_credential
  ok "admin machine bearer minted (client-credentials)"
}

# The two pieces of public trust material an install has to distribute: the internal mTLS
# anchor the Gateway pins, and the SESSION CA public key the node lists in
# TrustedUserCAKeys. The inner-leg user certificate is signed by the session CA, so that
# is the key a node must trust - not the mTLS anchor.
export_trust_material() {
  operator_step "export the trust anchor and the session CA public key" rest-only
  local D="$WORKDIR" anchor ca served computed line_fingerprint code

  anchor="$(api_ok_eventually /v1/cas/mtls/trust-anchor)"
  printf %s "$anchor" | python3 -c 'import sys,json;sys.stdout.write(json.load(sys.stdin)["pem"])' > "$D/ca.pem"
  openssl x509 -in "$D/ca.pem" -noout -subject >/dev/null || die "the trust-anchor PEM did not parse"
  ! grep -qi 'PRIVATE KEY' <<<"$anchor" || die "the trust-anchor response contained private key material"
  served="$(json_get "$anchor" fingerprintSha256)"
  computed="$(openssl x509 -in "$D/ca.pem" -outform der | sha256sum | cut -d' ' -f1)"
  [[ "$served" == "$computed" ]] || die "trust-anchor fingerprint mismatch: served=$served computed=$computed"

  ca="$(api_ok_eventually /v1/cas/session/public-key)"
  SESSION_CA_LINE="$(json_get "$ca" opensshPublicKey)"
  printf '%s\n' "$SESSION_CA_LINE" > "$D/session_ca.line"
  # The key type carries the curve (`ecdsa-sha2-nistp256`), so the alternation cannot
  # anchor a space straight after the family name.
  grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9]+) [A-Za-z0-9+/]+=*( |$)' "$D/session_ca.line" \
    || die "the exported session CA is not an OpenSSH public-key line: $SESSION_CA_LINE"
  ! grep -qi 'PRIVATE' <<<"$ca" || die "the CA public-key response contained private key material"
  line_fingerprint="$(ssh-keygen -lf "$D/session_ca.line" | awk '{print $2}')"
  [[ "$line_fingerprint" == "$(json_get "$ca" fingerprint)" ]] \
    || die "the served fingerprint does not match the served key: $line_fingerprint vs $(json_get "$ca" fingerprint)"

  # The internal mTLS CA is not a member of this collection - it has its own trust-anchor
  # sibling - and admitting it here would put a second, unreviewed export path on it.
  code="$(api GET /v1/cas/mtls/public-key | tail -1)"
  [[ "$code" != 2?? ]] || die "the SSH CA export admitted the internal mTLS CA (HTTP $code)"

  ok "trust anchor + session CA public key exported over REST (session CA $line_fingerprint)"
}

# The step that used to force an operator to hold a database credential. With strict
# recording on - the shipped default - a Control Plane with no customer key refuses every
# session, so a first install could not be completed without it. The private half is
# generated here and never leaves; the Control Plane is given the public SPKI only, which
# is what makes the decrypt at the end of this run a proof rather than a claim.
provision_recording_key() {
  operator_step "provision the customer recording key and ratchet the WORM default" rest-only
  local D="$WORKDIR" pub fingerprint settings provisioned readback updated
  openssl ecparam -name prime256v1 -genkey -noout -out "$D/customer_key.pem" 2>/dev/null
  openssl ec -in "$D/customer_key.pem" -pubout -outform DER 2>/dev/null > "$D/customer_pub.der"
  pub="$(base64 -w0 < "$D/customer_pub.der")"
  fingerprint="$(sha256sum "$D/customer_pub.der" | cut -d' ' -f1)"

  settings="$(api_ok GET /v1/operator-settings)"
  # A first provisioning carries neither the fingerprint echo nor the acknowledgement
  # flag: both are refused when there is no key being replaced.
  provisioned="$(api_ok PUT /v1/operator-settings/recording-customer-key \
    "$(json publicKey "$pub" sealAlgorithm ecies_p256 version "%$(json_get "$settings" version)")")"
  [[ "$(json_get "$provisioned" fingerprintSha256)" == "$fingerprint" ]] \
    || die "the stored key fingerprint is not the key that was submitted"

  readback="$(api_ok GET /v1/operator-settings/recording-customer-key)"
  [[ "$(json_get "$readback" configured)" == true ]] || die "the recording key reads back unprovisioned"
  [[ "$(json_get "$readback" publicKey)" == "$pub" ]] || die "the key read back is not the key provisioned"
  ! grep -qi 'PRIVATE' <<<"$readback" || die "the recording-key response carried private key material"

  # COMPLIANCE object-lock is the strengthening direction of the ratchet, and it is what
  # makes the finalized object immutable even to the store's root credential. A genuine
  # read-modify-write of the whole resource: omitting a field would CLEAR it, and omitting
  # one a deployment property pins would be refused rather than silently reverted later.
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
  [[ "$(json_get "$updated" recordingKeyConfigured)" == true ]] \
    || die "the settings resource does not report the recording key as configured"
  ok "customer recording key provisioned (sha256 $fingerprint); WORM default ratcheted to compliance"
}

create_grants() {
  operator_step "create the data-plane rule and the client pin" rest-only
  local D="$WORKDIR" fingerprint
  api_ok POST /v1/rules "$(IDENTITY="$CLIENT_IDENTITY" LOGIN="$NODE_LOGIN" python3 -c '
import json, os
print(json.dumps({"name": "fullstack-allow",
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
  ok "grant + pin created over REST ($CLIENT_IDENTITY -> $NODE_LOGIN, $fingerprint)"
}

# A Gateway name has to be free before it can be enrolled under. On a genuinely fresh
# install nothing holds it and this is a no-op; a re-run against a surviving volume
# (KEEP_UP) finds the previous run's identity, and without freeing it the enrolment below
# would be a no-op rather than a test. `force` because the identity being freed is a
# Gateway this harness is about to replace.
free_gateway_name() {
  operator_step "confirm the Gateway name is free" rest-only
  local existing
  existing="$(api_ok GET "/v1/gateways?name=$GW_NAME" | python3 -c '
import json, sys
for gateway in json.load(sys.stdin).get("items") or []:
    print(gateway["id"])')"
  if [[ -z "$existing" ]]; then
    ok "no Gateway identity holds '$GW_NAME' (the fresh-install case)"
    return
  fi
  local id
  for id in $existing; do
    api_ok DELETE "/v1/gateways/$id?force=true" >/dev/null
  done
  ok "released the Gateway identity holding '$GW_NAME' over REST"
}

issue_gateway_enrollment_token() {
  operator_step "issue the Gateway enrolment token" rest-only
  local minted listed
  minted="$(api_ok POST /v1/gateway-enrollment-tokens "$(json gatewayName "$GW_NAME" ttlSeconds %7200)")"
  GW_ENROLL_TOKEN="$(json_get "$minted" token)"
  [[ -n "$GW_ENROLL_TOKEN" ]] || die "the mint returned no token: $minted"
  listed="$(api_ok GET /v1/gateway-enrollment-tokens)"
  ! grep -qF "$GW_ENROLL_TOKEN" <<<"$listed" || die "the list response leaked the raw enrolment token"
  ok "Gateway enrolment token minted over REST (single-use, $GW_NAME)"
}

# Generate the node's host key, start the node container with it + the session-CA
# TrustedUserCAKeys line the export step obtained over REST, and pin that exact host key
# in inventory (no TOFU). Still an operator step - installing a node is one - so the
# database stays out of reach; the docker stub lifts because a node is a container here.
start_node() {
  operator_step "install the node and configure its TrustedUserCAKeys"
  local D="$WORKDIR"
  [[ -n "${SESSION_CA_LINE:-}" ]] || die "no session CA line was exported; the node would trust nothing"
  log "generating the node host key (pinned; no TOFU)"
  rm -f "$D/node_host_key" "$D/node_host_key.pub"
  ssh-keygen -t ed25519 -N '' -f "$D/node_host_key" -q
  NODE_HOSTKEY_LINE="$(awk '{print $1" "$2}' "$D/node_host_key.pub")"
  NODE_HOSTKEY_FP="$(ssh-keygen -lf "$D/node_host_key.pub" | awk '{print $2}')"

  # Node network mode (FS_NODE_NETMODE), and why it matters:
  #   loopback (default): node on --network host, so the Gateway (a host process, plain
  #     TcpStream::connect) reaches its sshd on 127.0.0.1:<port> and the registered dial address
  #     is 127.0.0.1:<port>. Simple single-host connectivity - no docker port-map / SNAT in the
  #     byte path.
  #   bridge: node on a docker port-map, so its sshd sees the inner connection from the docker
  #     SNAT (172.17.0.1) - a DISTINCT IP from the client's 127.0.0.1. This is BOTH the multi-host
  #     proof AND the regression guard for it: the CP OMITS source-address on the inner-leg
  #     session cert (unit guard SessionSigningIT.mintedInnerCertOmitsSourceAddress), so a node
  #     reached over a distinct IP accepts the cert - the inner key, which never leaves the
  #     Gateway, is what actually binds the cert. A client-IP source-address pin would match 127.0.0.1
  #     in loopback (a false-pass) but FAIL here - exactly the MockCp-style blind spot this harness
  #     exists to remove. (Pre-fix, bridge was the finding's repro: the node rejected the cert with
  #     "not from a permitted source address".)
  docker rm -f "$NODE_CONTAINER" >/dev/null 2>&1 || true
  # create -> cp the host key in as root (0600) -> start, so the entrypoint's
  # ssh-keygen -A keeps our pre-placed ed25519 key (it only fills MISSING keys).
  if [[ "$FS_NODE_NETMODE" == bridge ]]; then
    log "starting the node container ($NODE_NAME; BRIDGE port-map - node sees the docker SNAT; multi-host inner-cert regression guard)"
    docker create --name "$NODE_CONTAINER" -p 127.0.0.1:0:22 \
      -e TRUSTED_USER_CA="$SESSION_CA_LINE" "$NODE_IMAGE" >/dev/null
  else
    # The trailing `-p $FS_NODE_PORT` is passed through to sshd (entrypoint `exec sshd -D -e "$@"`).
    log "starting the node container ($NODE_NAME; host-net sshd :$FS_NODE_PORT; all-loopback)"
    docker create --name "$NODE_CONTAINER" --network host \
      -e TRUSTED_USER_CA="$SESSION_CA_LINE" "$NODE_IMAGE" -p "$FS_NODE_PORT" >/dev/null
  fi
  docker cp "$D/node_host_key"     "$NODE_CONTAINER:/etc/ssh/ssh_host_ed25519_key"
  docker cp "$D/node_host_key.pub" "$NODE_CONTAINER:/etc/ssh/ssh_host_ed25519_key.pub"
  docker start "$NODE_CONTAINER" >/dev/null
  local deadline=$((SECONDS + 60))
  until docker logs "$NODE_CONTAINER" 2>&1 | grep -q "Server listening on"; do
    docker ps -q --filter "name=$NODE_CONTAINER" | grep -q . || { docker logs "$NODE_CONTAINER" >&2; die "node container exited"; }
    [[ $SECONDS -lt $deadline ]] || { docker logs "$NODE_CONTAINER" >&2; die "node sshd never listened"; }
    sleep 1
  done
  if [[ "$FS_NODE_NETMODE" == bridge ]]; then
    NODE_PORT="$(docker port "$NODE_CONTAINER" 22/tcp | head -1 | sed 's/.*://')"
    [[ -n "$NODE_PORT" ]] || die "could not resolve node mapped port (bridge mode)"
  else
    NODE_PORT="$FS_NODE_PORT"
  fi
  ok "node up: $NODE_NAME sshd on 127.0.0.1:$NODE_PORT (netmode=$FS_NODE_NETMODE, pinned fp $NODE_HOSTKEY_FP)"
}

register_node() {
  operator_step "register the node in inventory" rest-only
  log "registering $NODE_NAME via POST /v1/nodes (agentless 127.0.0.1:$NODE_PORT, pinned host key)"
  local body created
  body="$(NODE_NAME="$NODE_NAME" NODE_PORT="$NODE_PORT" HK="$NODE_HOSTKEY_LINE" python3 -c '
import json, os
print(json.dumps({"name": os.environ["NODE_NAME"], "address": "127.0.0.1:" + os.environ["NODE_PORT"],
                  "labels": {"env": "fullstack"}, "pinnedHostKey": os.environ["HK"]}))')"
  created="$(api_ok POST /v1/nodes "$body")"
  NODE_ID="$(json_get "$created" id)"
  [[ -n "$NODE_ID" ]] || die "POST /v1/nodes returned no node id: $created"
  ok "node registered via REST (id=$NODE_ID, agentless, active)"
}

# Tier-0 hardening profile for the real-binary run.
# FS_HARDENING: off (the default, and the unhardened baseline) | log | seccomp | full.
# The Gateway runs here as an unprivileged user on a high port, so the privilege
# drop is naturally a no-op; seccomp + Landlock are the live-exercised layers,
# proving the enforced profile does NOT break the real SSH data path.
gw_hardening_json() {
  case "${FS_HARDENING:-off}" in
    off)     printf '{}' ;;
    log)     printf '{"seccomp":{"mode":"log"}}' ;;
    seccomp) printf '{"seccomp":{"mode":"enforce"}}' ;;
    full)    printf '{"seccomp":{"mode":"enforce"},"landlock":{"enabled":true,"read_only_paths":["/usr","/lib","/lib64","/etc","/dev","/proc"],"read_write_paths":["%s"]}}' "$WORKDIR" ;;
    *)       die "unknown FS_HARDENING=${FS_HARDENING} (want: off|log|seccomp|full)" ;;
  esac
}

# The Gateway dials the CP by ADDRESS and verifies it by NAME. The CP's mTLS certificate
# carries only dNSName SANs (sessionlayer.mtls.server.hostnames: localhost, controlplane), so
# every RPC on this run - enrolment, renewal, and each SSH session's auth and authorize -
# passes only if bootstrap.server_name is honoured on every CP channel, not just enrolment.
FS_GW_CP_MTLS_ENDPOINT="https://127.0.0.1:${FS_CP_MTLS_PORT}"
FS_GW_CP_SERVER_NAME="controlplane"

# Under a hardened profile use a SMALL ciphertext-spool threshold so a large
# session spills to disk - exercising that the spool lands in the Landlock-allowed
# data-dir, not /tmp. Default is the 8 MiB production value.
gw_spool_threshold() {
  case "${FS_HARDENING:-off}" in
    full | seccomp) printf '65536' ;;
    *) printf '8388608' ;;
  esac
}

launch_gateway() {
  operator_step "start the Gateway, which enrols itself with the minted token" rest-only
  local prof="${FS_HARDENING:-off}"
  log "rendering + launching the real Gateway (agentless, single-instance; hardening=$prof)"
  CP_MTLS_ENDPOINT="$FS_GW_CP_MTLS_ENDPOINT" \
  CP_SERVER_NAME="$FS_GW_CP_SERVER_NAME" \
  GW_DATA_DIR="$WORKDIR/gw-data" \
  GW_ENROLL_TOKEN="$GW_ENROLL_TOKEN" \
  GW_CA_PEM="$WORKDIR/ca.pem" \
  GW_NAME="$GW_NAME" \
  GW_SSH_ADDR="127.0.0.1:${FS_GW_SSH_PORT}" \
  GW_HARDENING="$(gw_hardening_json)" \
  GW_SPOOL_THRESHOLD="$(gw_spool_threshold)" \
  GW_MAX_DECISION_TTL_SECS="$GW_MAX_DECISION_TTL_SECS" \
    envsubst '${CP_MTLS_ENDPOINT} ${CP_SERVER_NAME} ${GW_DATA_DIR} ${GW_ENROLL_TOKEN} ${GW_CA_PEM} ${GW_NAME} ${GW_SSH_ADDR} ${GW_HARDENING} ${GW_SPOOL_THRESHOLD} ${GW_MAX_DECISION_TTL_SECS}' \
    < "$SCRIPT_DIR/config/gateway-core.json.tmpl" > "$WORKDIR/gateway.json"
  rm -rf "$WORKDIR/gw-data"; mkdir -p "$WORKDIR/gw-data"
  RUST_LOG="${GW_RUST_LOG:-info}" "$GATEWAY_BIN" --config "$WORKDIR/gateway.json" > "$WORKDIR/gateway.log" 2>&1 &
  GW_PID=$!; PIDS+=("$GW_PID")
  local deadline=$((SECONDS + 180))
  # Wait for the accept loop to be up - which is AFTER hardening is
  # applied (bind→apply→serve), so this proves a session runs under the profile.
  until grep -q "outer SSH leg listening" "$WORKDIR/gateway.log" 2>/dev/null; do
    kill -0 "$GW_PID" 2>/dev/null || { tail -40 "$WORKDIR/gateway.log" >&2; die "Gateway exited during startup (enrollment?)"; }
    [[ $SECONDS -lt $deadline ]] || { tail -40 "$WORKDIR/gateway.log" >&2; die "Gateway outer leg never started"; }
    sleep 1
  done
  ok "Gateway enrolled + outer SSH leg on 127.0.0.1:$FS_GW_SSH_PORT (log: $WORKDIR/gateway.log)"
}

ssh_attempt() {
  docker run --rm --network host -v "$WORKDIR/client_key:/mnt/client_key:ro" --entrypoint sh \
    "$CLIENT_IMAGE" -c "cp /mnt/client_key /root/k && chmod 600 /root/k && \
      ssh -p $FS_GW_SSH_PORT -i /root/k -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
        -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$1%$2@127.0.0.1' '$3'" 2>&1
}

run_session() {
  operator_step "run a real SSH session through the Gateway"
  log "ssh $NODE_LOGIN%$NODE_NAME@gw (:$FS_GW_SSH_PORT) - real CP Authorize -> real node"
  # --entrypoint sh: the ssh-client image's ENTRYPOINT is `sleep infinity`, so a bare
  # `docker run image sh -c ...` would exec `sleep sh -c ...`. Copy the key to a
  # root-owned 0600 path inside the container to sidestep host-uid perm quirks.
  AGENT_SIDE_LOG=""
  [[ "$TOPOLOGY" == agent ]] && AGENT_SIDE_LOG="$(agent_log | tail -25)"
  SESSION_OUT="$(docker run --rm --network host \
      -v "$WORKDIR/client_key:/mnt/client_key:ro" \
      --entrypoint sh \
      "$CLIENT_IMAGE" \
      -c "cp /mnt/client_key /root/k && chmod 600 /root/k && \
        ssh -p $FS_GW_SSH_PORT -i /root/k -o IdentitiesOnly=yes \
          -o PreferredAuthentications=publickey -o BatchMode=yes \
          -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 \
          '$NODE_LOGIN%$NODE_NAME@127.0.0.1' \
          'echo $MARKER; echo FULLSTACK_PATH_OK; hostname'" 2>&1)" \
    || die "cross-stack ssh failed:\n$SESSION_OUT\n--- gateway.log ---\n$(tail -30 "$WORKDIR/gateway.log")${AGENT_SIDE_LOG:+\n--- agent.log ---\n$(agent_log | tail -25)}"
  grep -q FULLSTACK_PATH_OK <<<"$SESSION_OUT" || die "node output did not return: $SESSION_OUT"
  grep -q "$MARKER" <<<"$SESSION_OUT" || die "session marker not returned: $SESSION_OUT"
  ok "command ran on the REAL node via the REAL CP Authorize decision; output returned"
}

# The operator's own route to the bytes, and the crown-jewel proof: list the recording
# over the API, ask for an export URL, download it, and open it with the private key that
# never left this machine. The Control Plane can do none of the last part - it only ever
# held the public half - so a successful decrypt demonstrates that property instead of
# asserting it. Without the decrypt, an empty or header-only finalize would satisfy every
# other check here.
export_and_decrypt_recording() {
  operator_step "export the recording and decrypt it offline" rest-only
  local D="$WORKDIR" deadline=$((SECONDS + 120)) recording="" signed url method magic size decrypted rechain
  # The Gateway finalizes off the connection teardown, so the status is eventually
  # consistent with the session having ended.
  while [[ $SECONDS -lt $deadline ]]; do
    recording="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY" | python3 -c '
import json, sys
for item in json.load(sys.stdin).get("items") or []:
    if item.get("status") == "finalized":
        print(json.dumps(item))
        break')"
    [[ -n "$recording" ]] && break
    sleep 2
  done
  [[ -n "$recording" ]] \
    || die "no finalized recording for $CLIENT_IDENTITY; gateway.log tail:\n$(tail -20 "$D/gateway.log")"

  RECORDING_ID="$(json_get "$recording" id)"
  RECORDING_CHAIN="$(json_get "$recording" hashChainHead)"
  RECORDING_SIZE="$(json_get "$recording" sizeBytes)"
  [[ "$(json_get "$recording" wormMode)" == compliance ]] \
    || die "the recording's WORM mode is '$(json_get "$recording" wormMode)', expected compliance"
  [[ "$RECORDING_CHAIN" == sha256:* ]] || die "no hash-chain head was committed: $RECORDING_CHAIN"

  signed="$(api_ok POST "/v1/recordings/$RECORDING_ID/export")"
  url="$(json_get "$signed" url)"
  method="$(json_get "$signed" method)"
  [[ -n "$url" ]] || die "the export response carried no URL: $signed"
  [[ "$method" == GET ]] || die "the export URL is for $method, not GET"
  rm -f "$D/obj.bin"
  curl -sf -o "$D/obj.bin" "$url" || die "the export URL did not serve the object"
  [[ -s "$D/obj.bin" ]] || die "the exported recording object is empty"

  magic="$(head -c6 "$D/obj.bin")"
  [[ "$magic" == "SLREC2" ]] || die "the exported object is not an SLREC2 sealed object (magic='$magic')"
  size="$(wc -c < "$D/obj.bin")"
  [[ "$size" == "$RECORDING_SIZE" ]] || die "exported object size $size is not the recorded sizeBytes $RECORDING_SIZE"
  ! grep -qa "$MARKER" "$D/obj.bin" || die "SESSION PLAINTEXT MARKER found in the exported object - sealing failed"

  openssl pkcs8 -topk8 -nocrypt -in "$D/customer_key.pem" -outform DER -out "$D/customer_key.pkcs8.der" 2>/dev/null \
    || die "could not convert the customer key to PKCS8 DER"
  # The Control Plane record as the REST API serves it. It carries no content digest
  # to anchor to yet, so this read proves the structure (a COMPLETE object, the FINAL
  # frame included); assert_recording_store_integrity repeats it anchored.
  printf '%s' "$recording" > "$D/record-rest.json"
  decrypted="$("$DECRYPT_BIN" --record "$D/record-rest.json" --allow-unanchored --payload \
      "$D/customer_key.pkcs8.der" "$D/obj.bin" 2>"$D/decrypt.err")" \
    || die "the customer private key could not read the object as a COMPLETE recording: $(cat "$D/decrypt.err")\n$(sed -n '/^PAYLOAD:/q;p' <<<"$decrypted")"
  grep -qx "STRUCTURE=complete" <<<"$decrypted" \
    || die "the recording object is not COMPLETE: $(sed -n '/^PAYLOAD:/q;p' <<<"$decrypted")"
  grep -q "$MARKER" <<<"$decrypted" \
    || die "the session marker is NOT in the DECRYPTED recording - capture and seal produced no recoverable session bytes"
  rechain="$(sed -n 's/^CHAIN_HEAD=//p' <<<"$decrypted" | head -1)"
  [[ "$rechain" == "$RECORDING_CHAIN" ]] \
    || die "the recomputed hash-chain head ($rechain) is not the finalized head ($RECORDING_CHAIN)"
  ok "recording exported over REST and opened with the offline private key: session bytes present, hash-chain recomputes"
}

# Not an operator step: a white-box cross-check that the platform's own record of the
# object matches the bytes an operator can download, and that the store really applied the
# lock. `content_digest` has no API projection - it is internal tamper-evidence rather
# than something an operator acts on - and the object lock is a property of the store, not
# of the Control Plane's metadata, so neither can be read over REST by design.
assert_recording_store_integrity() {
  log "cross-checking the exported object against the Control Plane's own record of it"
  local object_key digest computed
  read -r object_key digest < <(db_fixture -tAc \
    "SELECT object_key||' '||coalesce(content_digest,'?') FROM runtime.recording_ref ORDER BY created_at DESC LIMIT 1")
  [[ "$digest" == sha256:* ]] || die "content_digest was not committed: $digest"
  computed="sha256:$(sha256sum "$WORKDIR/obj.bin" | cut -d' ' -f1)"
  [[ "$computed" == "$digest" ]] || die "the exported object's sha256 $computed is not the recorded content_digest $digest"

  # The reader's own verdict, anchored to the Control Plane's record: digest, length,
  # status, hash-chain head and the recording ID inside the encrypted payload.
  python3 - "$WORKDIR/record-rest.json" "$digest" > "$WORKDIR/record-anchored.json" <<'PY' \
    || die "could not build the anchored recording record"
import json, sys
rec = json.load(open(sys.argv[1]))
rec["contentDigest"] = sys.argv[2]
print(json.dumps(rec))
PY
  local verdict
  verdict="$("$DECRYPT_BIN" --record "$WORKDIR/record-anchored.json" \
      "$WORKDIR/customer_key.pkcs8.der" "$WORKDIR/obj.bin" 2>&1)" \
    || die "the recording object does not authenticate against the Control Plane's record:\n$verdict"
  grep -qx "AUTHENTICITY=anchored" <<<"$verdict" && grep -qx "STRUCTURE=complete" <<<"$verdict" \
    || die "the recording object is not COMPLETE and ANCHORED:\n$verdict"

  rm -f "$WORKDIR/retention.txt"
  s3_object_retention "$object_key" > "$WORKDIR/retention.txt" \
    || die "could not read the recording object's retention from the WORM store:\n$(cat "$WORKDIR/retention.txt")"
  python3 - "$WORKDIR/retention.txt" <<'PY' \
    || die "the WORM object is not COMPLIANCE object-locked into the future; GetObjectRetention:\n$(cat "$WORKDIR/retention.txt")"
import datetime, sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
mode = root.findtext("s3:Mode", namespaces=ns) or root.findtext("Mode")
until = root.findtext("s3:RetainUntilDate", namespaces=ns) or root.findtext("RetainUntilDate")
assert mode == "COMPLIANCE", mode
until = datetime.datetime.fromisoformat(until.replace("Z", "+00:00"))
assert until > datetime.datetime.now(datetime.timezone.utc), until
PY
  ok "the exported object matches the recorded content digest, reads COMPLETE and ANCHORED, and is COMPLIANCE object-locked"
}

# GetObjectRetention on one object, as a SigV4-signed request built with the Python
# standard library, so the check needs no S3 client image or host tooling. Prints the
# response body; fails on anything but 200.
s3_object_retention() {
  S3_ENDPOINT="$S3_ENDPOINT" S3_BUCKET="$WORM_BUCKET" S3_KEY="$1" \
  S3_ACCESS_KEY="$S3_ACCESS_KEY" S3_SECRET_KEY="$S3_SECRET_KEY" python3 - <<'PY'
import datetime, hashlib, hmac, os, sys, urllib.error, urllib.parse, urllib.request
endpoint, region = os.environ["S3_ENDPOINT"], "us-east-1"
host = urllib.parse.urlsplit(endpoint).netloc
path = "/" + urllib.parse.quote(os.environ["S3_BUCKET"] + "/" + os.environ["S3_KEY"], safe="/-_.~")
now = datetime.datetime.now(datetime.timezone.utc)
amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
payload = hashlib.sha256(b"").hexdigest()
signed = "host;x-amz-content-sha256;x-amz-date"
canonical = "\n".join(["GET", path, "retention=",
                       f"host:{host}", f"x-amz-content-sha256:{payload}", f"x-amz-date:{amz_date}", "",
                       signed, payload])
scope = f"{day}/{region}/s3/aws4_request"
to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
key = ("AWS4" + os.environ["S3_SECRET_KEY"]).encode()
for part in (day, region, "s3", "aws4_request"):
    key = hmac.new(key, part.encode(), hashlib.sha256).digest()
signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
request = urllib.request.Request(endpoint + path + "?retention=", headers={
    "x-amz-content-sha256": payload, "x-amz-date": amz_date,
    "Authorization": f"AWS4-HMAC-SHA256 Credential={os.environ['S3_ACCESS_KEY']}/{scope}, "
                     f"SignedHeaders={signed}, Signature={signature}"})
try:
    with urllib.request.urlopen(request, timeout=30) as response:
        sys.stdout.write(response.read().decode())
except urllib.error.HTTPError as e:
    sys.stdout.write(f"HTTP {e.code}: {e.read().decode(errors='replace')}")
    sys.exit(1)
PY
}

# ── The connect/authorize audit event carries + is searchable by all 5 dimensions ──
# The substantive proof is SEARCHABILITY (an auditor finds the event by each
# dimension) + the single-correlationId correlated chain. The AuditEventResource response
# projects source_ip + correlation_id (top-level) and access_model (in `detail`); capabilities
# and node_labels are searchable but not projected (the schema omits them - by design).
assert_audit_dimensions() {
  log "asserting the connect/authorize audit event is searchable by all 5 dimensions + the correlated chain"
  mint_admin_token
  local sid
  sid="$(latest_session_id)"
  [[ -n "$sid" ]] || die "the sessions API returned no session to correlate against"

  api_ok GET "/v1/audit-events?correlationId=$sid&action=authz.decision" > "$WORKDIR/audit-authz.json"
  SID="$sid" python3 - "$WORKDIR/audit-authz.json" <<'PY' || die "authorize audit event missing a projected dimension (see audit-authz.json)"
import sys, json, os
d = json.load(open(sys.argv[1]))
items = d.get("items") or []
assert items, "no authz.decision event returned"
e = items[0]
assert e.get("sourceIp") == "127.0.0.1", f"sourceIp not populated: {e.get('sourceIp')}"
assert e.get("correlationId") == os.environ["SID"], f"correlationId mismatch: {e.get('correlationId')}"
assert (e.get("detail") or {}).get("access_model") == "standing", f"access_model not standing: {e.get('detail')}"
print("authorize event carries sourceIp=%s access_model=%s correlationId(ok)" % (e["sourceIp"], e["detail"]["access_model"]))
PY
  ok "the authorize audit event carries source_ip + access_model + correlation_id"

  local q n
  for q in "sourceIp=127.0.0.1" "accessModel=standing" "capability=exec" "nodeLabel=env=fullstack" "correlationId=$sid"; do
    n="$(api_ok GET "/v1/audit-events?$q" \
      | python3 -c 'import sys,json;print(len(json.load(sys.stdin).get("items") or []))' 2>/dev/null)"
    [[ "${n:-0}" -ge 1 ]] || die "audit search by dimension returned nothing: ?$q"
    log "  search ?$q -> $n event(s)"
  done
  ok "each of source_ip / access_model / capabilities / node_labels / correlation_id is independently searchable"

  local chain
  chain="$(api_ok GET "/v1/audit-events?correlationId=$sid" \
    | python3 -c 'import sys,json
d=json.load(sys.stdin); acts=[e.get("action") for e in (d.get("items") or [])]
assert any(a=="authz.decision" for a in acts), "chain missing authz.decision: "+str(acts)
assert any(a and a.startswith("recording.") for a in acts), "chain missing recording.*: "+str(acts)
print(",".join(acts))')" || die "correlated-path chain incomplete for correlationId=$sid"
  ok "correlated path: correlationId=$sid returns the chain [$chain]"
}

# ── The per-channel re-Authorize past decision_ttl, against a REAL CP ──
# A one-shot `ssh <cmd>` opens its only channel immediately, so it can never cross the
# TTL boundary; only a multiplexed master can, and the per-repo suites drive a MockCp
# with no ssh_session table, which is the shape that cannot exhibit a re-Authorize
# failure at all. So this is the only place the composition is exercised.
#
# Succeeding is not the proof: a re-validate that never ran also succeeds. The assertion
# that matters is a SECOND authz.decision at the Control Plane for the SAME session id.
#
# The wait is a knob of its own rather than `ttl + 5` so the two can be varied against
# each other: raising the cap above the wait, without touching anything else, must make
# this assertion FAIL with exactly one decision. An assertion that cannot be made to fail
# would be indistinguishable from one that never runs.
assert_channel_revalidate() {
  local ttl="$GW_MAX_DECISION_TTL_SECS" sock="/root/cm.sock" target="$NODE_LOGIN%$NODE_NAME@127.0.0.1"
  local wait_secs="${FS_REVALIDATE_WAIT_SECS:-$((GW_MAX_DECISION_TTL_SECS + 5))}"
  local opts="-p $FS_GW_SSH_PORT -i /root/k -o IdentitiesOnly=yes -o PreferredAuthentications=publickey"
  opts="$opts -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30"
  log "per-channel re-Authorize: a multiplexed channel opened ${wait_secs}s into a connection, past a ${ttl}s decision_ttl cap, must re-Authorize at the real CP"
  mint_admin_token
  # Identify the multiplexed connection's session by set difference rather than by
  # ordering: session ids are the Gateway's random v4 UUIDs, so no sort over them means
  # "most recent", and asserting against the wrong session would read as a re-validate
  # that never ran.
  local before after out rc=0
  before="$(session_ids)"
  out="$(docker run --rm --network host -v "$WORKDIR/client_key:/mnt/client_key:ro" --entrypoint sh \
    "$CLIENT_IMAGE" -c "cp /mnt/client_key /root/k && chmod 600 /root/k && \
      ssh $opts -M -N -f -S $sock -o ControlMaster=yes '$target' && \
      ssh -S $sock '$target' 'echo CM_FIRST_OK' && \
      sleep $wait_secs && \
      ssh -S $sock '$target' 'echo CM_SECOND_OK'; \
      cmrc=\$?; ssh -S $sock -O exit '$target' >/dev/null 2>&1; exit \$cmrc" 2>&1)" || rc=$?
  [[ $rc -eq 0 ]] \
    || die "the multiplexed second channel was refused past decision_ttl - the per-channel re-Authorize failed:\n$out\n--- gateway.log ---\n$(tail -40 "$WORKDIR/gateway.log")"
  grep -q CM_FIRST_OK  <<<"$out" || die "the first multiplexed channel did not run: $out"
  grep -q CM_SECOND_OK <<<"$out" || die "the second multiplexed channel did not run: $out"

  mint_admin_token
  local sid decisions
  after="$(session_ids)"
  sid="$(BEFORE="$before" AFTER="$after" python3 -c '
import os
before = set(os.environ["BEFORE"].split())
new = [s for s in os.environ["AFTER"].split() if s not in before]
print(new[0] if new else "")')"
  [[ -n "$sid" ]] || die "the multiplexed connection produced no new session; the sessions API reports [$after]"
  decisions="$(api_ok GET "/v1/audit-events?correlationId=$sid&action=authz.decision" \
    | python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("items") or []))')"
  [[ "${decisions:-0}" -ge 2 ]] \
    || die "session $sid recorded only ${decisions:-0} authz.decision event(s): the second channel was served from the cached decision, so the re-validate never ran"
  ok "per-channel re-Authorize: the second channel re-Authorized against the real CP ($decisions decisions for session $sid) and ran"
}

assert_deny_closed() {
  log "deny-path: an UNGRANTED login ($DENY_LOGIN%$NODE_NAME) must be refused by the real CP (fail closed)"
  local out rc=0
  out="$(ssh_attempt "$DENY_LOGIN" "$NODE_NAME" 'echo DENIED_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "an ungranted login was NOT refused (fail-OPEN): $out"
  grep -q DENIED_SHOULD_NOT_RUN <<<"$out" && die "the command RAN on an ungranted login - deny bypassed: $out"
  ok "deny-path: the ungranted login was refused by the real CP (rc=$rc, generic denial, no command ran)"
}

# The `bearer=true` filter is NOT decorative - do not drop it as a simplification. The
# SDK's challenge policy always tries once unauthenticated first (bearer=false, refused
# with a 401) before replaying the same operation with a token, so counting every line
# matching /sign would silently double (or more) the count of every real signing
# operation. The trailing [^ ]* tolerates the real SDK's ?api-version=... query string,
# which a plain curl probe against the double does not send but the Control Plane's SDK
# client does - an earlier version of this pattern required a literal trailing space and
# would have silently read 0 forever against a real client.
keyvault_sign_count() {
  grep -cE '^POST .*/sign[^ ]* bearer=true' "$KEYVAULT_REQUEST_LOG" || true
}

# Whether a certificate was actually issued for a given session id - the ONLY reliable
# signal for that, found the hard way: a recording is created, uploaded and finalized for
# a session regardless of whether its inner-leg certificate was ever obtained, because
# recording is gated on the outer-leg connection, not on cert issuance. "no new recording
# appeared" therefore proves nothing about whether a certificate was issued, and an
# earlier version of both fault-closed scenarios below asserted exactly that.
#
# Checks for the ABSENCE of a session.sign SUCCESS event, deliberately not the absence of
# any session.sign event at all: today a rejected sign (an unmapped exception in
# SessionCertificateService) leaves no audit event whatsoever, success or denied - a
# real Control Plane gap, reported and being fixed separately. Once that lands, a denied
# event will appear where today there is none, and this check must keep passing rather
# than start failing on what would then be a correct fix.
certificate_issued_for_session() {
  api_ok GET "/v1/audit-events?correlationId=$1&action=session.sign" \
    | python3 -c 'import json,sys
d = json.load(sys.stdin)
print("yes" if any(i.get("outcome") == "success" for i in (d.get("items") or [])) else "no")'
}

new_session_id() {
  local before="$1" after
  after="$(session_ids)"
  BEFORE="$before" AFTER="$after" python3 -c '
import os
before = set(os.environ["BEFORE"].split())
new = [s for s in os.environ["AFTER"].split() if s not in before]
print(new[0] if new else "")'
}

# "Configuring Key Vault changes nothing until a CA is rotated onto it" is worth
# more than a log a human happens to read afterward: an eager future change (e.g.
# resolving the CA's public key at startup for some new health probe) would move this
# count and nothing else in the suite would notice. Asserted, not merely observed - the
# whole first install + first session + audit search + channel re-Authorize + deny-path
# all run between start_keyvault_double and here, so this covers all of it.
assert_keyvault_untouched_before_rotation() {
  local current
  current="$(wc -l < "$KEYVAULT_REQUEST_LOG")"
  [[ "$current" -eq "$KEYVAULT_BASELINE_LINES" ]] \
    || die "the Key Vault double received $((current - KEYVAULT_BASELINE_LINES)) unexpected request(s) before the session CA was ever rotated onto it (baseline $KEYVAULT_BASELINE_LINES, now $current): $KEYVAULT_REQUEST_LOG"
  ok "the Control Plane made zero vault requests while configured for Key Vault but not yet rotated onto it ($KEYVAULT_BASELINE_LINES baseline line(s), all the harness's own readiness probes)"
}

# ── rotate the session CA onto Key Vault, over the API, no database credential ──
# A Key Vault CA's private key never leaves the vault, so adoption is necessarily a
# ROTATION onto a new key (POST /v1/cas is refused once a kind has an active CA), with
# the trust-distribution consequences that follow (redistribute_trust_for_keyvault_ca).
# ── Staged CA rotation. POST /v1/cas/{id}/rotate stores the new key as `incoming`: trusted
# and exported, but nothing signs with it. The operator distributes trust in it, then
# POST /v1/cas/{id}/promote makes it `active` and the old key `outgoing`, and
# POST /v1/cas/{id}/drain retires the outgoing key once nothing it signed can still be valid.
# A kind holds at most one incoming CA.

# Field $3 of kind $1's key in rotation state $2, from the CP's public-key export (its
# `trusted` list); nothing if the kind trusts no key in that state.
ca_trusted_key() {
  api_ok GET "/v1/cas/$1/public-key" | python3 -c '
import json, sys
for k in json.load(sys.stdin).get("trusted") or []:
    if k.get("rotationState") == sys.argv[1]:
        print(k.get(sys.argv[2]) or ""); break' "$2" "$3"
}

# The id of kind $1's CA in rotation state $2.
ca_id_in_state() {
  api_ok GET /v1/cas | python3 -c '
import json, sys
for ca in json.load(sys.stdin).get("items") or []:
    if ca.get("caKind") == sys.argv[1] and ca.get("rotationState") == sys.argv[2]:
        print(ca["id"]); break' "$1" "$2"
}

# Promotes CA $1, the kind's incoming CA, to active; $2 names it in messages.
promote_ca() {
  local promoted
  promoted="$(api_ok POST "/v1/cas/$1/promote")"
  [[ "$(json_get "$promoted" rotationState)" == active ]] || die "promoting the $2 did not make it active: $promoted"
}

adopt_session_ca_onto_keyvault() {
  operator_step "rotate the session CA onto Key Vault" rest-only
  local D="$WORKDIR/keyvault" session_ca_id rotated backend state ref pubkey fp
  mint_admin_token

  session_ca_id="$(api_ok GET /v1/cas | python3 -c '
import json, sys
for ca in json.load(sys.stdin).get("items") or []:
    if ca.get("caKind") == "session" and ca.get("rotationState") == "active":
        print(ca["id"]); break')"
  [[ -n "$session_ca_id" ]] || die "no active session CA found to rotate (GET /v1/cas)"

  rotated="$(api_ok POST "/v1/cas/$session_ca_id/rotate" "$(json backend azure_keyvault keyReference "$KEY_ID")")"
  backend="$(json_get "$rotated" backend)"
  state="$(json_get "$rotated" rotationState)"
  ref="$(json_get "$rotated" keyReference)"
  [[ "$backend" == azure_keyvault ]] || die "rotate did not move the backend to azure_keyvault: $rotated"
  [[ "$state" == incoming ]] || die "the rotated CA is not incoming: $rotated"
  [[ "$ref" == "$KEY_ID" ]] || die "the rotated CA's keyReference is not the vault key: $ref vs $KEY_ID"
  KEYVAULT_SESSION_CA_ID="$(json_get "$rotated" id)"

  [[ "$(ca_trusted_key session incoming publicKeySpkiDer)" == "$PUBKEY_SPKI_B64" ]] \
    || die "the CP does not export the vault's public key as the incoming session CA: $(api_ok GET /v1/cas/session/public-key)"
  pubkey="$(api_ok GET /v1/cas/session/public-key)"
  [[ "$(json_get "$pubkey" publicKeySpkiDer)" != "$PUBKEY_SPKI_B64" ]] \
    || die "the incoming Key Vault key is already the active session CA; nothing may sign with it before it is promoted"
  KEYVAULT_SESSION_CA_LINE="$(ca_trusted_key session incoming opensshPublicKey)"
  printf '%s\n' "$KEYVAULT_SESSION_CA_LINE" > "$D/session_ca.line"
  fp="$(ssh-keygen -lf "$D/session_ca.line" | awk '{print $2}')"
  [[ "$fp" == "$(ca_trusted_key session incoming fingerprint)" ]] \
    || die "the served fingerprint does not match the served Key-Vault-backed key: $fp vs $(ca_trusted_key session incoming fingerprint)"

  grep -qE '^GET .*/keys/.*bearer=true' "$KEYVAULT_REQUEST_LOG" \
    || die "the Control Plane never authenticated a read of the key from the vault at adoption - request log: $KEYVAULT_REQUEST_LOG"
  ok "session CA rotated onto Key Vault over REST, as the incoming CA (backend=$backend keyReference=$ref, fingerprint $fp); the vault's request log recorded the read"
}

# The documented rotation procedure (the overlap window): the node already trusts the
# OLD local session CA (export_trust_material/start_node); the Key-Vault-backed CA is a
# SEPARATE trusted line, appended without removing the old one, so both verify during the
# overlap - this IS the operational step a real rotation runbook performs, so the harness
# following it is the point. TrustedUserCAKeys is re-read on every authentication attempt
# regardless, so the SIGHUP below is not what makes this take effect; it is sent anyway
# because it is what an operator's runbook does after editing the file.
redistribute_trust_for_keyvault_ca() {
  operator_step "redistribute trust for the Key-Vault-backed session CA"
  [[ -n "${KEYVAULT_SESSION_CA_LINE:-}" ]] \
    || die "no Key-Vault-backed session CA line was exported; the node would trust nothing new"
  printf '%s\n' "$KEYVAULT_SESSION_CA_LINE" | docker exec -i "$NODE_CONTAINER" sh -c 'cat >> /etc/ssh/trusted_user_ca.pub' \
    || die "could not append the Key-Vault-backed CA to the node's TrustedUserCAKeys"
  docker exec "$NODE_CONTAINER" sh -c 'kill -HUP 1' \
    || die "could not SIGHUP the node's sshd after trust redistribution"
  ok "node now trusts both the original local CA and the Key-Vault-backed session CA (appended; sshd SIGHUP'd)"
}

# The rotation's second step, now that the node trusts the incoming key: promote it. From
# here every inner-leg certificate is signed in the vault, and the local CA is outgoing.
promote_keyvault_session_ca() {
  operator_step "promote the Key-Vault-backed session CA"
  mint_admin_token
  promote_ca "$KEYVAULT_SESSION_CA_ID" "Key-Vault-backed session CA"
  [[ "$(json_get "$(api_ok GET /v1/cas/session/public-key)" publicKeySpkiDer)" == "$PUBKEY_SPKI_B64" ]] \
    || die "after its promotion the CP does not export the vault's key as the active session CA"
  ok "the Key-Vault-backed session CA is active; the local CA is outgoing"
}

# The proof that sessions really do work when the CA lives in Key Vault: this session
# runs on a CA whose ACTIVE backend is now azure_keyvault, so unlike the very first
# session above (still local when it ran) the inner-leg certificate can only have been
# minted by a REAL sign against the vault double - the sign count increasing is the
# load-bearing assertion, because success alone is also what a stale local signer would
# look like.
assert_keyvault_backed_session() {
  local before after
  before="$(keyvault_sign_count)"
  [[ "$before" -eq 0 ]] \
    || die "the vault was asked to sign $before time(s) before the session CA was even rotated onto it"
  run_session
  after="$(keyvault_sign_count)"
  [[ "$after" -gt "$before" ]] \
    || die "the Key Vault double's sign count did not increase ($before -> $after) - the session cert was not signed by the vault"
  ok "Key-Vault-backed session ran; the vault double's sign count increased ($before -> $after)"
}

# This is a permanent scenario, run every time rather than exercised manually, so it
# proves the signature check "at the real network/JVM boundary, not only in a CP unit test" on every
# execution. The runtime fault-mode toggle exists exactly so this can run on every
# execution without restarting the double or changing its port (see keyvault/README.md).
#
# The restore-and-succeed step at the end is not optional: without it, "the session
# failed" cannot be told apart from "the fault-mode toggle simply broke the double" -
# proving the guard fired requires also proving the double is still capable of a normal
# session immediately afterward.
assert_keyvault_wrong_key_rejected() {
  log "wrong-key vault: flipping the vault double to sign with a different key; a NEW session must be refused and no certificate issued"
  curl -sk "$KEYVAULT_URL/_test/fault-mode?mode=wrong_key" >/dev/null \
    || die "could not arm the wrong-key fault mode on the Key Vault double"
  KEYVAULT_FAULT_MODE_ARMED=1

  mint_admin_token
  local before_sessions out rc=0
  before_sessions="$(session_ids)"
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo WRONGKEY_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "a session SUCCEEDED while the vault was signing with the WRONG key: $out"
  grep -q WRONGKEY_SHOULD_NOT_RUN <<<"$out" && die "the command RAN while the vault was signing with the wrong key: $out"

  # LOAD-BEARING here, unlike the analogous string in assert_keyvault_fail_closed: there
  # the vault is stopped, so the sign-count-unchanged check independently proves it was
  # never reached, and the log line is only corroborating. Here the session genuinely
  # fails AND the vault genuinely gets called (it signs, just with the wrong key), so
  # nothing else in this scenario tells apart "the signature check caught it" from "the
  # session failed for some unrelated reason" - this grep is that discriminator. The
  # string is owned by ControlPlane's
  # io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSigner (its verify-failure
  # reason) - it is known to drift (a citation suffix has already been
  # removed from it upstream once), so if this grep ever starts failing, re-read
  # that class fresh before assuming the guard broke.
  grep -q "returned signature does not verify against the pinned public key" "$WORKDIR/cp.log" \
    || die "cp.log shows no signature-verification failure - the session failed, but this scenario cannot tell whether the signature check caught it or something unrelated did"

  mint_admin_token
  local sid
  sid="$(new_session_id "$before_sessions")"
  [[ -n "$sid" ]] || die "the wrong-key attempt produced no new session to check for an issued certificate"
  [[ "$(certificate_issued_for_session "$sid")" == no ]] \
    || die "a certificate WAS issued for session $sid even though the vault signed with the wrong key"

  curl -sk "$KEYVAULT_URL/_test/fault-mode?mode=none" >/dev/null \
    || die "could not restore the Key Vault double to normal signing"
  KEYVAULT_FAULT_MODE_ARMED=""
  run_session
  ok "wrong-key vault: the wrong-key session was refused (no certificate issued for session $sid), and a normal session succeeded immediately after restoring the double"
}

# The credential-acquisition chain (App Service managed identity - see the credential=
# comment in start_cp and keyvault/README.md): the very first request to the vault must
# carry no Authorization at all, because the challenge has to fire before any token
# exists to attach; and the managed-identity token endpoint must be hit EXACTLY once
# across everything above (one adoption read + one session sign, each of which is
# itself two vault requests) - the credential is meant to cache and reuse the token, and
# a regression there would mean a token round trip per certificate, not merely an
# inefficiency but a rate-limit risk against a real vault.
assert_keyvault_credential_flow() {
  local first_sdk_line msi_hits
  # NOT head -1: the harness's own readiness-probe curls in start_keyvault_double land
  # earlier in the log and are also (trivially) bearer=false, which would make this pass
  # for the wrong reason regardless of the Control Plane's actual behavior. Filtering to
  # the SDK's own user-agent isolates the first request that genuinely came from it.
  first_sdk_line="$(grep 'User-agent=\[azsdk-' "$KEYVAULT_REQUEST_LOG" | head -1)"
  [[ -n "$first_sdk_line" ]] || die "no request from the Control Plane's SDK ever reached the vault"
  [[ "$first_sdk_line" == *"bearer=false"* ]] \
    || die "the Control Plane's first request to the vault was not unauthenticated: $first_sdk_line"
  # Same reasoning: the readiness probe also hits /msi/token (bare, no query string), so a
  # pattern that does not require one silently over-counts by exactly one. Only the SDK's
  # own call carries ?api-version=...&resource=....
  msi_hits="$(grep -cE '^GET /msi/token\?' "$KEYVAULT_REQUEST_LOG" || true)"
  [[ "$msi_hits" -eq 1 ]] \
    || die "the managed-identity token endpoint was hit $msi_hits time(s); expected exactly 1 (the credential should cache and reuse the token, not re-fetch it per operation)"
  ok "credential flow: the Control Plane's first vault request carried no Authorization, and the managed-identity token was fetched exactly once and reused for every operation since"
}

# ── The single most important behavioral requirement of the Key Vault CA backend: an
# unreachable vault must NEVER fall back to local signing. Stop the double (the CP stays
# up) and attempt a session. A bare rc!=0 also holds for an unrelated failure (e.g. an
# ungranted login or the wrong node), so that is not what this scenario turns on - the
# two assertions below it are, because each is checked against a party other than the
# SSH client itself: the vault's own counter (it cannot have been reached without moving)
# and whether a certificate was actually issued for the new session (see
# certificate_issued_for_session - NOT "did a recording appear", which is created
# regardless of inner-leg outcome and was this scenario's own bug the first time a real
# jar exercised it). Fault-inject by pointing NODE_LOGIN/NODE_NAME at a login that was
# never going to work: rc!=0 still holds, but both of those load-bearing checks then
# correctly find nothing wrong, exposing that a bare rc!=0 check would have passed for
# the wrong reason.
assert_keyvault_fail_closed() {
  log "fail-closed: stopping the Key Vault double; a NEW session on the Key-Vault-backed CA must fail closed, never fall back to local"
  local before_signs before_sessions out rc=0
  before_signs="$(keyvault_sign_count)"
  mint_admin_token
  before_sessions="$(session_ids)"

  kill "$KV_PID" 2>/dev/null || true
  local d=$((SECONDS + 15))
  while kill -0 "$KV_PID" 2>/dev/null && [[ $SECONDS -lt $d ]]; do sleep 1; done

  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo KVDOWN_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "a session SUCCEEDED with the Key Vault double down (fail-OPEN): $out"
  grep -q KVDOWN_SHOULD_NOT_RUN <<<"$out" && die "the command RAN with the Key Vault double down - fail-open: $out"

  local after_signs
  after_signs="$(keyvault_sign_count)"
  [[ "$after_signs" -eq "$before_signs" ]] \
    || die "the vault double's sign count moved ($before_signs -> $after_signs) while it was stopped - impossible unless something else is signing"

  mint_admin_token
  local sid
  sid="$(new_session_id "$before_sessions")"
  [[ -n "$sid" ]] || die "the vault-down attempt produced no new session to check for an issued certificate"
  [[ "$(certificate_issued_for_session "$sid")" == no ]] \
    || die "a certificate WAS issued for session $sid even though the Key Vault double was stopped"

  # Corroborating only: names the failure as Key-Vault-specific rather than merely
  # confirming the two checks above. Not what the scenario turns on - this string is owned
  # by ControlPlane's io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSigner
  # .KeyVaultSigningException message text, not a contract this repo controls, so its
  # absence still fails loudly here, but a change to it should not need touching this
  # scenario's verdict - update the string, not the check's shape, when it moves.
  grep -q "Key Vault signing failed for key" "$WORKDIR/cp.log" \
    || die "cp.log shows no Key-Vault-specific signing failure (corroborating check) - the session failed, but not visibly for the Key Vault reason"
  ok "fail-closed: with the Key Vault double down, the new session failed closed (rc=$rc); sign count unchanged ($before_signs); no certificate issued for session $sid; the Control Plane never fell back to local"
}

# ── the AWS KMS leg ──────────────────────────────────────────────────────────
# The same claim the Key Vault leg makes, for the other key service: the Control Plane has
# been booted with sessionlayer.ca.aws.* set since start_cp, and everything above - the
# whole first install, several real sessions, the audit searches, and an entire rotation
# onto a DIFFERENT key service - has run without it making one KMS call. Asserted rather
# than read off a log afterwards, because an eager future change (resolving a CA's public
# key at startup for some new health probe, say) would move these counts and nothing else
# in the suite would notice.
# The redirect's only runtime trace. Once the process is up an endpoint override is
# otherwise invisible - no field on the CA, nothing in the certificates it signs - so an
# operator inspecting a running Control Plane has no other way to learn that its KMS calls,
# and the credentials signing them, are going somewhere the region did not choose. A startup
# line nobody ever checks is indistinguishable from one that was never emitted, which is why
# this is asserted rather than left for a human to notice.
assert_kms_endpoint_override_is_logged() {
  grep -q "AWS KMS calls are redirected to $KMS_ENDPOINT by sessionlayer.ca.aws.endpoint-override" "$WORKDIR/cp.log" \
    || die "the Control Plane logged no warning that its KMS endpoint is overridden - the redirect would leave no runtime trace at all; see $WORKDIR/cp.log"
  grep -q "Plaintext HTTP is permitted on it." "$WORKDIR/cp.log" \
    || die "the endpoint-override warning does not record that plaintext HTTP is permitted, which this run has enabled; see $WORKDIR/cp.log"
  ok "the Control Plane warned at startup that its KMS endpoint is overridden to $KMS_ENDPOINT, and that plaintext is permitted on it"
}

assert_kms_untouched_before_rotation() {
  local signs pubkeys
  signs="$(kms_sign_count)"
  pubkeys="$(kms_get_public_key_count)"
  [[ "$signs" -eq 0 ]] \
    || die "KMS was asked to sign $signs time(s) before the session CA was ever rotated onto it"
  [[ "$pubkeys" -eq "$KMS_BASELINE_GETPUBKEY" ]] \
    || die "KMS served $((pubkeys - KMS_BASELINE_GETPUBKEY)) unexpected GetPublicKey call(s) before the session CA was rotated onto it (baseline $KMS_BASELINE_GETPUBKEY, now $pubkeys)"
  ok "the Control Plane made zero KMS calls while configured for KMS but not yet rotated onto it (0 signatures; $KMS_BASELINE_GETPUBKEY GetPublicKey, all the harness's own)"
}

# Adoption is a ROTATION for the same reason it is on Key Vault: a KMS-held private key
# cannot be imported, so the CA moves onto a new key rather than migrating its old one,
# with the trust-distribution consequences that follow (redistribute_trust_for_kms_ca).
#
# The CA rotated here is already on Key Vault, so this is a key-service-to-key-service
# rotation rather than local -> KMS, and that is the stronger claim: no part of the path
# can be satisfied by a database-held private key that was simply left in place, because
# there has not been one since the Key Vault rotation above.
adopt_session_ca_onto_kms() {
  # Read before the operator phase opens - docker is deliberately unavailable inside one,
  # and this is a harness assertion rather than anything an operator does.
  KMS_PUBKEYS_BEFORE_ADOPTION="$(kms_get_public_key_count)"
  operator_step "rotate the session CA onto AWS KMS" rest-only
  local D="$WORKDIR/kms" session_ca_id rotated backend state ref pubkey fp outgoing drain code
  mint_admin_token

  # The kind's outgoing CA - the local key, outgoing since the Key Vault promotion - is
  # retired before the session CA rotates again. A normal drain waits until certificates
  # the key signed can no longer be valid: 5 minutes for the session CA, counted from its
  # demotion. The run gets here sooner than that, so the drain the Control Plane refuses
  # (409) is followed by a forced one rather than five idle minutes; no live session holds
  # a certificate from that key by now.
  outgoing="$(ca_id_in_state session outgoing)"
  [[ -n "$outgoing" ]] || die "no outgoing session CA after the Key Vault promotion: $(api_ok GET /v1/cas)"
  drain="$(api POST "/v1/cas/$outgoing/drain")"; code="$(tail -1 <<<"$drain")"
  if [[ "$code" == 409 ]]; then
    drain="$(api_ok POST "/v1/cas/$outgoing/drain" "$(json force %true)")"
  else
    [[ "$code" == 2?? ]] || die "draining the outgoing session CA failed (HTTP $code): $(sed '$d' <<<"$drain")"
    drain="$(sed '$d' <<<"$drain")"
  fi
  [[ "$(json_get "$drain" rotationState)" == expired ]] || die "the drained session CA is not expired: $drain"

  session_ca_id="$(ca_id_in_state session active)"
  [[ -n "$session_ca_id" ]] || die "no active session CA found to rotate (GET /v1/cas)"

  rotated="$(api_ok POST "/v1/cas/$session_ca_id/rotate" "$(json backend aws_kms keyReference "$KMS_KEY_ARN")")"
  backend="$(json_get "$rotated" backend)"
  state="$(json_get "$rotated" rotationState)"
  ref="$(json_get "$rotated" keyReference)"
  [[ "$backend" == aws_kms ]] || die "rotate did not move the backend to aws_kms: $rotated"
  [[ "$state" == incoming ]] || die "the rotated CA is not incoming: $rotated"
  [[ "$ref" == "$KMS_KEY_ARN" ]] || die "the rotated CA's keyReference is not the KMS key ARN: $ref vs $KMS_KEY_ARN"
  KMS_SESSION_CA_ID="$(json_get "$rotated" id)"

  pubkey="$(api_ok GET /v1/cas/session/public-key)"
  [[ "$(ca_trusted_key session incoming publicKeySpkiDer)" == "$KMS_PUBKEY_SPKI_B64" ]] \
    || die "the CP does not export the KMS key's public half as the incoming session CA: $pubkey"
  [[ "$(json_get "$pubkey" publicKeySpkiDer)" != "$KMS_PUBKEY_SPKI_B64" ]] \
    || die "the incoming KMS key is already the active session CA; nothing may sign with it before it is promoted"
  KMS_SESSION_CA_LINE="$(ca_trusted_key session incoming opensshPublicKey)"
  printf '%s\n' "$KMS_SESSION_CA_LINE" > "$D/session_ca.line"
  fp="$(ssh-keygen -lf "$D/session_ca.line" | awk '{print $2}')"
  [[ "$fp" == "$(ca_trusted_key session incoming fingerprint)" ]] \
    || die "the served fingerprint does not match the served KMS-backed key: $fp vs $(ca_trusted_key session incoming fingerprint)"
  ! grep -qi 'PRIVATE' <<<"$pubkey" || die "the CA public-key response contained private key material"
  ok "session CA rotated onto AWS KMS over REST, as the incoming CA, after the outgoing local CA was drained (backend=$backend keyReference=$ref, fingerprint $fp)"
}

redistribute_trust_for_kms_ca() {
  operator_step "redistribute trust for the KMS-backed session CA"
  [[ -n "${KMS_SESSION_CA_LINE:-}" ]] \
    || die "no KMS-backed session CA line was exported; the node would trust nothing new"
  printf '%s\n' "$KMS_SESSION_CA_LINE" | docker exec -i "$NODE_CONTAINER" sh -c 'cat >> /etc/ssh/trusted_user_ca.pub' \
    || die "could not append the KMS-backed CA to the node's TrustedUserCAKeys"
  docker exec "$NODE_CONTAINER" sh -c 'kill -HUP 1' \
    || die "could not SIGHUP the node's sshd after trust redistribution"
  ok "node now trusts the KMS-backed session CA as well (appended; sshd SIGHUP'd)"
}

promote_kms_session_ca() {
  operator_step "promote the KMS-backed session CA"
  mint_admin_token
  promote_ca "$KMS_SESSION_CA_ID" "KMS-backed session CA"
  [[ "$(json_get "$(api_ok GET /v1/cas/session/public-key)" publicKeySpkiDer)" == "$KMS_PUBKEY_SPKI_B64" ]] \
    || die "after its promotion the CP does not export the KMS key as the active session CA"
  ok "the KMS-backed session CA is active; the Key-Vault-backed CA is outgoing"
}

# The headline claim of this leg: a real SSH session, through the real Gateway, to the real
# node, whose inner-leg certificate was signed by a CA key held in KMS.
#
# Success alone is not the proof - a Control Plane that quietly kept signing with a key it
# already held would look identical from the client's side - so the load-bearing assertions
# are two counters read from the request log of the KMS endpoint itself: the adoption
# GetPublicKey (the single read this seam performs) and a successful Sign across the session.
#
# There is a second, weaker argument available here - the Key Vault double is already
# stopped by the time this runs, so a session that succeeds cannot be vault-signed - and it
# is deliberately NOT what this turns on. That argument is a property of the order the
# scenarios happen to run in, which the next person to add a scenario is free to change
# without ever reading this comment. The counters are a property of what KMS was actually
# asked to do, so they keep meaning the same thing in any order.
assert_kms_backed_session() {
  local before after pubkeys
  pubkeys="$(kms_await_count kms_get_public_key_count $((KMS_PUBKEYS_BEFORE_ADOPTION + 1)))" \
    || die "KMS records no GetPublicKey across the rotation (still $KMS_PUBKEYS_BEFORE_ADOPTION) - the adopted CA's public half came from somewhere other than KMS"
  before="$(kms_sign_count)"
  run_session
  after="$(kms_await_count kms_sign_count $((before + 1)))" \
    || die "the KMS request log records no successful Sign across the session ($before -> $after) - the inner-leg certificate was not signed in KMS"
  ok "KMS-backed session ran on the real node; KMS's sign count increased ($before -> $after) and its adoption read is recorded ($KMS_PUBKEYS_BEFORE_ADOPTION -> $pubkeys)"
}

# The guard the whole backend rests on: every signature KMS returns is verified locally
# against the pinned public key before it is trusted, which is what turns "the KMS key is
# pinned" from a documented intent into an enforced one. A permanent scenario, run every
# time, so it is proven at the real network and JVM boundary rather than by a unit test
# over a mocked client - the Azure backend's equivalent is permanent for the same reason,
# and the two guards protect the same property.
#
# The fault is injected by re-creating local-kms with a seed file that imports a freshly
# generated keypair under the pinned key id: the pinned ARN now names a DIFFERENT keypair,
# so the reference the CA is anchored to resolves, and answers, and signs - with the wrong
# key. Against real KMS this is the shape an alias repoint
# produces, which is why the key-reference grammar refuses aliases outright; here it is the
# nearest faithful reproduction, because KMS asymmetric key material never rotates in place.
#
# Note what is deliberately NOT the discriminator. The session fails, but so does an
# ungranted login. KMS is reached and does sign, so an unchanged sign count would prove
# nothing either - the count going UP is what separates this from the unreachable case
# below. What identifies the pinned-key check as the thing that refused is the cp.log grep,
# and here that grep is load-bearing rather than corroborating.
assert_kms_wrong_key_rejected() {
  log "flipping the pinned KMS ARN onto different key material; a NEW session must be refused and no certificate issued"
  local pinned_arn="$KMS_KEY_ARN" pinned_spki="$KMS_PUBKEY_SPKI_B64" key_id="${KMS_KEY_ARN##*/}"

  # A new container starts with an empty key store, so the seed is the only key it holds.
  # The request log in front of it is untouched by the swap.
  local seed="$WORKDIR/kms/impostor-seed.yaml"
  openssl ecparam -name prime256v1 -genkey -noout -out "$WORKDIR/kms/impostor.pem" 2>/dev/null \
    || die "could not generate the impostor P-256 key"
  {
    printf 'Keys:\n  Asymmetric:\n    Ecc:\n      - Metadata:\n'
    printf '          KeyId: %s\n          KeyUsage: SIGN_VERIFY\n' "$key_id"
    printf '          Description: impostor for the pinned-key check\n        PrivateKeyPem: |\n'
    sed 's/^/          /' "$WORKDIR/kms/impostor.pem"
  } > "$seed"
  kms_run_container "$seed"
  kms_wait_ready
  kms_read_public_key

  [[ "$KMS_KEY_ARN" == "$pinned_arn" ]] \
    || die "the impostor key did not take the pinned ARN ($KMS_KEY_ARN vs $pinned_arn) - the CA is no longer pointed at it, so this scenario would prove nothing"
  [[ "$KMS_PUBKEY_SPKI_B64" != "$pinned_spki" ]] \
    || die "the re-created key carries the SAME public key as the pinned one - no fault was injected and this scenario would prove nothing"

  # Read after the swap, so the count below can only move for a Sign made against the
  # impostor.
  local before_signs after_signs before_sessions out rc=0
  before_signs="$(kms_sign_count)"
  mint_admin_token
  before_sessions="$(session_ids)"

  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo WRONGKEY_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "a session SUCCEEDED while KMS was signing with the WRONG key: $out"
  grep -q WRONGKEY_SHOULD_NOT_RUN <<<"$out" && die "the command RAN while KMS was signing with the wrong key: $out"

  after_signs="$(kms_await_count kms_sign_count $((before_signs + 1)))" \
    || die "KMS was never asked to sign ($before_signs -> $after_signs) - the session failed before reaching it, so this run says nothing about the pinned-key check"

  # LOAD-BEARING, unlike the same-shaped grep in assert_kms_fail_closed: there the container
  # is stopped and the flat sign count independently proves KMS was never reached, so the log
  # line only corroborates. Here the session genuinely fails AND KMS genuinely signs, so
  # nothing else tells "the pinned-key check caught it" apart from "the session failed for an
  # unrelated reason". The string is owned by ControlPlane's AwsKmsSigner and is known to
  # drift; the message around it carries an account-redacted ARN
  # (arn:aws:kms:<region>:***:key/<id>), so match the reason and never a full ARN. If this
  # ever starts failing, re-read that class fresh before assuming the guard broke.
  grep -q "returned signature does not verify against the pinned public key" "$WORKDIR/cp.log" \
    || die "cp.log shows no pinned-key verification failure - the session failed, but this scenario cannot tell whether the guard caught it or something unrelated did"

  mint_admin_token
  local sid
  sid="$(new_session_id "$before_sessions")"
  [[ -n "$sid" ]] || die "the wrong-key attempt produced no new session to check for an issued certificate"
  [[ "$(certificate_issued_for_session "$sid")" == no ]] \
    || die "a certificate WAS issued for session $sid even though KMS signed with the wrong key"
  ok "the wrong-key session was refused (KMS signed, $before_signs -> $after_signs; the pinned-key check rejected it; no certificate issued for session $sid)"

  log "restoring KMS to a key the CA can be rotated onto, and proving a normal session still runs"
  kms_create_key
  adopt_session_ca_onto_kms
  redistribute_trust_for_kms_ca
  promote_kms_session_ca
  assert_kms_backed_session
  ok "a normal session succeeded immediately after restoring KMS to a correctly-pinned key"
}

# The most important behavioural requirement of the KMS backend: an unreachable KMS must
# NEVER fall back to local signing. KMS is stopped outright (kms_stop), so the SDK gets a
# connection refused rather than a slow timeout. A bare rc!=0 is not what this scenario
# turns on - an ungranted login or a wrong node name produces one too - the two checks
# below are, and each is judged against a party other than the ssh client: KMS's request
# log, whose sign count cannot move while KMS is down, and whether a certificate was
# actually issued for the session the attempt created (see certificate_issued_for_session;
# NOT "did a recording appear", which happens regardless of the inner leg's outcome).
assert_kms_fail_closed() {
  log "stopping KMS; a NEW session on the KMS-backed CA must fail closed, never fall back to local"
  local before_signs before_sessions out rc=0
  before_signs="$(kms_sign_count)"
  mint_admin_token
  before_sessions="$(session_ids)"

  kms_stop
  # The request log is a file on the host, so it outlives the stopped (or pruned)
  # container. It must already hold this run's earlier calls, or the flat count below
  # would be reading nothing rather than reading no new signature.
  [[ -s "$KMS_REQUEST_LOG" ]] || die "the KMS request log is empty - the counter below would have nothing to read"

  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo KMSDOWN_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "a session SUCCEEDED with KMS stopped (fail-OPEN): $out"
  grep -q KMSDOWN_SHOULD_NOT_RUN <<<"$out" && die "the command RAN with KMS stopped - fail-open: $out"

  local after_signs
  after_signs="$(kms_sign_count)"
  [[ "$after_signs" -eq "$before_signs" ]] \
    || die "KMS's sign count moved ($before_signs -> $after_signs) while its container was stopped - impossible unless something else is signing"

  mint_admin_token
  local sid
  sid="$(new_session_id "$before_sessions")"
  [[ -n "$sid" ]] || die "the KMS-down attempt produced no new session to check for an issued certificate"
  [[ "$(certificate_issued_for_session "$sid")" == no ]] \
    || die "a certificate WAS issued for session $sid even though KMS was stopped"

  grep -q "KMS signing failed for key" "$WORKDIR/cp.log" \
    || die "cp.log shows no KMS-specific signing failure (corroborating check) - the session failed, but not visibly for the KMS reason"
  ok "with KMS stopped, the new session failed closed (rc=$rc); sign count unchanged ($before_signs); no certificate issued for session $sid; the Control Plane never fell back to local"

  restore_kms_and_run_a_session
}

# Without this, "the session failed" cannot be told apart from "the harness broke", which
# is the same reason the Key Vault leg restores its double and runs a session immediately
# after faulting it.
#
# Recovery here is a second adoption onto a fresh key, which is what the loss of a real KMS
# key would force an operator to perform - and what a pruned container, re-created with an
# empty key store, forces here. Every assertion is the same function the first adoption
# used, so a recovery that only half worked fails identically.
restore_kms_and_run_a_session() {
  log "restarting KMS and re-adopting: this leg has to end able to run a normal session, or the failure above proves nothing"
  kms_restart_with_fresh_key
  adopt_session_ca_onto_kms
  redistribute_trust_for_kms_ca
  promote_kms_session_ca
  assert_kms_backed_session
  operator_flow_end
  ok "KMS recovered: a fresh key was adopted over REST and a normal session ran on it"
}

# ── Two Control Plane replicas on one database (W-63, Q-6). A lock or quarantine an operator
# creates on one replica has to reach a Gateway whose lock feed is served by the other: a
# replica pushes its own writes at once, and every stream also gets a database resync at least
# every 10 s, which is what carries a write made elsewhere. Replica B starts with the same
# configuration as A, and the Gateway is re-pointed at a load balancer (cp-lb/failover_proxy.py)
# that sends every connection to B while B is up. The operator's REST calls go to A. The load
# balancer's log shows which replica each Gateway connection reached, so "the Gateway streams
# from B" is checked, not assumed.
start_cp_replica_behind_lb() {
  log "replicas: starting Control Plane replica B on the same database (mTLS :$FS_CP_B_MTLS_PORT, REST :$FS_CP_B_REST_PORT)"
  launch_cp "$FS_CP_B_MTLS_PORT" "$FS_CP_B_REST_PORT" "$WORKDIR/cp-b.log"
  CP_B_PID="$LAUNCHED_CP_PID"
  await_cp_healthy "$CP_REST_B" "$CP_B_PID" "$WORKDIR/cp-b.log"

  python3 "$SCRIPT_DIR/cp-lb/failover_proxy.py" "$FS_CP_LB_PORT" "$WORKDIR/cp-lb.log" \
    "127.0.0.1:$FS_CP_B_MTLS_PORT" "127.0.0.1:$FS_CP_MTLS_PORT" >> "$WORKDIR/cp-lb.err" 2>&1 &
  CP_LB_PID=$!; PIDS+=("$CP_LB_PID")
  local deadline=$((SECONDS + 30))
  until (exec 3<>"/dev/tcp/127.0.0.1/$FS_CP_LB_PORT") 2>/dev/null; do
    kill -0 "$CP_LB_PID" 2>/dev/null || die "the replica load balancer exited: $(cat "$WORKDIR/cp-lb.err")"
    [[ $SECONDS -lt $deadline ]] || die "the replica load balancer never listened on :$FS_CP_LB_PORT"
    sleep 1
  done

  log "replicas: re-pointing the Gateway at the load balancer (B first, then A)"
  kill -TERM "$GW_PID" 2>/dev/null || true
  deadline=$((SECONDS + 60))
  while kill -0 "$GW_PID" 2>/dev/null; do
    [[ $SECONDS -lt $deadline ]] || die "the Gateway did not stop for the re-point"
    sleep 1
  done
  sed -i "s#\"cp_mtls_endpoint\": \"[^\"]*\"#\"cp_mtls_endpoint\": \"https://127.0.0.1:$FS_CP_LB_PORT\"#" "$WORKDIR/gateway.json"
  grep -q "\"cp_mtls_endpoint\": \"https://127.0.0.1:$FS_CP_LB_PORT\"" "$WORKDIR/gateway.json" \
    || die "gateway.json was not re-pointed at the load balancer"
  : > "$WORKDIR/cp-lb.log"
  restart_gateway
  assert_gateway_reaches_only_replica_b
  ok "replicas: replica B is up on the shared database, and the Gateway's Control Plane traffic reaches B only"
}

assert_gateway_reaches_only_replica_b() {
  grep -q " -> 127.0.0.1:$FS_CP_B_MTLS_PORT$" "$WORKDIR/cp-lb.log" \
    || die "the load balancer shows no Gateway connection to replica B:\n$(cat "$WORKDIR/cp-lb.log")"
  ! grep -qv " -> 127.0.0.1:$FS_CP_B_MTLS_PORT$" "$WORKDIR/cp-lb.log" \
    || die "a Gateway connection reached something other than replica B:\n$(grep -v " -> 127.0.0.1:$FS_CP_B_MTLS_PORT$" "$WORKDIR/cp-lb.log")"
}

# Starts a session that prints $1 once it is live, then holds; sets LIVE_PID.
start_live_session() {
  local marker="$1" out="$2" deadline
  ssh_attempt "$NODE_LOGIN" "$NODE_NAME" "echo $marker; sleep 600" > "$out" 2>&1 &
  LIVE_PID=$!
  deadline=$((SECONDS + 60))
  until grep -q "$marker" "$out" 2>/dev/null; do
    kill -0 "$LIVE_PID" 2>/dev/null || die "the session ended before it was live: $(cat "$out")"
    [[ $SECONDS -lt $deadline ]] || die "the session never went live: $(cat "$out")"
    sleep 1
  done
}

# Waits for the session started by start_live_session to end; prints the seconds since $2.
await_live_session_end() {
  local what="$1" since="$2" limit="$3"
  while kill -0 "$LIVE_PID" 2>/dev/null; do
    [[ $((SECONDS - since)) -le $limit ]] \
      || die "$what: the live session was still running $((SECONDS - since))s later, past the ${limit}s bound"
    sleep 1
  done
  printf '%s' "$((SECONDS - since))"
}

# A new session is refused while the deny is in force...
assert_new_session_refused() {
  local what="$1" out rc=0
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "$what: a NEW session succeeded: $out"
  ! grep -q SHOULD_NOT_RUN <<<"$out" || die "$what: the command RAN: $out"
}

# ...and succeeds again within $2 seconds of its release. Each attempt starts a client
# container, so the bound sits above the 10s resync by a few attempts' worth.
await_new_session_allowed() {
  local what="$1" limit="$2" since=$SECONDS out
  until out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo ALLOWED_AGAIN')" && grep -q ALLOWED_AGAIN <<<"$out"; do
    [[ $((SECONDS - since)) -le $limit ]] \
      || die "$what: a new session was still refused $((SECONDS - since))s after the release: $out"
    sleep 2
  done
}

assert_lock_across_replicas() {
  log "replicas: a node lock created on replica A must end a live session on the Gateway streaming from replica B within 15s"
  local D="$WORKDIR" created lock_id since
  mint_admin_token
  start_live_session "LOCK_LIVE_$$" "$D/lock-session.out"
  since=$SECONDS
  created="$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"nodeIds": [sys.argv[1]]}, "reason": "fullstack: lock created on replica A"}))' "$NODE_ID")")"
  lock_id="$(json_get "$created" id)"
  [[ -n "$lock_id" ]] || die "POST /v1/locks returned no id: $created"
  HA_LOCK_TEARDOWN_SECS="$(await_live_session_end "lock on replica A" "$since" 15)"
  assert_new_session_refused "lock on replica A"

  api_ok DELETE "/v1/locks/$lock_id" >/dev/null
  await_new_session_allowed "lock released on replica A" 20
  assert_gateway_reaches_only_replica_b
  ok "replicas: the lock created on replica A ended the live session on the Gateway streaming from replica B in ${HA_LOCK_TEARDOWN_SECS}s, refused a new one, and its release on A let sessions through again"
}

assert_quarantine_across_replicas() {
  log "replicas: quarantining the node on replica A (existingSessions=kill) must end its live session through replica B within 15s"
  local D="$WORKDIR" since
  mint_admin_token
  start_live_session "QUARANTINE_LIVE_$$" "$D/quarantine-session.out"
  since=$SECONDS
  api_ok POST "/v1/nodes/$NODE_ID/quarantine" \
    "$(json reason "fullstack: quarantine on replica A" existingSessions kill)" >/dev/null
  HA_QUARANTINE_TEARDOWN_SECS="$(await_live_session_end "quarantine on replica A" "$since" 15)"
  assert_new_session_refused "quarantine on replica A"

  api_ok DELETE "/v1/nodes/$NODE_ID/quarantine" >/dev/null
  await_new_session_allowed "quarantine released on replica A" 20
  assert_gateway_reaches_only_replica_b
  ok "replicas: the quarantine on replica A ended the live session through replica B in ${HA_QUARANTINE_TEARDOWN_SECS}s, refused a new one, and its release on A let sessions through again"
}

# ── NFR-1 / W-66: losing one Control Plane replica drops no session and blocks no new one.
# Replica B, which the Gateway's lock feed and RPCs reach, is killed outright with a session
# live. The session must keep running; a new session must establish within 10s, through the
# load balancer's fallback to A; and a lock created on A, the survivor, must still tear down
# the session that started while the Gateway was streaming from B. This also leaves a single
# replica for the cases after it: the CP-down case kills A and expects nothing left to answer.
# What the Gateway's lock feed and teardown paths logged, and what replica A holds, for a
# failure of the leg below.
replica_kill_diagnostics() {
  printf -- '--- gateway.log (lock feed and teardowns) ---\n'
  grep -E 'lock_snapshot|lock_added|lock_removed|lock_feed|torn|terminat|grant_expired|idle_timeout|session_deadline|policy_denied' \
    "$WORKDIR/gateway.log" | tail -25
  printf -- '--- active locks on replica A ---\n'
  api GET /v1/locks | sed '$d'
  printf -- '\n--- load balancer ---\n'
  tail -15 "$WORKDIR/cp-lb.log"
}

assert_cp_replica_kill() {
  log "replicas: killing replica B with a session live; it must continue, new sessions must establish within 10s, and a lock on A must still reach it"
  local D="$WORKDIR" killed before_ticks after_ticks created lock_id since out
  mint_admin_token
  ssh_attempt "$NODE_LOGIN" "$NODE_NAME" \
    "echo KILL_LIVE_$$; i=0; while [ \$i -lt 600 ]; do echo tick\$i; i=\$((i+1)); sleep 1; done" \
    > "$D/replica-kill-session.out" 2>&1 &
  LIVE_PID=$!
  local deadline=$((SECONDS + 60))
  until grep -q "KILL_LIVE_$$" "$D/replica-kill-session.out" 2>/dev/null; do
    kill -0 "$LIVE_PID" 2>/dev/null || die "the session ended before it was live: $(cat "$D/replica-kill-session.out")"
    [[ $SECONDS -lt $deadline ]] || die "the session never went live: $(cat "$D/replica-kill-session.out")"
    sleep 1
  done
  assert_gateway_reaches_only_replica_b

  kill -KILL "$CP_B_PID" 2>/dev/null || die "could not kill replica B"
  killed=$SECONDS
  while kill -0 "$CP_B_PID" 2>/dev/null; do sleep 0.2; done
  ! curl -sf "$CP_REST_B/v1/healthz" >/dev/null 2>&1 || die "replica B still answers after the kill"
  before_ticks="$(grep -c '^tick' "$D/replica-kill-session.out" || true)"

  until out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo AFTER_KILL_OK')" && grep -q AFTER_KILL_OK <<<"$out"; do
    [[ $((SECONDS - killed)) -le 10 ]] \
      || die "no new session established within 10s of losing replica B: $out"
    sleep 1
  done
  HA_KILL_NEW_SESSION_SECS=$((SECONDS - killed))
  grep -q " -> 127.0.0.1:$FS_CP_MTLS_PORT$" "$WORKDIR/cp-lb.log" \
    || die "the new session established, but no Gateway connection reached replica A:\n$(cat "$WORKDIR/cp-lb.log")"

  sleep 5
  kill -0 "$LIVE_PID" 2>/dev/null \
    || die "the session live on the killed replica's Gateway ended: $(tail -5 "$D/replica-kill-session.out")\n$(replica_kill_diagnostics)"
  after_ticks="$(grep -c '^tick' "$D/replica-kill-session.out" || true)"
  [[ "$after_ticks" -gt "$before_ticks" ]] \
    || die "the live session stopped producing output after the kill ($before_ticks -> $after_ticks ticks)"

  since=$SECONDS
  created="$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"nodeIds": [sys.argv[1]]}, "reason": "fullstack: lock on the surviving replica"}))' "$NODE_ID")")"
  lock_id="$(json_get "$created" id)"
  [[ -n "$lock_id" ]] || die "POST /v1/locks returned no id: $created"
  HA_KILL_LOCK_TEARDOWN_SECS="$(await_live_session_end "lock on the surviving replica" "$since" 15)"
  api_ok DELETE "/v1/locks/$lock_id" >/dev/null
  await_new_session_allowed "lock released on the surviving replica" 20
  ok "replicas: with replica B killed, the live session kept running ($before_ticks -> $after_ticks ticks), a new session established in ${HA_KILL_NEW_SESSION_SECS}s through replica A, and a lock on A ended the session in ${HA_KILL_LOCK_TEARDOWN_SECS}s"
}

# ── FR-AUTH-1 / FR-AUTH-5 (W-73): the one-time-passcode rung of the outer-leg ladder,
# through the real Control Plane. An operator issues an OTP over REST; a stock OpenSSH client
# that offers no key answers the Gateway's keyboard-interactive prompt with it, through
# SSH_ASKPASS as a user typing it would, and the session runs. The same passcode is refused the
# second time: it is single-use. A passcode that does not resolve falls through to the device
# flow, which waits for a browser approval that never comes here, so the attempt is bounded by
# `timeout` ($3 seconds) and the refusal is read from the Gateway's own record instead.
otp_attempt() {
  docker run --rm --network host -e SL_OTP="$1" --entrypoint sh "$CLIENT_IMAGE" -c "
    printf '#!/bin/sh\necho \"\$SL_OTP\"\n' > /askpass.sh && chmod 755 /askpass.sh && \
    SSH_ASKPASS=/askpass.sh SSH_ASKPASS_REQUIRE=force timeout ${3:-60} \
      ssh -p $FS_GW_SSH_PORT -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$2' < /dev/null" 2>&1
}

# gateway.log with the ANSI styling the Gateway puts around field names removed, so a
# `key=value` field can be matched.
gateway_log_plain() {
  sed -E "s/$(printf '\033')\[[0-9;]*m//g" "$WORKDIR/gateway.log"
}

assert_otp_login() {
  log "OTP: issue a one-time passcode over REST and log in with it, offering no key"
  local issued otp out rc=0 before after marker="OTP_LOGIN_$$"
  mint_admin_token
  issued="$(api_ok POST /v1/otp "$(json identity "$CLIENT_IDENTITY" \
    allowedPrincipals "%$(json_list "$NODE_LOGIN")" ttlSeconds %300)")"
  otp="$(json_get "$issued" otp)"
  [[ -n "$otp" ]] || die "POST /v1/otp returned no passcode: $issued"

  before="$(gateway_log_plain | grep -c 'method=Otp' || true)"
  out="$(otp_attempt "$otp" "echo $marker")" \
    || die "an OTP login with a freshly issued passcode failed:\n$out\n--- gateway.log ---\n$(tail -20 "$WORKDIR/gateway.log")"
  grep -q "$marker" <<<"$out" || die "the OTP session did not run the command: $out"
  after="$(gateway_log_plain | grep -c 'method=Otp' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the session ran, but gateway.log records no OTP authentication for it - another method let it in"

  before="$(gateway_log_plain | grep -c 'OTP did not resolve' || true)"
  out="$(otp_attempt "$otp" 'echo OTP_REPLAY_SHOULD_NOT_RUN' 20)" || rc=$?
  [[ $rc -ne 0 ]] || die "the same OTP authenticated a second time: $out"
  ! grep -q OTP_REPLAY_SHOULD_NOT_RUN <<<"$out" || die "a replayed OTP ran a command: $out"
  after="$(gateway_log_plain | grep -c 'OTP did not resolve' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the replay was not let in, but gateway.log does not show the Control Plane refusing the passcode"
  ok "OTP: a passcode issued over REST logged a key-less client in through keyboard-interactive, and the Control Plane refused the same passcode on reuse"
}

# A client that offers one key and its certificate and nothing else: publickey only, so no
# other rung can let it in. `timeout` ($4 seconds) bounds a refused attempt.
user_cert_attempt() {
  docker run --rm --network host -v "$1:/mnt/k:ro" -v "$2:/mnt/k-cert.pub:ro" --entrypoint sh "$CLIENT_IMAGE" -c "
    cp /mnt/k /root/k && cp /mnt/k-cert.pub /root/k-cert.pub && chmod 600 /root/k && \
    timeout ${4:-60} ssh -p $FS_GW_SSH_PORT -i /root/k -o CertificateFile=/root/k-cert.pub -o IdentitiesOnly=yes \
      -o SecurityKeyProvider=$SK_PROVIDER -o PreferredAuthentications=publickey -o BatchMode=yes \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
      '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$3' < /dev/null" 2>&1
}

# The user's side: sign their own public key on a mount's user role with their own token.
vault_sign_user_key() {
  local token="$1" mount="$2" pub="$3" out="$4" resp
  resp="$(vault_call "$token" POST "$mount/sign/users" "$(json public_key "$(cat "$pub")" \
    valid_principals "$NODE_LOGIN" cert_type user)")" || die "Vault refused to sign the user's key on $mount"
  json_get "$(json_get "$resp" data)" signed_key > "$out"
  [[ -s "$out" ]] || die "Vault's sign answer on $mount carried no certificate: $resp"
}

usercert_resolutions() {
  api_ok GET "/v1/audit-events?action=usercert.resolve&outcome=success&actor=$1" \
    | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("items") or []))'
}

# ── FR-AUTH-1/FR-AUTH-5: the user-certificate rung, with the user-facing CA backed by Vault.
# The operator mounts an SSH engine with its own CA key and a role users sign their own keys
# on (vault_user_ca_mount), and moves the user-facing CA onto it over REST; the CP must then
# serve the mount's key as the user CA. A user logs in to Vault with userpass and signs a
# fresh key that was never pinned. Vault writes the key id (userpass-<name>); the CP maps it
# to the identity through sessionlayer.ca.vault.user-cert.key-id-pattern.
#
# The same certificate is refused before the adoption and accepted after it, so the adoption
# is what made it trusted. With it, the Gateway must record the UserCert method for the
# mapped identity and the CP its usercert.resolve. A certificate for the same key from a
# second mount on the same Vault is still refused: trust is the adopted mount's key, not the
# Vault server.
assert_vault_user_cert_login() {
  log "user certificate: a user signs their own key in Vault, which backs the user-facing CA, and logs in with it"
  local D="$WORKDIR/vault" password user_token listing user_ca_id rotated served vault_line outgoing
  local before after resolved_before out rc marker="USERCERT_LOGIN_$$"

  vault_user_ca_mount "$VAULT_USER_MOUNT"
  vault_user_ca_mount "$VAULT_UNTRUSTED_MOUNT"
  vault_admin POST sys/auth/userpass '{"type":"userpass"}' >/dev/null
  vault_admin POST sys/policies/acl/fs-user-sign "$(json policy \
    "path \"$VAULT_USER_MOUNT/sign/users\" { capabilities = [\"update\"] }
path \"$VAULT_UNTRUSTED_MOUNT/sign/users\" { capabilities = [\"update\"] }")" >/dev/null
  password="$(openssl rand -hex 16)"
  vault_admin POST "auth/userpass/users/$CLIENT_IDENTITY" \
    "$(json password "$password" token_policies "%$(json_list fs-user-sign)")" >/dev/null
  user_token="$(vault_call "" POST "auth/userpass/login/$CLIENT_IDENTITY" "$(json password "$password")" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])')" \
    || die "the user could not log in to Vault"
  VAULT_USER_TOKEN="$user_token"

  rm -f "$D/user_key" "$D/user_key.pub"; ssh-keygen -t ed25519 -N '' -f "$D/user_key" -q
  vault_sign_user_key "$user_token" "$VAULT_USER_MOUNT" "$D/user_key.pub" "$D/user_key-cert.pub"
  listing="$(ssh-keygen -Lf "$D/user_key-cert.pub")"
  grep -q "Key ID: \"userpass-$CLIENT_IDENTITY\"" <<<"$listing" \
    || die "Vault did not derive the key id from the user's login:\n$listing"
  [[ "$(awk '/Principals:/{p=1; next} p{print $1; exit}' <<<"$listing")" == "$NODE_LOGIN" ]] \
    || die "the certificate does not carry the node login as its principal:\n$listing"

  # Before the adoption the user-facing CA is still the Control Plane's local key.
  before="$(gateway_log_plain | grep -c 'user certificate did not resolve' || true)"
  rc=0; out="$(user_cert_attempt "$D/user_key" "$D/user_key-cert.pub" 'echo USERCERT_EARLY_SHOULD_NOT_RUN' 30)" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q USERCERT_EARLY_SHOULD_NOT_RUN <<<"$out" \
    || die "a Vault certificate logged in before the user-facing CA was moved onto Vault: $out"
  after="$(gateway_log_plain | grep -c 'user certificate did not resolve' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the early attempt was refused, but gateway.log does not show the Control Plane declining the certificate"

  operator_step "rotate the user-facing CA onto Vault" rest-only
  mint_admin_token
  user_ca_id="$(api_ok GET /v1/cas | python3 -c '
import json, sys
for ca in json.load(sys.stdin).get("items") or []:
    if ca.get("caKind") == "user" and ca.get("rotationState") == "active":
        print(ca["id"]); break')"
  [[ -n "$user_ca_id" ]] || die "no active user-facing CA found to rotate (GET /v1/cas)"
  rotated="$(api_ok POST "/v1/cas/$user_ca_id/rotate" \
    "$(json backend vault keyReference "$VAULT_USER_MOUNT/roles/users" algorithm ecdsa-p256)")"
  [[ "$(json_get "$rotated" backend)" == vault ]] || die "rotate did not move the user-facing CA onto vault: $rotated"
  [[ "$(json_get "$rotated" rotationState)" == incoming ]] || die "the rotated user-facing CA is not incoming: $rotated"
  [[ "$(json_get "$rotated" keyReference)" == "$VAULT_USER_MOUNT/roles/users" ]] \
    || die "the rotated user-facing CA does not name the Vault role: $rotated"
  vault_line="$(json_get "$(json_get "$(vault_admin GET "$VAULT_USER_MOUNT/config/ca")" data)" public_key | awk '{print $1, $2}')"
  served="$(ca_trusted_key user incoming opensshPublicKey | awk '{print $1, $2}')"
  [[ -n "$served" && "$served" == "$vault_line" ]] \
    || die "the CP does not export the Vault mount's key as the incoming user CA: '$served' vs '$vault_line'"
  # Nothing verifies user certificates but the Control Plane, so there is no trust to
  # distribute: promote at once, then drain the outgoing local key, which for the
  # user-facing kind needs no wait.
  promote_ca "$(json_get "$rotated" id)" "Vault-backed user-facing CA"
  served="$(json_get "$(api_ok GET /v1/cas/user/public-key)" opensshPublicKey | awk '{print $1, $2}')"
  [[ -n "$served" && "$served" == "$vault_line" ]] \
    || die "the CP does not serve the Vault mount's key as the active user CA: '$served' vs '$vault_line'"
  outgoing="$(ca_id_in_state user outgoing)"
  [[ -n "$outgoing" ]] || die "no outgoing user-facing CA after the promotion: $(api_ok GET /v1/cas)"
  [[ "$(json_get "$(api_ok POST "/v1/cas/$outgoing/drain")" rotationState)" == expired ]] \
    || die "the outgoing user-facing CA did not drain"
  operator_flow_end

  resolved_before="$(usercert_resolutions "$CLIENT_IDENTITY")"
  before="$(gateway_log_plain | grep 'method=UserCert' | grep -c "identity=$CLIENT_IDENTITY" || true)"
  out="$(user_cert_attempt "$D/user_key" "$D/user_key-cert.pub" "echo $marker")" \
    || die "a login with the Vault-issued certificate failed:\n$out\n--- gateway.log ---\n$(tail -20 "$WORKDIR/gateway.log")"
  grep -q "$marker" <<<"$out" || die "the certificate session did not run the command: $out"
  after="$(gateway_log_plain | grep 'method=UserCert' | grep -c "identity=$CLIENT_IDENTITY" || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the session ran, but gateway.log records no UserCert authentication as $CLIENT_IDENTITY - another method let it in"
  [[ "$(usercert_resolutions "$CLIENT_IDENTITY")" -gt "$resolved_before" ]] \
    || die "the CP recorded no successful usercert.resolve for $CLIENT_IDENTITY"

  vault_sign_user_key "$user_token" "$VAULT_UNTRUSTED_MOUNT" "$D/user_key.pub" "$D/user_key-untrusted-cert.pub"
  before="$(gateway_log_plain | grep -c 'user certificate did not resolve' || true)"
  rc=0; out="$(user_cert_attempt "$D/user_key" "$D/user_key-untrusted-cert.pub" 'echo USERCERT_UNTRUSTED_SHOULD_NOT_RUN' 30)" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q USERCERT_UNTRUSTED_SHOULD_NOT_RUN <<<"$out" \
    || die "a certificate from a Vault mount the CP does not trust logged in: $out"
  after="$(gateway_log_plain | grep -c 'user certificate did not resolve' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the untrusted certificate was refused, but gateway.log does not show the Control Plane declining it"
  ok "user certificate: refused before the user-facing CA moved onto Vault; after it, a key the user signed in Vault logged in as $CLIENT_IDENTITY (key id userpass-$CLIENT_IDENTITY) with no pin; a certificate from another mount on the same Vault was refused"
}

# ── FR-AUTH-5: FIDO2 user certificates. The user signs a security-key public key of each
# type in Vault - an ecdsa-sk and an ed25519-sk key on the software authenticator, touch
# required as a FIDO2 key is by default - and logs in with the certificate alone. The client
# must produce a FIDO assertion for the certificate's key, which the Gateway verifies; the
# CP resolves the certificate through the Vault-backed user CA (assert_vault_user_cert_login
# moved it there) to the identity it maps from the key id.
assert_sk_user_cert_login() {
  log "FIDO2 user certificate: security keys the user signed in Vault log in through the Vault-backed user CA"
  local D="$WORKDIR/fido2" type key listing marker before after resolved_before out rc
  mkdir -p "$D"
  [[ -n "$VAULT_USER_TOKEN" ]] || die "no Vault user token: the user-certificate leg must run first"
  for type in ecdsa-sk ed25519-sk; do
    key="$D/user-$type"
    enrol_security_key "$type" "$key"
    vault_sign_user_key "$VAULT_USER_TOKEN" "$VAULT_USER_MOUNT" "$key.pub" "$key-cert.pub"
    listing="$(ssh-keygen -Lf "$key-cert.pub")"
    grep -q "Type: sk-[a-z0-9-]*-cert-v01@openssh.com user certificate" <<<"$listing" \
      || die "Vault did not return a security-key certificate for the $type key:\n$listing"

    marker="SK_USERCERT_${type//-/_}_$$"
    mint_admin_token
    resolved_before="$(usercert_resolutions "$CLIENT_IDENTITY")"
    before="$(gateway_log_plain | grep 'method=UserCert' | grep -c "identity=$CLIENT_IDENTITY" || true)"
    out="$(user_cert_attempt "$key" "$key-cert.pub" "echo $marker")" \
      || die "a login with the $type user certificate failed:\n$out\n--- gateway.log ---\n$(tail -20 "$WORKDIR/gateway.log")"
    grep -q "$marker" <<<"$out" || die "the $type certificate session did not run the command: $out"
    after="$(gateway_log_plain | grep 'method=UserCert' | grep -c "identity=$CLIENT_IDENTITY" || true)"
    [[ "$after" -gt "$before" ]] \
      || die "the $type session ran, but gateway.log records no UserCert authentication as $CLIENT_IDENTITY"
    [[ "$(usercert_resolutions "$CLIENT_IDENTITY")" -gt "$resolved_before" ]] \
      || die "the CP recorded no successful usercert.resolve for the $type certificate"
  done

  # Without a touch: a key enrolled with no-touch-required signs without the user-presence
  # flag. Its certificate grants no no-touch-required extension, and the Gateway refuses such
  # a signature on every security-key path, as sshd does by default, before asking the CP.
  key="$D/user-ecdsa-sk-no-touch"
  enrol_security_key ecdsa-sk "$key" -O no-touch-required
  vault_sign_user_key "$VAULT_USER_TOKEN" "$VAULT_USER_MOUNT" "$key.pub" "$key-cert.pub"
  resolved_before="$(usercert_resolutions "$CLIENT_IDENTITY")"
  before="$(gateway_log_plain | grep -c 'sk_user_presence_missing' || true)"
  rc=0; out="$(user_cert_attempt "$key" "$key-cert.pub" 'echo SK_NO_TOUCH_SHOULD_NOT_RUN' 30)" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q SK_NO_TOUCH_SHOULD_NOT_RUN <<<"$out" \
    || die "a certificate for a security key that signed without a touch logged in: $out"
  after="$(gateway_log_plain | grep -c 'sk_user_presence_missing' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the no-touch certificate was refused, but gateway.log does not show the missing user presence"
  [[ "$(usercert_resolutions "$CLIENT_IDENTITY")" == "$resolved_before" ]] \
    || die "the CP resolved a certificate whose signature asserted no user presence"
  ok "FIDO2 user certificate: an ecdsa-sk and an ed25519-sk key, each signed by the user in Vault, logged in as $CLIENT_IDENTITY with the certificate and a FIDO assertion; a no-touch key's certificate was refused by the Gateway for missing user presence"
}

# ── The IdP-groups leg: SSH authorization by the Control Plane's own group snapshot ──
# Group membership for SSH comes from what the configured IdP asserted at the last sign-in
# of that identity the Control Plane saw - the sign-in that approves a device-flow login, or
# an IdP bearer on the REST API, as the Dashboard sends - and never from the Gateway. This
# leg points the Control Plane at an OpenID Provider double (idp/oidc_double.py) whose
# users' groups it fixes, and takes each path to a decision on the real data path:
#
#   1. a device-flow sign-in captures alice's groups, and a group allow lets her in
#   2. the same for mallory, whose second group a group deny refuses
#   3. carol's pin login is refused while her membership is missing, and allowed once an
#      IdP bearer has been presented for her
#   4. a group lock ends a member's live shell and spares a non-member's
#   5. a group lock naming a group nobody is in ends the shell of an identity whose
#      membership is unknown (the default stale policy, deny)
#   6. a snapshot going stale ends a live shell under an existing group lock, with no new
#      lock, and refuses new logins until a fresh sign-in
#
# What each user's membership was is asserted three ways: from GET /v1/group-snapshots,
# from the groups.snapshot.capture audit event (where it came from, and when the IdP
# asserted it) and from the authz.decision audit event (group_membership and the
# unknown-membership flags). Every teardown is asserted from the end reason GET
# /v1/sessions records.
#
# The Control Plane is restarted with OIDC enabled for this leg rather than from boot: the
# legs before it then run against exactly the Control Plane they always have, and
# end_groups_leg restarts it once more without any of it for the legs after. Step 6 needs
# its own restart regardless, for a snapshot TTL short enough to expire inside a run.

groups_identity() { printf '%s@%s' "$1" "$IDP_DOMAIN"; }

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# The OIDC configuration the leg runs the Control Plane with. $1 is the snapshot TTL, or
# empty for the default.
groups_cp_flags() {
  CP_EXTRA_FLAGS=(
    --sessionlayer.oidc.enabled=true
    "--sessionlayer.oidc.issuer=$IDP_ISSUER"
    "--sessionlayer.oidc.client-id=$IDP_CLIENT_ID"
    "--sessionlayer.oidc.client-secret=$IDP_CLIENT_SECRET"
    "--sessionlayer.oidc.redirect-uri=$CP_REST/v1/auth/callback"
    "--sessionlayer.oidc.state-hmac-key=$(openssl rand -base64 32)"
    --sessionlayer.oidc.identity-claim=email
    --sessionlayer.oidc.groups-claim=groups
    "--sessionlayer.locks.resync-interval=PT${GROUPS_RESYNC_SECS}S"
  )
  if [[ -n "${1:-}" ]]; then CP_EXTRA_FLAGS+=("--sessionlayer.groups.snapshot-ttl=$1"); fi
}

# Restarts the Control Plane on its own ports with CP_EXTRA_FLAGS, logging to $1, and waits
# until the Gateway's lock feed has resynced from the new process: before that, a lock
# created over REST could not reach a live session yet. The count is taken once the old
# process has exited, so only the new one can raise it.
restart_cp() {
  local log_file="$1" deadline synced
  kill "$CP_PID" 2>/dev/null || true
  deadline=$((SECONDS + 30))
  while kill -0 "$CP_PID" 2>/dev/null; do
    if [[ $SECONDS -ge $deadline ]]; then
      log "the Control Plane was still shutting down 30s after SIGTERM; killing it"
      kill -KILL "$CP_PID" 2>/dev/null || true
    fi
    sleep 1
  done
  synced="$(grep -c 'lock deny-set resynced' "$WORKDIR/gateway.log" || true)"
  launch_cp "$FS_CP_MTLS_PORT" "$FS_CP_REST_PORT" "$log_file"
  CP_PID="$LAUNCHED_CP_PID"
  await_cp_healthy "$CP_REST" "$CP_PID" "$log_file"
  deadline=$((SECONDS + 60))
  until [[ "$(grep -c 'lock deny-set resynced' "$WORKDIR/gateway.log" || true)" -gt "$synced" ]]; do
    [[ $SECONDS -lt $deadline ]] \
      || die "the Gateway's lock feed did not resync from the restarted Control Plane within 60s:\n$(tail -20 "$WORKDIR/gateway.log")"
    sleep 1
  done
  mint_admin_token
}

# What the Gateway's lock feed did, the locks in force, and what the Control Plane recorded
# about the leg's users, for a failure in the IdP-groups leg.
groups_diagnostics() {
  local user
  printf -- '--- gateway.log (lock feed, teardowns, device flow) ---\n'
  gateway_log_plain | grep -E 'lock_snapshot|lock_added|lock_removed|lock_feed|torn|policy_denied|device flow' | tail -25
  printf -- '--- active locks ---\n'
  api GET /v1/locks | sed '$d'
  printf -- '\n--- audit events for the leg'"'"'s users (newest last) ---\n'
  for user in alice mallory bob carol dave erin; do
    api GET "/v1/audit-events?subject=$(groups_identity "$user")&limit=100" | sed '$d' | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin).get("items") or []
except ValueError:
    items = []
keep = ("group_membership", "group_membership_unknown_deny", "group_membership_unknown_limit",
        "reason", "matched_rule", "source", "groups", "change", "asserted_at")
for e in sorted(items, key=lambda e: e.get("occurredAt") or "")[-6:]:
    d = e.get("detail") or {}
    print(e.get("occurredAt"), e.get("subject"), e.get("action"), e.get("outcome"),
          {k: d[k] for k in keep if k in d})' 2>/dev/null || true
  done
  printf -- '--- IdP double requests ---\n'
  tail -20 "$WORKDIR/groups/idp-requests.log" 2>/dev/null || true
  printf -- '--- Control Plane log (OIDC, groups, errors) ---\n'
  grep -iE 'oidc|group|snapshot|ERROR' "${GROUPS_CP_LOG:-$WORKDIR/cp.log}" | tail -20 || true
}

start_idp_double() {
  local D="$WORKDIR/groups" deadline
  mkdir -p "$D"
  IDP_CLIENT_SECRET="$(openssl rand -hex 24)"
  python3 "$SCRIPT_DIR/idp/oidc_double.py" "$FS_IDP_PORT" "$IDP_CLIENT_ID" "$IDP_CLIENT_SECRET" \
    "$CP_REST/v1/auth/callback" "$D/idp-keys" "$D/idp-requests.log" >> "$D/idp-double.log" 2>&1 &
  IDP_PID=$!; PIDS+=("$IDP_PID")
  deadline=$((SECONDS + 30))
  until curl -sf "$IDP_ISSUER/.well-known/openid-configuration" >/dev/null 2>&1; do
    kill -0 "$IDP_PID" 2>/dev/null || die "the OIDC double exited: $(cat "$D/idp-double.log")"
    [[ $SECONDS -lt $deadline ]] || die "the OIDC double never served discovery: $(cat "$D/idp-double.log")"
    sleep 1
  done
}

# Rules on the node's label for login $NODE_LOGIN: the group allow, and an allow by name
# for bob and dave. The group deny step 2 needs exists only during step 2: under the default
# stale policy a deny naming a group applies to every identity whose membership is unknown,
# so for as long as it exists it would also refuse dave (step 5), who has never signed in.
create_groups_rule() {
  local name="$1" effect="$2" selector="$3" created
  created="$(api_ok POST /v1/rules "$(NAME="$name" EFFECT="$effect" SELECTOR="$selector" LOGIN="$NODE_LOGIN" python3 -c '
import json, os
rule = {"name": os.environ["NAME"],
        "identitySelector": json.loads(os.environ["SELECTOR"]),
        "nodeLabelSelector": {"env": {"op": "eq", "value": "fullstack"}},
        "principals": [os.environ["LOGIN"]],
        "effect": os.environ["EFFECT"]}
if rule["effect"] == "allow":
    rule.update(ttlSeconds=3600, capabilities=["shell", "exec"])
print(json.dumps(rule))')")"
  GROUPS_RULE_ID="$(json_get "$created" id)"
  [[ -n "$GROUPS_RULE_ID" ]] || die "POST /v1/rules returned no id: $created"
  GROUPS_RULE_IDS+=("$GROUPS_RULE_ID")
}

delete_groups_rule() {
  local id="$1" kept=() r
  api_ok DELETE "/v1/rules/$id" >/dev/null
  for r in "${GROUPS_RULE_IDS[@]}"; do [[ "$r" == "$id" ]] || kept+=("$r"); done
  GROUPS_RULE_IDS=("${kept[@]}")
}

create_group_lock() {
  local group="$1" reason="$2" created
  created="$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"groups": [sys.argv[1]]}, "reason": sys.argv[2]}))' "$group" "$reason")")"
  GROUPS_LOCK_ID="$(json_get "$created" id)"
  [[ -n "$GROUPS_LOCK_ID" ]] || die "POST /v1/locks returned no id: $created"
  GROUPS_LOCK_IDS+=("$GROUPS_LOCK_ID")
}

delete_group_lock() {
  local id="$1" kept=() l
  api_ok DELETE "/v1/locks/$id" >/dev/null
  for l in "${GROUPS_LOCK_IDS[@]}"; do [[ "$l" == "$id" ]] || kept+=("$l"); done
  GROUPS_LOCK_IDS=("${kept[@]}")
}

start_groups_leg() {
  log "groups: OIDC double on $IDP_ISSUER; restarting the Control Plane with OIDC enabled"
  local D="$WORKDIR/groups" user fingerprint body headers
  start_idp_double
  groups_cp_flags ""
  GROUPS_CP_LOG="$WORKDIR/cp-groups.log"
  restart_cp "$GROUPS_CP_LOG"
  # The verification page answers 404 while OIDC is off, and its CSP lets the code form
  # submit towards the IdP's origin only once the Control Plane has read the IdP's
  # discovery document: a 200 naming the double's origin is "enabled, and reading the double".
  headers="$(curl -s -D - -o /dev/null "$CP_REST/v1/auth/verify")"
  grep -q '^HTTP/[0-9.]* 200' <<<"$headers" && grep -qi "form-action 'self' $IDP_ISSUER" <<<"$headers" \
    || die "the Control Plane's device-flow verification page is not enabled against the OIDC double:\n$headers\n$(groups_diagnostics)"

  create_groups_rule groups-allow-sre allow '{"groups": ["sre"]}'
  create_groups_rule groups-allow-named allow "$(python3 -c '
import json, sys
print(json.dumps({"identities": sys.argv[1:]}))' "$(groups_identity bob)" "$(groups_identity dave)")"
  for user in alice bob carol dave erin; do
    rm -f "$D/$user-key" "$D/$user-key.pub"; ssh-keygen -t ed25519 -N '' -f "$D/$user-key" -q
    fingerprint="$(ssh-keygen -lf "$D/$user-key.pub" | awk '{print $2}')"
    body="$(json fingerprint "$fingerprint" identity "$(groups_identity "$user")" \
      principals "%$(json_list "$NODE_LOGIN")" ttlSeconds %3600)"
    api_ok POST /v1/pins "$body" >/dev/null
  done
  ok "groups: the Control Plane takes ID tokens from the OIDC double; group allow, allow-by-name and pins for alice, bob, carol, dave and erin in place"
}

# A pin login as one of the leg's users ($1), each with a key of its own; $3, if given,
# names the client container.
groups_ssh() {
  local user="$1" cmd="$2" name_args=()
  [[ -n "${3:-}" ]] && name_args=(--name "$3")
  docker run --rm --network host "${name_args[@]}" -v "$WORKDIR/groups/$user-key:/mnt/client_key:ro" \
    --entrypoint sh "$CLIENT_IMAGE" -c "cp /mnt/client_key /root/k && chmod 600 /root/k && \
      ssh -p $FS_GW_SSH_PORT -i /root/k -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
        -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$cmd'" 2>&1
}

# Starts a pin login as $1 that prints $2 once it is live and then holds, writing to $3.
# Sets HOLD_PID and HOLD_CONTAINER.
groups_hold() {
  local user="$1" marker="$2" out="$3" deadline
  HOLD_CONTAINER="sl-fs-$(tr 'A-Z_' 'a-z-' <<<"$marker")"
  CLIENT_CONTAINERS+=("$HOLD_CONTAINER")
  groups_ssh "$user" "echo $marker; sleep 600" "$HOLD_CONTAINER" > "$out" 2>&1 &
  HOLD_PID=$!
  deadline=$((SECONDS + 60))
  until grep -q "$marker" "$out" 2>/dev/null; do
    kill -0 "$HOLD_PID" 2>/dev/null || die "$user's session ended before it was live: $(cat "$out")\n$(groups_diagnostics)"
    [[ $SECONDS -lt $deadline ]] || die "$user's session never went live: $(cat "$out")\n$(groups_diagnostics)"
    sleep 1
  done
}

# Ends a held session from the client side.
groups_release() {
  local pid="$1" container="$2"
  docker rm -f "$container" >/dev/null 2>&1 || true
  wait "$pid" 2>/dev/null || true
}

# Waits for the held session $1 (its client's PID) to end, at most $3 seconds after $2;
# sets GROUPS_ENDED_AFTER.
groups_await_end() {
  local pid="$1" since="$2" limit="$3" what="$4"
  while kill -0 "$pid" 2>/dev/null; do
    [[ $((SECONDS - since)) -le $limit ]] \
      || die "$what: the session was still running $((SECONDS - since))s later, past the ${limit}s bound\n$(groups_diagnostics)"
    sleep 1
  done
  GROUPS_ENDED_AFTER=$((SECONDS - since))
}

# The end reason the Control Plane recorded for $1's newest session must become $2 ("live"
# for a session that has not ended).
await_session_end_reason() {
  local identity="$1" want="$2" deadline=$((SECONDS + 20)) got
  while :; do
    got="$(api_ok GET "/v1/sessions?identity=$identity" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items") or []
s = max(items, key=lambda s: s["startedAt"]) if items else None
print("none" if s is None else "live" if s.get("endedAt") is None else (s.get("endReason") or "unset"))')"
    [[ "$got" == "$want" ]] && return 0
    [[ $SECONDS -lt $deadline ]] \
      || die "$identity's newest session is '$got' in GET /v1/sessions, expected '$want'\n$(groups_diagnostics)"
    sleep 1
  done
}

# The newest authz.decision for identity $1 since $2 must have outcome $3 and
# group_membership $4. $5 names the unknown-membership flag it must carry
# (group_membership_unknown_deny or _limit); without it, it must carry neither.
await_decision() {
  local identity="$1" since="$2" outcome="$3" membership="$4" flag="${5:-}" deadline=$((SECONDS + 15)) verdict
  while :; do
    verdict="$(api_ok GET "/v1/audit-events?subject=$identity&action=authz.decision&from=$since&limit=100" \
      | OUTCOME="$outcome" MEMBERSHIP="$membership" FLAG="$flag" python3 -c '
import json, os, sys
items = json.load(sys.stdin).get("items") or []
if not items:
    print("none"); sys.exit()
e = max(items, key=lambda e: (e.get("occurredAt") or "", e.get("seq") or 0))
d = e.get("detail") or {}
flags = {k for k in ("group_membership_unknown_deny", "group_membership_unknown_limit") if d.get(k) == "true"}
want_flags = {os.environ["FLAG"]} if os.environ["FLAG"] else set()
ok = e.get("outcome") == os.environ["OUTCOME"] and d.get("group_membership") == os.environ["MEMBERSHIP"] and flags == want_flags
print(("ok " if ok else "mismatch ") + json.dumps({"outcome": e.get("outcome"), **d}, sort_keys=True))')"
    [[ "$verdict" == ok* ]] && return 0
    [[ $SECONDS -lt $deadline ]] \
      || die "no authz.decision for $identity since $since with outcome=$outcome group_membership=$membership${flag:+ $flag=true}: newest is $verdict\n$(groups_diagnostics)"
    sleep 1
  done
}

# The newest groups.snapshot.capture for identity $1 since $2 must be from source $3 with
# exactly the groups in $4 (comma-separated). Sets GROUPS_ASSERTED_AT, the epoch second the
# IdP asserted them: the instant freshness is measured from.
await_snapshot_capture() {
  local identity="$1" since="$2" source="$3" groups="$4" deadline=$((SECONDS + 15)) verdict
  while :; do
    verdict="$(api_ok GET "/v1/audit-events?subject=$identity&action=groups.snapshot.capture&from=$since&limit=100" \
      | SOURCE="$source" WANT_GROUPS="$groups" python3 -c '
import datetime, json, os, sys
items = [e for e in json.load(sys.stdin).get("items") or [] if e.get("outcome") == "success"]
if not items:
    print("none"); sys.exit()
e = max(items, key=lambda e: (e.get("occurredAt") or "", e.get("seq") or 0))
d = e.get("detail") or {}
got = set(filter(None, (d.get("groups") or "").split(",")))
ok = d.get("source") == os.environ["SOURCE"] and got == set(os.environ["WANT_GROUPS"].split(","))
at = datetime.datetime.fromisoformat(d["asserted_at"].replace("Z", "+00:00")).timestamp() if ok else 0
print(("ok %d " % at if ok else "mismatch ") + json.dumps(d, sort_keys=True))')"
    if [[ "$verdict" == ok* ]]; then
      GROUPS_ASSERTED_AT="$(cut -d' ' -f2 <<<"$verdict")"
      return 0
    fi
    [[ $SECONDS -lt $deadline ]] \
      || die "no groups.snapshot.capture for $identity since $since from $source with groups [$groups]: newest is $verdict\n$(groups_diagnostics)"
    sleep 1
  done
}

# GET /v1/group-snapshots?identity=$1 must show source $2, state $3 and exactly the groups
# in $4; "absent" as $2 means no entry at all.
assert_group_snapshot() {
  local identity="$1" verdict
  verdict="$(api_ok GET "/v1/group-snapshots?identity=$identity" \
    | SOURCE="$2" STATE="${3:-}" WANT_GROUPS="${4:-}" python3 -c '
import datetime, json, os, sys
items = json.load(sys.stdin).get("items") or []
if os.environ["SOURCE"] == "absent":
    print("ok" if not items else "mismatch " + json.dumps(items)); sys.exit()
if len(items) != 1:
    print("mismatch " + json.dumps(items)); sys.exit()
s = items[0]
stale_at = datetime.datetime.fromisoformat(s["staleAt"].replace("Z", "+00:00"))
asserted = datetime.datetime.fromisoformat(s["assertedAt"].replace("Z", "+00:00"))
ok = (s.get("source") == os.environ["SOURCE"] and s.get("state") == os.environ["STATE"]
      and set(s.get("groups") or []) == set(os.environ["WANT_GROUPS"].split(",")) and stale_at > asserted)
print(("ok " if ok else "mismatch ") + json.dumps(s, sort_keys=True))')"
  [[ "$verdict" == ok* ]] \
    || die "GET /v1/group-snapshots?identity=$identity is not source=$2 state=${3:-} groups=[${4:-}]: $verdict\n$(groups_diagnostics)"
}

# Presents a fresh ID token for $1 from the double as a bearer on a REST call. The caller
# holds no RBAC role, so the call itself is expected to be refused; the capture happens
# while the token is authenticated, before any refusal. A 401 would mean the token was
# never accepted.
present_idp_bearer() {
  local user="$1" token code
  token="$(curl -sf "$IDP_ISSUER/mint?user=$user")" || die "the OIDC double minted no token for $user"
  code="$(curl -s -o "$WORKDIR/groups/bearer-$user.out" -w '%{http_code}' \
    -H "Authorization: Bearer $token" "$CP_REST/v1/locks")"
  [[ "$code" == 403 || "$code" == 2?? ]] \
    || die "an IdP bearer for $user got HTTP $code from GET /v1/locks, expected 403 (authenticated, no role): $(cat "$WORKDIR/groups/bearer-$user.out")\n$(groups_diagnostics)"
}

# A keyboard-interactive login: an empty one-time passcode starts the device flow, and
# OpenSSH prints the Gateway's verification URL and code as it prints any
# keyboard-interactive instruction, so no terminal is needed to read them. Runs $1 on the
# node; output to $2. Sets DEVICE_PID.
device_flow_ssh() {
  local cmd="$1" out="$2" name="$3"
  CLIENT_CONTAINERS+=("$name")
  docker run --rm --network host --name "$name" --entrypoint sh "$CLIENT_IMAGE" -c "
    printf '#!/bin/sh\necho\n' > /askpass.sh && chmod 755 /askpass.sh && \
    SSH_ASKPASS=/askpass.sh SSH_ASKPASS_REQUIRE=force timeout 120 \
      ssh -p $FS_GW_SSH_PORT -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$cmd' < /dev/null" > "$out" 2>&1 &
  DEVICE_PID=$!
}

# Waits for the device-flow login writing to $1 to show its code; sets DEVICE_CODE.
await_device_code() {
  local out="$1" deadline=$((SECONDS + 60)) uri
  until DEVICE_CODE="$(sed -n 's/.*and enter code: \([A-Z0-9-]*\).*/\1/p' "$out" | head -1)"; [[ -n "$DEVICE_CODE" ]]; do
    kill -0 "$DEVICE_PID" 2>/dev/null || die "the device-flow login ended without a code: $(cat "$out")\n$(groups_diagnostics)"
    [[ $SECONDS -lt $deadline ]] || die "the device-flow login never showed a code: $(cat "$out")\n$(groups_diagnostics)"
    sleep 1
  done
  uri="$(sed -n 's/.*open \([^ ]*\) in a browser.*/\1/p' "$out" | head -1)"
  [[ "$uri" == "$CP_REST/v1/auth/verify" ]] \
    || die "the device-flow login names '$uri' to open, not the Control Plane's $CP_REST/v1/auth/verify: $(cat "$out")"
}

# The browser half of a device-flow login, as curl with one cookie jar: enter the code on
# the Control Plane's verification page, follow its redirect to the double, which signs in
# $1 (named by login_hint, as a user would type it), follow the double back to the
# callback, and approve on the confirmation page that names who is signed in.
browser_approve() {
  local user="$1" code="$2" D="$WORKDIR/groups/browser-$1" jar resp authorize callback login token
  rm -rf "$D"; mkdir -p "$D"; jar="$D/cookies"
  resp="$(curl -s -c "$jar" -b "$jar" -o "$D/verify.html" -w '%{http_code} %{redirect_url}' \
    --data-urlencode "user_code=$code" "$CP_REST/v1/auth/verify")"
  authorize="${resp#* }"
  [[ "${resp%% *}" == 303 && "$authorize" == "$IDP_ISSUER/authorize?"* ]] \
    || die "entering code $code did not redirect to the IdP ($resp): $(cat "$D/verify.html")\n$(groups_diagnostics)"
  resp="$(curl -s -c "$jar" -b "$jar" -o "$D/authorize.out" -w '%{http_code} %{redirect_url}' \
    "$authorize&login_hint=$user")"
  callback="${resp#* }"
  [[ "${resp%% *}" == 302 && "$callback" == "$CP_REST/v1/auth/callback?"* ]] \
    || die "the OIDC double did not send $user back to the callback ($resp): $(cat "$D/authorize.out")\n$(groups_diagnostics)"
  resp="$(curl -s -c "$jar" -b "$jar" -o "$D/confirm.html" -w '%{http_code}' "$callback")"
  [[ "$resp" == 200 ]] && grep -q "signed in as <strong>$(groups_identity "$user")</strong>" "$D/confirm.html" \
    || die "the callback did not show $user a confirmation page (HTTP $resp): $(cat "$D/confirm.html")\n$(groups_diagnostics)"
  login="$(sed -n 's/.*name="login" value="\([^"]*\)".*/\1/p' "$D/confirm.html" | head -1)"
  token="$(sed -n 's/.*name="confirm_token" value="\([^"]*\)".*/\1/p' "$D/confirm.html" | head -1)"
  [[ -n "$login" && -n "$token" ]] || die "the confirmation page carries no login or token: $(cat "$D/confirm.html")"
  resp="$(curl -s -c "$jar" -b "$jar" -o "$D/decided.html" -w '%{http_code}' --data-urlencode "login=$login" \
    --data-urlencode "confirm_token=$token" --data-urlencode decision=approve "$CP_REST/v1/auth/verify/confirm")"
  [[ "$resp" == 200 ]] && grep -q Approved "$D/decided.html" \
    || die "approving $user's device-flow login was refused (HTTP $resp): $(cat "$D/decided.html")\n$(groups_diagnostics)"
}

# Waits up to $1 seconds for the device-flow login to end; sets DEVICE_RC.
await_device_login_end() {
  local limit="$1" out="$2" since=$SECONDS
  while kill -0 "$DEVICE_PID" 2>/dev/null; do
    [[ $((SECONDS - since)) -le $limit ]] \
      || die "the device-flow login was still running ${limit}s after its approval: $(cat "$out")\n$(groups_diagnostics)"
    sleep 1
  done
  DEVICE_RC=0
  wait "$DEVICE_PID" || DEVICE_RC=$?
}

assert_groups_device_flow_allow() {
  log "groups 1/6: alice signs in through the device flow; her IdP group sre is allowed"
  local D="$WORKDIR/groups" alice since approved
  alice="$(groups_identity alice)"
  mint_admin_token
  since="$(utc_now)"
  device_flow_ssh "echo GROUPS_DEVICE_OK_$$" "$D/device-alice.out" "sl-fs-groups-device-alice-$$"
  await_device_code "$D/device-alice.out"
  approved=$SECONDS
  browser_approve alice "$DEVICE_CODE"
  await_device_login_end 60 "$D/device-alice.out"
  [[ $DEVICE_RC -eq 0 ]] && grep -q "GROUPS_DEVICE_OK_$$" "$D/device-alice.out" \
    || die "alice's approved device-flow login did not run its command (rc=$DEVICE_RC): $(cat "$D/device-alice.out")\n$(groups_diagnostics)"
  GROUPS_DEVICE_ALLOW_SECS=$((SECONDS - approved))
  await_snapshot_capture "$alice" "$since" device_flow sre
  await_decision "$alice" "$since" success fresh
  assert_group_snapshot "$alice" device_flow fresh sre
  ok "groups 1/6: the device-flow sign-in captured alice's groups [sre] (source device_flow) and the login ran ${GROUPS_DEVICE_ALLOW_SECS}s after approval, decided on fresh membership"
}

# device_flow_ssh with the security key $1 offered first: the client signs with it (the
# Gateway finds no pin for it), then answers the passcode prompt with nothing, which starts
# the device flow. Runs $2 on the node; output to $3; container name $4. Sets DEVICE_PID.
sk_device_flow_ssh() {
  local key="$1" cmd="$2" out="$3" name="$4"
  CLIENT_CONTAINERS+=("$name")
  docker run --rm --network host --name "$name" -v "$key:/mnt/k:ro" --entrypoint sh "$CLIENT_IMAGE" -c "
    cp /mnt/k /root/k && chmod 600 /root/k && \
    printf '#!/bin/sh\necho\n' > /askpass.sh && chmod 755 /askpass.sh && \
    SSH_ASKPASS=/askpass.sh SSH_ASKPASS_REQUIRE=force timeout 120 \
      ssh -p $FS_GW_SSH_PORT -i /root/k -o SecurityKeyProvider=$SK_PROVIDER -o IdentitiesOnly=yes \
        -o PreferredAuthentications=publickey,keyboard-interactive \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$cmd' < /dev/null" > "$out" 2>&1 &
  DEVICE_PID=$!
}

# ── FR-AUTH-10 with a FIDO2 key: alice offers an ecdsa-sk key nobody pinned, then signs in
# through the device flow. The key's FIDO assertion verified before the flow started, so the
# Control Plane pins that proven key on the ALLOW. Her next connection authenticates with the
# security key alone: no prompt, no browser. Once the pin is revoked, the key alone is
# refused again and a login offering it falls back to the device flow (never approved here;
# its client is stopped once the code shows).
#
# Run for a touch-only key, the usual FIDO2 setup, and for one enrolled with
# verify-required. Neither is a break-glass credential: a touch-only key stays an auto-pin
# candidate even though break-glass is enabled, and the Control Plane is what refuses to pin
# a key registered for break-glass.
sk_auto_pin_after_device_flow() {
  local variant="$1" D="$WORKDIR/groups" alice key fp rc out pins pin_id origin before after enrol=()
  alice="$(groups_identity alice)"
  key="$D/alice-ecdsa-sk-$variant"
  [[ "$variant" == verify-required ]] && enrol=(-O verify-required)
  enrol_security_key ecdsa-sk "$key" "${enrol[@]}"
  fp="$(ssh-keygen -lf "$key.pub" | awk '{print $2}')"
  mint_admin_token

  rc=0; out="$(sk_key_attempt "$key" "echo SK_AUTOPIN_BEFORE")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q SK_AUTOPIN_BEFORE <<<"$out" \
    || die "a $variant security key nobody pinned authenticated on its own: $out"

  sk_device_flow_ssh "$key" "echo SK_AUTOPIN_DEVICE_$$" "$D/device-alice-sk-$variant.out" \
    "sl-fs-groups-device-alice-sk-$variant-$$"
  await_device_code "$D/device-alice-sk-$variant.out"
  browser_approve alice "$DEVICE_CODE"
  await_device_login_end 60 "$D/device-alice-sk-$variant.out"
  [[ $DEVICE_RC -eq 0 ]] && grep -q "SK_AUTOPIN_DEVICE_$$" "$D/device-alice-sk-$variant.out" \
    || die "alice's device-flow login with her $variant security key offered did not run its command (rc=$DEVICE_RC): $(cat "$D/device-alice-sk-$variant.out")\n$(groups_diagnostics)"

  pins="$(api_ok GET "/v1/pins?identity=$alice")"
  read -r pin_id origin < <(python3 -c '
import json, sys
pins = json.loads(sys.argv[1])["pins"]
match = [p for p in pins if p["fingerprint"] == sys.argv[2]]
print(match[0]["id"], match[0].get("origin", "")) if len(match) == 1 else print("", "")' "$pins" "$fp")
  [[ -n "$pin_id" ]] \
    || die "the device-flow login created no pin for alice's $variant security key $fp: $pins\n$(groups_diagnostics)"
  [[ "$origin" == auto ]] || die "alice's $variant security-key pin is not an auto pin (origin=$origin): $pins"

  before="$(gateway_log_plain | grep 'method=Pin' | grep -c "identity=$alice" || true)"
  out="$(sk_key_attempt "$key" "echo SK_AUTOPIN_SILENT_$$")" \
    || die "the reconnect with alice's auto-pinned $variant security key was not silent:\n$out\n$(groups_diagnostics)"
  grep -q "SK_AUTOPIN_SILENT_$$" <<<"$out" || die "the silent $variant security-key reconnect did not run the command: $out"
  after="$(gateway_log_plain | grep 'method=Pin' | grep -c "identity=$alice" || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the $variant reconnect ran, but gateway.log records no Pin authentication as $alice"

  api_ok DELETE "/v1/pins/$pin_id" >/dev/null
  rc=0; out="$(sk_key_attempt "$key" "echo SK_AUTOPIN_REVOKED")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q SK_AUTOPIN_REVOKED <<<"$out" \
    || die "a revoked auto pin still let alice's $variant security key in: $out"
  sk_device_flow_ssh "$key" "echo SK_AUTOPIN_REVOKED_SHOULD_NOT_RUN" "$D/device-alice-sk-$variant-revoked.out" \
    "sl-fs-groups-device-alice-sk-$variant-revoked-$$"
  await_device_code "$D/device-alice-sk-$variant-revoked.out"
  docker rm -f "sl-fs-groups-device-alice-sk-$variant-revoked-$$" >/dev/null 2>&1 || true
  wait "$DEVICE_PID" 2>/dev/null || true
  ! grep -q SK_AUTOPIN_REVOKED_SHOULD_NOT_RUN "$D/device-alice-sk-$variant-revoked.out" \
    || die "an unapproved device flow ran a command: $(cat "$D/device-alice-sk-$variant-revoked.out")"
  ok "FIDO2 auto-pin ($variant): alice's ecdsa-sk key ($fp), proven before her device-flow sign-in, was pinned (origin auto) and her next connection authenticated with the key alone; once the pin was revoked the key alone was refused and a login offering it fell back to the device flow"
}

assert_sk_auto_pin_after_device_flow() {
  log "FIDO2 auto-pin: alice proves an ecdsa-sk key, signs in through the device flow, and reconnects with the key alone"
  sk_auto_pin_after_device_flow touch
  sk_auto_pin_after_device_flow verify-required
}

assert_groups_device_flow_deny() {
  log "groups 2/6: mallory signs in through the device flow; her IdP group contractors is denied"
  local D="$WORKDIR/groups" mallory since deny_rule
  mallory="$(groups_identity mallory)"
  mint_admin_token
  create_groups_rule groups-deny-contractors deny '{"groups": ["contractors"]}'
  deny_rule="$GROUPS_RULE_ID"
  since="$(utc_now)"
  device_flow_ssh "echo GROUPS_DEVICE_SHOULD_NOT_RUN_$$" "$D/device-mallory.out" "sl-fs-groups-device-mallory-$$"
  await_device_code "$D/device-mallory.out"
  browser_approve mallory "$DEVICE_CODE"
  await_device_login_end 60 "$D/device-mallory.out"
  [[ $DEVICE_RC -ne 0 ]] || die "mallory's login SUCCEEDED despite the contractors deny: $(cat "$D/device-mallory.out")"
  ! grep -q "GROUPS_DEVICE_SHOULD_NOT_RUN_$$" "$D/device-mallory.out" \
    || die "the command RAN for mallory despite the contractors deny: $(cat "$D/device-mallory.out")"
  grep -q "access denied by policy" "$D/device-mallory.out" \
    || die "mallory was not shown the generic denial: $(cat "$D/device-mallory.out")\n$(groups_diagnostics)"
  await_snapshot_capture "$mallory" "$since" device_flow contractors,sre
  await_decision "$mallory" "$since" denied fresh
  assert_group_snapshot "$mallory" device_flow fresh contractors,sre
  delete_groups_rule "$deny_rule"
  ok "groups 2/6: mallory's device-flow sign-in captured [contractors, sre]; the group deny refused her with the generic denial, decided on fresh membership"
}

assert_groups_bearer_capture() {
  log "groups 3/6: carol's pin login is refused while her membership is missing and allowed once an IdP bearer is presented for her"
  local carol bob since out rc=0
  carol="$(groups_identity carol)"; bob="$(groups_identity bob)"
  mint_admin_token
  since="$(utc_now)"
  out="$(groups_ssh carol 'echo GROUPS_CAROL_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q GROUPS_CAROL_SHOULD_NOT_RUN <<<"$out" \
    || die "carol's pin login SUCCEEDED before she ever signed in (rc=$rc): $out"
  await_decision "$carol" "$since" denied missing
  [[ -z "$(api_ok GET "/v1/audit-events?subject=$carol&action=groups.snapshot.capture" \
    | python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("items") or []) or "")')" ]] \
    || die "a group snapshot was captured for carol before any sign-in\n$(groups_diagnostics)"
  assert_group_snapshot "$carol" absent

  since="$(utc_now)"
  present_idp_bearer carol
  await_snapshot_capture "$carol" "$since" rest_bearer sre
  assert_group_snapshot "$carol" rest_bearer fresh sre
  out="$(groups_ssh carol 'echo GROUPS_CAROL_OK')" && grep -q GROUPS_CAROL_OK <<<"$out" \
    || die "carol's pin login was refused after her IdP bearer was captured: $out\n$(groups_diagnostics)"
  await_decision "$carol" "$since" success fresh

  # bob signs in the same way here: steps 4 and 5 need him known to be outside the locked
  # groups, which a missing membership is not.
  present_idp_bearer bob
  await_snapshot_capture "$bob" "$since" rest_bearer dev
  ok "groups 3/6: carol was refused with membership missing and no snapshot; an IdP bearer captured [sre] (source rest_bearer) and the same pin login then ran on fresh membership"
}

assert_groups_lock_precision() {
  log "groups 4/6: a lock on group sre ends alice's live shell and not bob's (dev)"
  local D="$WORKDIR/groups" alice bob alice_pid alice_box bob_pid bob_box since
  alice="$(groups_identity alice)"; bob="$(groups_identity bob)"
  mint_admin_token
  groups_hold alice "GROUPS_LOCK_ALICE_$$" "$D/lock-alice.out"; alice_pid=$HOLD_PID; alice_box=$HOLD_CONTAINER
  groups_hold bob "GROUPS_LOCK_BOB_$$" "$D/lock-bob.out"; bob_pid=$HOLD_PID; bob_box=$HOLD_CONTAINER
  since=$SECONDS
  create_group_lock sre "fullstack: lock group sre"
  groups_await_end "$alice_pid" "$since" $((GROUPS_RESYNC_SECS + GROUPS_TEARDOWN_MARGIN_SECS)) "lock on group sre"
  GROUPS_LOCK_TEARDOWN_SECS=$GROUPS_ENDED_AFTER
  await_session_end_reason "$alice" locked
  # The precision check outlasts a resync after the lock: the add and every resync carry
  # the lock re-expanded to its members, so a wrong expansion has had both chances.
  while [[ $((SECONDS - since)) -le $((GROUPS_RESYNC_SECS + 3)) ]]; do sleep 1; done
  kill -0 "$bob_pid" 2>/dev/null || die "bob's shell ended under the lock on sre, a group he is not in: $(cat "$D/lock-bob.out")\n$(groups_diagnostics)"
  await_session_end_reason "$bob" live
  delete_group_lock "$GROUPS_LOCK_ID"
  groups_release "$bob_pid" "$bob_box"
  groups_release "$alice_pid" "$alice_box"
  ok "groups 4/6: the lock on sre ended alice's live shell in ${GROUPS_LOCK_TEARDOWN_SECS}s (endReason=locked); bob's (dev) was still live $((SECONDS - since))s after it"
}

assert_groups_unknown_membership() {
  log "groups 5/6: a lock on a group nobody is in ends dave's shell (never signed in) and not bob's"
  local D="$WORKDIR/groups" dave bob dave_pid dave_box bob_pid bob_box since stamp out rc=0
  dave="$(groups_identity dave)"; bob="$(groups_identity bob)"
  mint_admin_token
  stamp="$(utc_now)"
  groups_hold dave "GROUPS_UNKNOWN_DAVE_$$" "$D/unknown-dave.out"; dave_pid=$HOLD_PID; dave_box=$HOLD_CONTAINER
  await_decision "$dave" "$stamp" success missing
  groups_hold bob "GROUPS_UNKNOWN_BOB_$$" "$D/unknown-bob.out"; bob_pid=$HOLD_PID; bob_box=$HOLD_CONTAINER
  since=$SECONDS
  create_group_lock unrelated "fullstack: lock a group nobody is in"
  groups_await_end "$dave_pid" "$since" $((GROUPS_RESYNC_SECS + GROUPS_TEARDOWN_MARGIN_SECS)) "lock on group unrelated"
  GROUPS_UNKNOWN_TEARDOWN_SECS=$GROUPS_ENDED_AFTER
  await_session_end_reason "$dave" locked
  while [[ $((SECONDS - since)) -le $((GROUPS_RESYNC_SECS + 3)) ]]; do sleep 1; done
  kill -0 "$bob_pid" 2>/dev/null || die "bob's shell ended under the lock on a group he is known not to be in: $(cat "$D/unknown-bob.out")\n$(groups_diagnostics)"
  await_session_end_reason "$bob" live

  stamp="$(utc_now)"
  out="$(groups_ssh dave 'echo GROUPS_DAVE_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q GROUPS_DAVE_SHOULD_NOT_RUN <<<"$out" \
    || die "a new login by dave SUCCEEDED under the lock his unknown membership falls under (rc=$rc): $out"
  await_decision "$dave" "$stamp" denied missing group_membership_unknown_deny
  delete_group_lock "$GROUPS_LOCK_ID"
  groups_release "$bob_pid" "$bob_box"
  groups_release "$dave_pid" "$dave_box"
  ok "groups 5/6: the lock on 'unrelated' ended dave's shell in ${GROUPS_UNKNOWN_TEARDOWN_SECS}s (membership missing, endReason=locked) and refused his next login with group_membership_unknown_deny; bob (fresh, dev) stayed live"
}

assert_groups_stale_snapshot() {
  log "groups 6/6: with a one-minute snapshot TTL, erin's snapshot going stale ends her shell under an existing lock and refuses her until she signs in again"
  local D="$WORKDIR/groups" erin since stamp erin_pid erin_box lock_id stale_at locks out rc=0
  erin="$(groups_identity erin)"
  groups_cp_flags PT1M
  GROUPS_CP_LOG="$WORKDIR/cp-groups-stale.log"
  restart_cp "$GROUPS_CP_LOG"

  stamp="$(utc_now)"
  present_idp_bearer erin
  await_snapshot_capture "$erin" "$stamp" rest_bearer sre
  stale_at=$((GROUPS_ASSERTED_AT + 60))
  assert_group_snapshot "$erin" rest_bearer fresh sre
  groups_hold erin "GROUPS_STALE_ERIN_$$" "$D/stale-erin.out"; erin_pid=$HOLD_PID; erin_box=$HOLD_CONTAINER
  await_decision "$erin" "$stamp" success fresh

  since=$SECONDS
  create_group_lock contractors "fullstack: lock group contractors"
  lock_id="$GROUPS_LOCK_ID"
  while [[ $((SECONDS - since)) -le $((GROUPS_RESYNC_SECS + 3)) ]]; do sleep 1; done
  kill -0 "$erin_pid" 2>/dev/null || die "erin's shell ended under the lock on contractors while she was fresh and not in it: $(cat "$D/stale-erin.out")\n$(groups_diagnostics)"
  await_session_end_reason "$erin" live
  [[ $(( $(date +%s) + 2 )) -lt $stale_at ]] \
    || die "erin's snapshot was within 2s of going stale before her survival under the lock was established; the steps before it took too long to tell the two apart"

  # Up to just before the TTL runs out she must still be live: whatever ends her after it
  # is the snapshot going stale, since nothing else changes.
  while [[ $(date +%s) -lt $((stale_at - 1)) ]]; do sleep 1; done
  kill -0 "$erin_pid" 2>/dev/null || die "erin's shell ended before her snapshot went stale: $(cat "$D/stale-erin.out")\n$(groups_diagnostics)"
  while [[ $(date +%s) -lt $stale_at ]]; do sleep 0.2; done
  since=$SECONDS
  groups_await_end "$erin_pid" "$since" $((GROUPS_RESYNC_SECS + GROUPS_TEARDOWN_MARGIN_SECS)) "erin's snapshot gone stale under the lock on contractors"
  GROUPS_STALE_TEARDOWN_SECS=$GROUPS_ENDED_AFTER
  await_session_end_reason "$erin" locked
  assert_group_snapshot "$erin" rest_bearer stale sre
  locks="$(api_ok GET /v1/locks | python3 -c 'import json,sys;print(" ".join(sorted(l["id"] for l in json.load(sys.stdin).get("locks") or [])))')"
  [[ "$locks" == "$lock_id" ]] \
    || die "the locks in force are [$locks], not just the lock on contractors ($lock_id): the teardown cannot be put down to the stale snapshot alone"

  stamp="$(utc_now)"
  out="$(groups_ssh erin 'echo GROUPS_ERIN_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q GROUPS_ERIN_SHOULD_NOT_RUN <<<"$out" \
    || die "a new login by erin SUCCEEDED on a stale snapshot (rc=$rc): $out"
  await_decision "$erin" "$stamp" denied stale group_membership_unknown_deny

  stamp="$(utc_now)"
  present_idp_bearer erin
  await_snapshot_capture "$erin" "$stamp" rest_bearer sre
  assert_group_snapshot "$erin" rest_bearer fresh sre
  out="$(groups_ssh erin 'echo GROUPS_ERIN_FRESH_AGAIN')" && grep -q GROUPS_ERIN_FRESH_AGAIN <<<"$out" \
    || die "erin's pin login was refused after a fresh IdP bearer: $out\n$(groups_diagnostics)"
  await_decision "$erin" "$stamp" success fresh
  delete_group_lock "$lock_id"
  groups_release "$erin_pid" "$erin_box"
  ok "groups 6/6: erin survived the lock on contractors while fresh; ${GROUPS_STALE_TEARDOWN_SECS}s after her snapshot's TTL ran out it ended her shell (endReason=locked, no new lock); a new login was refused on stale membership and allowed after a fresh bearer"
}

# Restarts the Control Plane exactly as every other leg runs it, removes the leg's rules,
# stops the double, and proves the run's own identity still logs in.
# Enrols a security key of type $1 on the software authenticator and writes it to $2 and
# $2.pub, owned by this user. Further arguments go to ssh-keygen (-O options).
enrol_security_key() {
  local type="$1" path="$2" dir name
  shift 2
  dir="$(dirname "$path")"; name="$(basename "$path")"
  docker run --rm -v "$dir:/out" --entrypoint sh "$CLIENT_IMAGE" -c \
    "ssh-keygen -t $type -w $SK_PROVIDER $* -N '' -f /out/$name -q && chown $(id -u):$(id -g) /out/$name /out/$name.pub" \
    || die "could not enrol a $type key on the software authenticator"
}

# The security key $1 alone: publickey only, no prompt. Runs $2 on the node.
sk_key_attempt() {
  docker run --rm --network host -v "$1:/mnt/k:ro" --entrypoint sh "$CLIENT_IMAGE" -c "
    cp /mnt/k /root/k && chmod 600 /root/k && \
    timeout 60 ssh -p $FS_GW_SSH_PORT -i /root/k -o SecurityKeyProvider=$SK_PROVIDER -o IdentitiesOnly=yes \
      -o PreferredAuthentications=publickey -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
      '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$2' < /dev/null" 2>&1
}

# The Control Plane's security alert counter of kind $1 (sessionlayer_security_alerts_total),
# read from its Prometheus endpoint.
security_alerts() {
  api_ok GET /actuator/prometheus | KIND="$1" python3 -c '
import os, sys
total = 0.0
for line in sys.stdin:
    if line.startswith("sessionlayer_security_alerts_total{") and "kind=\"%s\"" % os.environ["KIND"] in line:
        total += float(line.rsplit(" ", 1)[1])
print(int(total))'
}

# The alert a break-glass authentication raises.
breakglass_alerts() { security_alerts breakglass_authenticated; }

# Denied breakglass.resolve audit events for the operator with detail.reason $1, signature
# flags $2 and credential $3.
breakglass_resolve_denials() {
  api_ok GET "/v1/audit-events?action=breakglass.resolve&outcome=denied&subject=$BG_IDENTITY" \
    | REASON="$1" FLAGS="$2" CRED="$3" python3 -c '
import json, os, sys
items = json.load(sys.stdin).get("items") or []
print(sum(1 for e in items
          if (e.get("detail") or {}).get("reason") == os.environ["REASON"]
          and (e.get("detail") or {}).get("sk_flags") == os.environ["FLAGS"]
          and (e.get("detail") or {}).get("credential_id") == os.environ["CRED"]))'
}

# breakglass.authenticated audit events for the operator with detail.method $1.
breakglass_authentications() {
  api_ok GET "/v1/audit-events?action=breakglass.authenticated&subject=$BG_IDENTITY" | METHOD="$1" python3 -c '
import json, os, sys
items = json.load(sys.stdin).get("items") or []
print(sum(1 for e in items if (e.get("detail") or {}).get("method") == os.environ["METHOD"]))'
}

# The ids of the operator's activations in review state $1 (pending or reviewed).
breakglass_activations() {
  api_ok GET "/v1/breakglass/activations?reviewStatus=$1" | python3 -c '
import json, sys
print(" ".join(sorted(a["id"] for a in json.load(sys.stdin).get("activations") or []
                      if a.get("identity") == sys.argv[1])))' "$BG_IDENTITY"
}

# The one id in $2 (space-separated) that is not in $1, or nothing if there is not exactly one.
one_new_id() {
  python3 -c '
import sys
new = set(sys.argv[2].split()) - set(sys.argv[1].split())
print(new.pop() if len(new) == 1 else "")' "$1" "$2"
}

breakglass_diagnostics() {
  echo "--- gateway.log (break-glass) ---"
  gateway_log_plain | grep -iE 'break.?glass|BreakGlass|sk_user|lock (pushed|cleared)' | tail -20
  echo "--- the operator's audit events ---"
  api GET "/v1/audit-events?subject=$BG_IDENTITY" | sed '$d' | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin).get("items") or []
except ValueError:
    items = []
for e in sorted(items, key=lambda e: e.get("occurredAt", "")):
    print(e.get("occurredAt"), e.get("action"), e.get("outcome"), e.get("detail"))' 2>&1 | tail -20
}

# A break-glass login with security key $1 that must run: gateway.log records it as BreakGlass
# for the operator, the Control Plane raises the alert and records the authentication
# (method fido2) and exactly one new pending activation, and the session is a break-glass
# one - that activation, time-boxed - whose recording is finalized. Sets BG_ACTIVATION.
assert_breakglass_key_session() {
  local key="$1" what="$2" marker="BG_SESSION_$$_$RANDOM" alerts auth pending before after out sessions sid deadline status
  alerts="$(breakglass_alerts)"; auth="$(breakglass_authentications fido2)"; pending="$(breakglass_activations pending)"
  before="$(gateway_log_plain | grep 'method=BreakGlass' | grep -c "identity=$BG_IDENTITY" || true)"
  out="$(sk_key_attempt "$key" "echo $marker")" \
    || die "the break-glass login with the $what key failed:\n$out\n$(breakglass_diagnostics)"
  grep -q "$marker" <<<"$out" || die "the $what break-glass session did not run its command: $out"
  after="$(gateway_log_plain | grep 'method=BreakGlass' | grep -c "identity=$BG_IDENTITY" || true)"
  [[ "$after" -gt "$before" ]] || die "the $what session ran, but gateway.log records no BreakGlass authentication"
  [[ "$(breakglass_alerts)" -eq $((alerts + 1)) ]] \
    || die "the $what break-glass login did not raise the alert exactly once ($alerts -> $(breakglass_alerts))"
  [[ "$(breakglass_authentications fido2)" -eq $((auth + 1)) ]] \
    || die "the CP recorded no breakglass.authenticated (fido2) for the $what login\n$(breakglass_diagnostics)"
  BG_ACTIVATION="$(one_new_id "$pending" "$(breakglass_activations pending)")"
  [[ -n "$BG_ACTIVATION" ]] || die "the $what break-glass login did not leave exactly one new pending activation\n$(breakglass_diagnostics)"

  sessions="$(api_ok GET "/v1/sessions?identity=$BG_IDENTITY")"
  sid="$(ACT="$BG_ACTIVATION" python3 -c '
import json, os, sys
for s in json.load(sys.stdin).get("items") or []:
    if s.get("breakglassActivationId") == os.environ["ACT"] and s.get("accessModel") == "breakglass" and s.get("grantExpiry"):
        print(s["id"]); break' <<<"$sessions")"
  [[ -n "$sid" ]] \
    || die "no time-boxed break-glass session carries activation $BG_ACTIVATION: $sessions"
  deadline=$((SECONDS + 60))
  until status="$(api_ok GET "/v1/recordings?sessionId=$sid" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items") or []
print(items[0].get("status", "") if items else "")')" && [[ "$status" == finalized ]]; do
    [[ $SECONDS -lt $deadline ]] || die "the $what break-glass session $sid has no finalized recording (status '$status')"
    sleep 2
  done
}

# ── FR-ACC-6: break-glass, with the IdP down. The IdP-groups leg's OIDC double stops while
# the Control Plane is still configured for it, so no one can sign in through the browser.
# Break-glass resolves over the Gateway's mTLS plane to the Control Plane and needs no IdP.
#
# The operator registers three security keys over REST, all on the software authenticator: an
# ecdsa-sk and an ed25519-sk key enrolled with verify-required, and an ecdsa-sk key with a
# touch only. Then:
# - the touch-only key is refused before the Control Plane is asked - no alert, no audit, no
#   activation - because a break-glass signature must assert user verification;
# - each verify-required key opens a session as the operator, whom no rule grants anything:
#   the alert counter and the breakglass.authenticated audit move, a pending activation is
#   recorded, and the session is a time-boxed break-glass one with a finalized recording;
# - a lock on the operator beats break-glass: the login is refused, but it still raises the
#   alert and leaves an activation, and the denied decision names the lock;
# - an offline code works once, through the passcode prompt, and is refused on reuse;
# - every activation stays pending until it is reviewed over REST.
assert_break_glass() {
  log "break-glass: with the IdP down, FIDO2 keys and an offline code open reviewed, recorded, time-boxed sessions"
  local D="$WORKDIR/breakglass" deadline k rc out before after alerts auth pending lock_id issued code id reviewed
  local cred touch_only_cred="" unverified denials
  mkdir -p "$D"
  mint_admin_token

  kill "$IDP_PID" 2>/dev/null || true
  deadline=$((SECONDS + 15))
  while curl -s -o /dev/null --max-time 3 "$IDP_ISSUER/.well-known/openid-configuration"; do
    [[ $SECONDS -lt $deadline ]] || die "the OIDC double still answers at $IDP_ISSUER after it was stopped"
    sleep 1
  done

  enrol_security_key ecdsa-sk "$D/bg-ecdsa-sk" -O verify-required
  enrol_security_key ed25519-sk "$D/bg-ed25519-sk" -O verify-required
  enrol_security_key ecdsa-sk "$D/bg-touch-only"
  for k in bg-ecdsa-sk bg-ed25519-sk bg-touch-only; do
    cred="$(json_get "$(api_ok POST /v1/breakglass/credentials "$(json publicKey "$(awk '{print $2}' "$D/$k.pub")" \
      identity "$BG_IDENTITY" allowedPrincipals "%$(json_list "$NODE_LOGIN")")")" id)"
    [[ "$k" == bg-touch-only ]] && touch_only_cred="$cred"
  done
  [[ -n "$touch_only_cred" ]] || die "registering the touch-only break-glass key returned no credential id"

  # A registered break-glass key signing without user verification is what a stolen
  # authenticator looks like. The Gateway refuses it and reports its flags; the Control
  # Plane mints no token and records no activation, but audits the refusal against the
  # credential and pages (breakglass_unverified, not breakglass_authenticated).
  alerts="$(breakglass_alerts)"; auth="$(breakglass_authentications fido2)"; pending="$(breakglass_activations pending)"
  unverified="$(security_alerts breakglass_unverified)"
  denials="$(breakglass_resolve_denials user_verification_missing 0x01 "$touch_only_cred")"
  before="$(gateway_log_plain | grep -c 'sk_user_verification_absent' || true)"
  rc=0; out="$(sk_key_attempt "$D/bg-touch-only" 'echo BG_TOUCH_ONLY_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q BG_TOUCH_ONLY_SHOULD_NOT_RUN <<<"$out" \
    || die "a break-glass key that signed without user verification logged in: $out"
  after="$(gateway_log_plain | grep -c 'sk_user_verification_absent' || true)"
  [[ "$after" -gt "$before" ]] \
    || die "the touch-only key was refused, but gateway.log does not show the missing user verification\n$(breakglass_diagnostics)"
  [[ "$(breakglass_alerts)" == "$alerts" && "$(breakglass_authentications fido2)" == "$auth" \
     && "$(breakglass_activations pending)" == "$pending" ]] \
    || die "a refused touch-only key raised the authentication alert, minted a token or left an activation\n$(breakglass_diagnostics)"
  [[ "$(breakglass_resolve_denials user_verification_missing 0x01 "$touch_only_cred")" -eq $((denials + 1)) ]] \
    || die "the CP did not audit the touch-only key's refusal (breakglass.resolve denied, user_verification_missing, sk_flags 0x01, credential $touch_only_cred)\n$(breakglass_diagnostics)"
  [[ "$(security_alerts breakglass_unverified)" -eq $((unverified + 1)) ]] \
    || die "the touch-only key's refusal did not raise the breakglass_unverified alert exactly once ($unverified -> $(security_alerts breakglass_unverified))"

  assert_breakglass_key_session "$D/bg-ecdsa-sk" "ecdsa-sk"
  assert_breakglass_key_session "$D/bg-ed25519-sk" "ed25519-sk"

  lock_id="$(json_get "$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"identities": [sys.argv[1]]}, "reason": "fullstack: a lock beats break-glass"}))' "$BG_IDENTITY")")" id)"
  [[ -n "$lock_id" ]] || die "POST /v1/locks returned no id"
  alerts="$(breakglass_alerts)"; pending="$(breakglass_activations pending)"
  rc=0; out="$(sk_key_attempt "$D/bg-ecdsa-sk" 'echo BG_LOCKED_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q BG_LOCKED_SHOULD_NOT_RUN <<<"$out" \
    || die "a locked operator got in through break-glass: $out"
  [[ "$(breakglass_alerts)" -eq $((alerts + 1)) ]] \
    || die "the locked break-glass attempt raised no alert ($alerts -> $(breakglass_alerts))"
  [[ -n "$(one_new_id "$pending" "$(breakglass_activations pending)")" ]] \
    || die "the locked break-glass attempt left no activation to review\n$(breakglass_diagnostics)"
  deadline=$((SECONDS + 15))
  until api_ok GET "/v1/audit-events?action=authz.decision&outcome=denied&subject=$BG_IDENTITY" | LOCK="$lock_id" python3 -c '
import json, os, sys
items = json.load(sys.stdin).get("items") or []
sys.exit(0 if any((e.get("detail") or {}).get("reason") == "LOCKED"
                  and (e.get("detail") or {}).get("lock_id") == os.environ["LOCK"]
                  and (e.get("detail") or {}).get("note") == "breakglass" for e in items) else 1)'; do
    [[ $SECONDS -lt $deadline ]] \
      || die "no break-glass authz.decision denied by lock $lock_id\n$(breakglass_diagnostics)"
    sleep 1
  done
  api_ok DELETE "/v1/locks/$lock_id" >/dev/null
  deadline=$((SECONDS + 30))
  until grep -q "lock_id=$lock_id" <<<"$(gateway_log_plain | grep 'lock cleared')"; do
    [[ $SECONDS -lt $deadline ]] || die "the Gateway's lock feed never cleared lock $lock_id"
    sleep 1
  done

  issued="$(api_ok POST /v1/breakglass/offline-codes "$(json identity "$BG_IDENTITY" \
    allowedPrincipals "%$(json_list "$NODE_LOGIN")" count %1 ttlSeconds %3600)")"
  code="$(python3 -c 'import json, sys; print((json.loads(sys.argv[1]).get("codes") or [""])[0])' "$issued")"
  [[ -n "$code" ]] || die "POST /v1/breakglass/offline-codes returned no code"
  alerts="$(breakglass_alerts)"; auth="$(breakglass_authentications offline_code)"; pending="$(breakglass_activations pending)"
  before="$(gateway_log_plain | grep 'method=BreakGlass' | grep -c "identity=$BG_IDENTITY" || true)"
  out="$(otp_attempt "$code" "echo BG_CODE_OK_$$")" \
    || die "a break-glass login with a fresh offline code failed:\n$out\n$(breakglass_diagnostics)"
  grep -q "BG_CODE_OK_$$" <<<"$out" || die "the offline-code session did not run its command: $out"
  after="$(gateway_log_plain | grep 'method=BreakGlass' | grep -c "identity=$BG_IDENTITY" || true)"
  [[ "$after" -gt "$before" ]] || die "the offline-code session ran, but gateway.log records no BreakGlass authentication"
  [[ "$(breakglass_alerts)" -eq $((alerts + 1)) && "$(breakglass_authentications offline_code)" -eq $((auth + 1)) ]] \
    || die "the offline-code login did not raise the alert and record the authentication (offline_code)\n$(breakglass_diagnostics)"
  [[ -n "$(one_new_id "$pending" "$(breakglass_activations pending)")" ]] \
    || die "the offline-code login left no activation to review"
  alerts="$(breakglass_alerts)"
  before="$(gateway_log_plain | grep -c 'OTP did not resolve' || true)"
  rc=0; out="$(otp_attempt "$code" 'echo BG_CODE_REPLAY_SHOULD_NOT_RUN' 20)" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q BG_CODE_REPLAY_SHOULD_NOT_RUN <<<"$out" \
    || die "a spent offline code logged in again: $out"
  after="$(gateway_log_plain | grep -c 'OTP did not resolve' || true)"
  [[ "$after" -gt "$before" && "$(breakglass_alerts)" == "$alerts" ]] \
    || die "the replayed code was not let in, but the Control Plane did not visibly refuse it\n$(breakglass_diagnostics)"

  pending="$(breakglass_activations pending)"
  [[ "$(wc -w <<<"$pending")" -eq 4 ]] \
    || die "expected 4 pending activations (two FIDO2 sessions, the locked attempt, the offline code), got: $pending"
  for id in $pending; do
    reviewed="$(api_ok POST "/v1/breakglass/activations/$id/review" "$(json note "fullstack drill: reviewed")")"
    [[ "$(json_get "$reviewed" reviewStatus)" == reviewed && -n "$(json_get "$reviewed" reviewer)" ]] \
      || die "reviewing activation $id did not record a reviewer: $reviewed"
  done
  [[ -z "$(breakglass_activations pending)" ]] || die "activations still pending after review: $(breakglass_activations pending)"
  ok "break-glass: with the IdP down, a touch-only key was refused unasked; verify-required ecdsa-sk and ed25519-sk keys each opened a time-boxed session with a finalized recording, one alert, one audit and one activation; a lock refused it but left its alert and activation; an offline code worked once; all 4 activations were reviewed"
}

end_groups_leg() {
  local id
  mint_admin_token
  for id in "${GROUPS_RULE_IDS[@]}"; do delete_groups_rule "$id"; done
  CP_EXTRA_FLAGS=()
  GROUPS_CP_LOG=""
  restart_cp "$WORKDIR/cp.log"
  kill "$IDP_PID" 2>/dev/null || true
  await_new_session_allowed "the Control Plane restarted without OIDC" 30
  ok "groups: the Control Plane is back on the configuration every other leg runs against, and $CLIENT_IDENTITY logs in"
}

# ── FR-AUTH-10 / FR-AUTH-11 (W-41): auto-pin, through the real Control Plane. A user with a
# fresh key nobody pinned logs in with an OTP: the client signs with the key first (it resolves
# no pin), then answers the passcode prompt, and the Control Plane pins that proven key on the
# ALLOW. The next connection authenticates by the key alone, with no prompt. A Lock on the
# identity denies the pinned key like any other credential and leaves the pin in place; the
# operator then revokes the pin, and once the lock is gone the key no longer gets in without a
# fresh login. That fresh login pins the key again as a NEW pin: a login never brings a revoked
# pin back, so the revoked id stays off the list of live pins.
autopin_attempt() {
  # $1 = key file, $2 = OTP ('' = publickey only, no prompt), $3 = command
  local methods="publickey" batch="-o BatchMode=yes"
  [[ -n "$2" ]] && { methods="publickey,keyboard-interactive"; batch=""; }
  docker run --rm --network host -v "$1:/mnt/autopin_key:ro" -e SL_OTP="$2" --entrypoint sh \
    "$CLIENT_IMAGE" -c "cp /mnt/autopin_key /root/k && chmod 600 /root/k && \
    printf '#!/bin/sh\necho \"\$SL_OTP\"\n' > /askpass.sh && chmod 755 /askpass.sh && \
    SSH_ASKPASS=/askpass.sh SSH_ASKPASS_REQUIRE=force timeout 60 \
      ssh -p $FS_GW_SSH_PORT -i /root/k -o IdentitiesOnly=yes -o PreferredAuthentications=$methods $batch \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=25 \
        '$NODE_LOGIN%$NODE_NAME@127.0.0.1' '$3' < /dev/null" 2>&1
}

# Prints "<id> <origin>" of the one live pin for fingerprint $2 in the GET /v1/pins answer $1,
# or nothing when there is not exactly one.
autopin_live_pin() {
  python3 -c '
import json, sys
pins = json.loads(sys.argv[1])["pins"]
match = [p for p in pins if p["fingerprint"] == sys.argv[2]]
print(match[0]["id"], match[0].get("origin", "")) if len(match) == 1 else print("", "")' "$1" "$2"
}

# Issues a REST OTP for the run's identity and logs in with key $1 and then that passcode.
autopin_otp_login() {
  local issued otp out
  issued="$(api_ok POST /v1/otp "$(json identity "$CLIENT_IDENTITY" \
    allowedPrincipals "%$(json_list "$NODE_LOGIN")" ttlSeconds %300)")"
  otp="$(json_get "$issued" otp)"
  [[ -n "$otp" ]] || die "POST /v1/otp returned no passcode: $issued"
  out="$(autopin_attempt "$1" "$otp" "echo $2")" \
    || die "the OTP login with $1 failed:\n$out\n--- gateway.log ---\n$(tail -20 "$WORKDIR/gateway.log")"
  grep -q "$2" <<<"$out" || die "the OTP login did not run the command: $out"
}

assert_auto_pin() {
  log "auto-pin: an OTP login pins the proven key; the reconnect is silent; a lock denies it; a revoke ends it, and a later login pins anew"
  local D="$WORKDIR" key fp out rc pins pin_id origin created lock_id new_id
  key="$D/autopin_key"
  mint_admin_token
  rm -f "$key" "$key.pub"; ssh-keygen -t ed25519 -N '' -f "$key" -q
  fp="$(ssh-keygen -lf "$key.pub" | awk '{print $2}')"

  rc=0; out="$(autopin_attempt "$key" "" "echo AUTOPIN_BEFORE")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q AUTOPIN_BEFORE <<<"$out" \
    || die "a key nobody pinned authenticated on its own: $out"

  autopin_otp_login "$key" AUTOPIN_LOGIN

  pins="$(api_ok GET "/v1/pins?identity=$CLIENT_IDENTITY")"
  read -r pin_id origin < <(autopin_live_pin "$pins" "$fp")
  [[ -n "$pin_id" ]] || die "the OTP login created no pin for $fp: $pins"
  [[ "$origin" == "auto" ]] || die "the pin for $fp is not an auto pin (origin=$origin): $pins"

  out="$(autopin_attempt "$key" "" "echo AUTOPIN_SILENT")" \
    || die "the reconnect with the auto-pinned key was not silent:\n$out"
  grep -q AUTOPIN_SILENT <<<"$out" || die "the silent reconnect did not run the command: $out"

  created="$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"identities": [sys.argv[1]]}, "reason": "fullstack: lock a pinned identity"}))' "$CLIENT_IDENTITY")")"
  lock_id="$(json_get "$created" id)"
  [[ -n "$lock_id" ]] || die "POST /v1/locks returned no id: $created"
  rc=0; out="$(autopin_attempt "$key" "" "echo AUTOPIN_LOCKED")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q AUTOPIN_LOCKED <<<"$out" \
    || die "a locked identity got in with its pinned key: $out"
  pins="$(api_ok GET "/v1/pins?identity=$CLIENT_IDENTITY")"
  grep -q "$pin_id" <<<"$pins" || die "the lock deleted the pin; a lock only denies (FR-AUTH-11): $pins"

  api_ok DELETE "/v1/pins/$pin_id" >/dev/null
  api_ok DELETE "/v1/locks/$lock_id" >/dev/null
  await_new_session_allowed "identity lock released" 20
  rc=0; out="$(autopin_attempt "$key" "" "echo AUTOPIN_REVOKED")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q AUTOPIN_REVOKED <<<"$out" \
    || die "a revoked auto pin still let the key in: $out"

  # A fresh login pins the key again, as a new pin: the revoked one is never brought back.
  autopin_otp_login "$key" AUTOPIN_RELOGIN
  pins="$(api_ok GET "/v1/pins?identity=$CLIENT_IDENTITY")"
  read -r new_id origin < <(autopin_live_pin "$pins" "$fp")
  [[ -n "$new_id" && "$origin" == "auto" ]] \
    || die "the OTP login after the revoke did not pin the key again as an auto pin: $pins"
  [[ "$new_id" != "$pin_id" ]] \
    || die "the login after the revoke brought revoked pin $pin_id back instead of creating a new one: $pins"
  out="$(autopin_attempt "$key" "" "echo AUTOPIN_SILENT_AGAIN")" \
    || die "the reconnect with the newly pinned key was not silent:\n$out"
  grep -q AUTOPIN_SILENT_AGAIN <<<"$out" || die "the silent reconnect did not run the command: $out"
  api_ok DELETE "/v1/pins/$new_id" >/dev/null
  ok "auto-pin: an OTP login pinned the proven key ($fp) and the reconnect was silent; a lock denied the pinned key and kept the pin; after the revoke the key needed a fresh login, which pinned it again as a new pin ($new_id, not the revoked $pin_id)"
}

# ── FR-HA-7: a planned shutdown drains to a bounded deadline, proven on the real process.
# SIGTERM the Gateway while a session is still running. With the shipped drain settings
# (pre-drain grace 5s, deadline 30s) the session must end at the deadline, not before it
# and not long after; the process must exit within the worst-case drain (80s with the
# default upload timeout); and the drained session's recording must be finalized and open
# with the customer key. The Gateway is then restarted on its persisted identity, since
# the CP-down case after this still needs one.
assert_sigterm_drain() {
  log "drain: SIGTERM the Gateway with a live session; it must end by the deadline and finalize its recording"
  local D="$WORKDIR" marker="DRAINED_$$" before recording="" ssh_pid sent deadline signed url decrypted
  mint_admin_token
  before="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY" \
    | python3 -c 'import json,sys; print(" ".join(i["id"] for i in json.load(sys.stdin).get("items") or []))')"

  ssh_attempt "$NODE_LOGIN" "$NODE_NAME" "echo $marker; sleep 600" > "$D/drain-session.out" 2>&1 &
  ssh_pid=$!
  deadline=$((SECONDS + 60))
  until grep -q "$marker" "$D/drain-session.out" 2>/dev/null; do
    kill -0 "$ssh_pid" 2>/dev/null || die "the session to drain ended before it was live: $(cat "$D/drain-session.out")"
    [[ $SECONDS -lt $deadline ]] || die "the session to drain never went live: $(cat "$D/drain-session.out")"
    sleep 1
  done

  sent=$SECONDS
  kill -TERM "$GW_PID" || die "could not signal the Gateway"
  while kill -0 "$ssh_pid" 2>/dev/null; do
    [[ $((SECONDS - sent)) -le 50 ]] \
      || die "the live session was still running $((SECONDS - sent))s after SIGTERM, past the 35s drain deadline"
    sleep 1
  done
  DRAIN_SESSION_ENDED=$((SECONDS - sent))
  [[ $DRAIN_SESSION_ENDED -ge 30 ]] \
    || die "the session ended ${DRAIN_SESSION_ENDED}s after SIGTERM, before the drain deadline: it was cut, not drained"
  while kill -0 "$GW_PID" 2>/dev/null; do
    [[ $((SECONDS - sent)) -le 90 ]] \
      || die "the Gateway was still running $((SECONDS - sent))s after SIGTERM, past the 80s worst-case drain"
    sleep 1
  done
  DRAIN_PROCESS_EXITED=$((SECONDS - sent))
  grep -q "tearing down sessions still live at the drain deadline" "$D/gateway.log" \
    || die "gateway.log does not show the drain-deadline teardown; the session ended some other way"

  mint_admin_token
  deadline=$((SECONDS + 60))
  while [[ $SECONDS -lt $deadline ]]; do
    recording="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY" | BEFORE="$before" python3 -c '
import json, os, sys
before = set(os.environ["BEFORE"].split())
for item in json.load(sys.stdin).get("items") or []:
    if item["id"] not in before and item.get("status") == "finalized":
        print(json.dumps(item))
        break')"
    [[ -n "$recording" ]] && break
    sleep 2
  done
  [[ -n "$recording" ]] \
    || die "the drained session has no finalized recording; gateway.log tail:\n$(tail -20 "$D/gateway.log")"
  signed="$(api_ok POST "/v1/recordings/$(json_get "$recording" id)/export")"
  url="$(json_get "$signed" url)"
  rm -f "$D/drained.bin"
  curl -sf -o "$D/drained.bin" "$url" || die "the drained recording's export URL did not serve the object"
  printf '%s' "$recording" > "$D/record-drained.json"
  decrypted="$("$DECRYPT_BIN" --record "$D/record-drained.json" --allow-unanchored --payload \
      "$D/customer_key.pkcs8.der" "$D/drained.bin" 2>"$D/decrypt-drained.err")" \
    || die "the customer key could not read the drained recording as COMPLETE: $(cat "$D/decrypt-drained.err")\n$(sed -n '/^PAYLOAD:/q;p' <<<"$decrypted")"
  grep -qx "STRUCTURE=complete" <<<"$decrypted" \
    || die "the drained recording is not COMPLETE: $(sed -n '/^PAYLOAD:/q;p' <<<"$decrypted")"
  grep -q "$marker" <<<"$decrypted" \
    || die "the drained session's output is not in its decrypted recording"
  ok "drain: the live session ended ${DRAIN_SESSION_ENDED}s after SIGTERM, the Gateway exited at ${DRAIN_PROCESS_EXITED}s, and the session's recording is finalized and decrypts"

  restart_gateway
}

restart_gateway() {
  log "restarting the Gateway on the identity it persisted"
  local listening out
  listening="$(grep -c "outer SSH leg listening" "$WORKDIR/gateway.log" || true)"
  RUST_LOG="${GW_RUST_LOG:-info}" "$GATEWAY_BIN" --config "$WORKDIR/gateway.json" >> "$WORKDIR/gateway.log" 2>&1 &
  GW_PID=$!; PIDS+=("$GW_PID")
  local deadline=$((SECONDS + 120))
  until [[ "$(grep -c "outer SSH leg listening" "$WORKDIR/gateway.log" || true)" -gt "$listening" ]]; do
    kill -0 "$GW_PID" 2>/dev/null || { tail -40 "$WORKDIR/gateway.log" >&2; die "the Gateway exited while restarting"; }
    [[ $SECONDS -lt $deadline ]] || { tail -40 "$WORKDIR/gateway.log" >&2; die "the restarted Gateway's outer leg never started"; }
    sleep 1
  done
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo RESTARTED_OK')" \
    || die "a session through the restarted Gateway failed: $out"
  grep -q RESTARTED_OK <<<"$out" || die "the restarted Gateway did not carry the session: $out"
  ok "the Gateway restarted on its persisted identity and carried a session"
}

# Stops the Gateway with SIGTERM and waits for the process to exit.
stop_gateway() {
  local deadline
  kill -TERM "$GW_PID" 2>/dev/null || true
  deadline=$((SECONDS + 60))
  while kill -0 "$GW_PID" 2>/dev/null; do
    [[ $SECONDS -lt $deadline ]] || die "the Gateway did not exit within 60s of SIGTERM"
    sleep 1
  done
}

# Restarts the Gateway with ssh.proxy_jump.enabled set to $1 (true or false).
restart_gateway_with_proxy_jump() {
  stop_gateway
  python3 - "$WORKDIR/gateway.json" "$1" <<'PY' || die "could not set ssh.proxy_jump.enabled in gateway.json"
import json, sys
path, enabled = sys.argv[1], sys.argv[2] == "true"
with open(path) as f:
    cfg = json.load(f)
cfg["ssh"]["proxy_jump"] = {"enabled": enabled}
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
PY
  restart_gateway
}

# `ssh -J` through the Gateway to $NODE_LOGIN@$3 (default $NODE_NAME), running $1. The jump
# host (the Gateway's own front door) is not what is under test, so its key is not checked.
# The inner host is checked strictly against $2, the only known_hosts the client has for it.
proxyjump_attempt() {
  local target="${3:-$NODE_NAME}"
  docker run --rm --network host -v "$WORKDIR/client_key:/mnt/client_key:ro" -e KNOWN_HOSTS="$2" \
    --entrypoint sh "$CLIENT_IMAGE" -c "
    cp /mnt/client_key /root/k && chmod 600 /root/k && printf '%s\n' \"\$KNOWN_HOSTS\" > /root/known_hosts && \
    printf '%s\n' 'Host sl-gateway' '  HostName 127.0.0.1' '  Port $FS_GW_SSH_PORT' '  User jump' \
      '  StrictHostKeyChecking no' '  UserKnownHostsFile /dev/null' \
      'Host $target' '  ProxyJump sl-gateway' '  StrictHostKeyChecking yes' '  UserKnownHostsFile /root/known_hosts' \
      'Host *' '  IdentityFile /root/k' '  IdentitiesOnly yes' '  PreferredAuthentications publickey' \
      '  BatchMode yes' '  ConnectTimeout 25' > /root/ssh_config && \
    timeout 60 ssh -F /root/ssh_config '$NODE_LOGIN@$target' '$1' < /dev/null" 2>&1
}

# ProxyJump hop decisions the CP recorded for the client's identity with outcome $1: the
# authz.decision events whose detail carries purpose proxy_jump_hop.
hop_decisions() {
  api_ok GET "/v1/audit-events?action=authz.decision&outcome=$1&subject=$CLIENT_IDENTITY" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items") or []
print(sum(1 for e in items if (e.get("detail") or {}).get("purpose") == "proxy_jump_hop"))'
}

host_cert_signatures() {
  api_ok GET "/v1/audit-events?action=gateway.host_cert.sign&outcome=success" | PRINCIPAL="$1" python3 -c '
import json, os, sys
items = json.load(sys.stdin).get("items") or []
print(sum(1 for e in items if (e.get("detail") or {}).get("principals") == os.environ["PRINCIPAL"]))'
}

# ── FR-ADDR-1 ProxyJump (experimental, off by default): `ssh -J gw deploy@web-01`. The Gateway
# terminates the inner hop itself and presents a host certificate that the Control Plane's
# host CA signs for the node. A client that trusts only that CA (an @cert-authority line,
# StrictHostKeyChecking yes) verifies the hop with no trust-on-first-use; one that trusts any
# other CA refuses it. The Gateway runs with ssh.proxy_jump.enabled only for this leg.
assert_proxy_jump() {
  log "ProxyJump: ssh -J through the Gateway, the inner hop verified against the host CA alone"
  local host_ca other_ca signed allowed denied lock_id deny_id deadline before after out rc marker="PROXYJUMP_OK_$$"
  restart_gateway_with_proxy_jump true
  mint_admin_token
  host_ca="$(json_get "$(api_ok GET /v1/cas/host/public-key)" opensshPublicKey)"
  [[ -n "$host_ca" ]] || die "the Control Plane exports no host CA public key"

  signed="$(host_cert_signatures "$NODE_NAME")"
  allowed="$(hop_decisions success)"; denied="$(hop_decisions denied)"
  before="$(gateway_log_plain | grep -c 'ProxyJump: terminating inner hop' || true)"
  out="$(proxyjump_attempt "echo $marker" "@cert-authority $NODE_NAME $host_ca")" \
    || die "a ProxyJump session verified against the host CA failed:\n$out\n--- gateway.log ---\n$(tail -20 "$WORKDIR/gateway.log")"
  grep -q "$marker" <<<"$out" || die "the ProxyJump session did not run its command: $out"
  after="$(gateway_log_plain | grep -c 'ProxyJump: terminating inner hop' || true)"
  [[ "$after" -gt "$before" ]] || die "the session ran, but gateway.log shows no ProxyJump inner hop: the jump was not terminated at the Gateway"
  [[ "$(host_cert_signatures "$NODE_NAME")" -gt "$signed" ]] \
    || die "the CP recorded no gateway.host_cert.sign for $NODE_NAME"
  [[ "$(hop_decisions success)" -gt "$allowed" ]] \
    || die "the CP recorded no allowed ProxyJump hop decision before signing the host certificate"

  # A name that is no registered node: the hop is refused before any certificate, so the
  # Gateway's key is never certified as that host.
  rc=0; out="$(proxyjump_attempt 'echo PROXYJUMP_GHOST_SHOULD_NOT_RUN' "@cert-authority * $host_ca" ghost-01)" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q PROXYJUMP_GHOST_SHOULD_NOT_RUN <<<"$out" \
    || die "a ProxyJump to an unregistered name ran: $out"
  [[ "$(hop_decisions denied)" -gt "$denied" ]] \
    || die "the CP recorded no denied ProxyJump hop decision for an unregistered name"
  [[ "$(host_cert_signatures ghost-01)" -eq 0 ]] || die "the CP certified the unregistered name ghost-01"

  # A lock on the identity is checked in the hop decision: refused, with no certificate.
  signed="$(host_cert_signatures "$NODE_NAME")"; denied="$(hop_decisions denied)"
  lock_id="$(json_get "$(api_ok POST /v1/locks "$(python3 -c '
import json, sys
print(json.dumps({"target": {"identities": [sys.argv[1]]}, "reason": "fullstack: a lock beats a ProxyJump hop"}))' "$CLIENT_IDENTITY")")" id)"
  [[ -n "$lock_id" ]] || die "POST /v1/locks returned no id"
  rc=0; out="$(proxyjump_attempt 'echo PROXYJUMP_LOCKED_SHOULD_NOT_RUN' "@cert-authority $NODE_NAME $host_ca")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q PROXYJUMP_LOCKED_SHOULD_NOT_RUN <<<"$out" \
    || die "a locked identity got through a ProxyJump hop: $out"
  [[ "$(hop_decisions denied)" -gt "$denied" && "$(host_cert_signatures "$NODE_NAME")" -eq "$signed" ]] \
    || die "the locked identity's hop was not refused at the hop decision, or a certificate was still signed"
  api_ok DELETE "/v1/locks/$lock_id" >/dev/null
  deadline=$((SECONDS + 30))
  until grep -q "lock_id=$lock_id" <<<"$(gateway_log_plain | grep 'lock cleared')"; do
    [[ $SECONDS -lt $deadline ]] || die "the Gateway's lock feed never cleared lock $lock_id"
    sleep 1
  done

  # A data-plane deny rule for the identity on the node is checked in the hop decision too:
  # refused, with no certificate. The rule is then deleted.
  signed="$(host_cert_signatures "$NODE_NAME")"; denied="$(hop_decisions denied)"
  deny_id="$(json_get "$(api_ok POST /v1/rules "$(IDENTITY="$CLIENT_IDENTITY" LOGIN="$NODE_LOGIN" python3 -c '
import json, os
print(json.dumps({"name": "fullstack-proxyjump-deny",
                  "identitySelector": {"identities": [os.environ["IDENTITY"]]},
                  "nodeLabelSelector": {"env": {"op": "eq", "value": "fullstack"}},
                  "principals": [os.environ["LOGIN"]],
                  "effect": "deny"}))')")" id)"
  [[ -n "$deny_id" ]] || die "POST /v1/rules returned no id for the deny rule"
  rc=0; out="$(proxyjump_attempt 'echo PROXYJUMP_DENIED_SHOULD_NOT_RUN' "@cert-authority $NODE_NAME $host_ca")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q PROXYJUMP_DENIED_SHOULD_NOT_RUN <<<"$out" \
    || die "a deny rule did not stop a ProxyJump hop: $out"
  [[ "$(hop_decisions denied)" -gt "$denied" && "$(host_cert_signatures "$NODE_NAME")" -eq "$signed" ]] \
    || die "the denied identity's hop was not refused at the hop decision, or a certificate was still signed"
  api_ok DELETE "/v1/rules/$deny_id" >/dev/null

  ssh-keygen -t ed25519 -N '' -f "$WORKDIR/other-ca" -q -C other-ca
  other_ca="$(cut -d' ' -f1,2 "$WORKDIR/other-ca.pub")"
  rc=0; out="$(proxyjump_attempt 'echo PROXYJUMP_OTHER_CA_SHOULD_NOT_RUN' "@cert-authority $NODE_NAME $other_ca")" || rc=$?
  [[ $rc -ne 0 ]] && ! grep -q PROXYJUMP_OTHER_CA_SHOULD_NOT_RUN <<<"$out" \
    || die "a client trusting a different CA accepted the ProxyJump hop: $out"
  grep -qi 'host key verification failed' <<<"$out" \
    || die "the hop was refused, but not by the client's host-key check: $out"

  restart_gateway_with_proxy_jump false
  ok "ProxyJump: ssh -J ran a session through the Gateway's inner hop after an allowed hop decision; its host certificate, signed by the host CA for $NODE_NAME, was verified with no TOFU; an unregistered name, a locked identity and a deny rule were each refused at the hop decision with no certificate; a client trusting another CA refused the hop"
}

# ── With the real CP DOWN, a new session must fail CLOSED - never fail-open. LAST case
# (it kills the CP). The full-stack proves this in a way MockCp cannot: a real dead decision plane.
# ── the shipped systemd unit, with the privilege drop ────────────────────────
# release#240: under the shipped unit with hardening.run_as_user set, a 1.0.0 Gateway
# refused every session. It created what it keeps in its data directory as root, before
# the drop, and the unit gives root no CAP_DAC_OVERRIDE, so neither the dropped process
# nor a restarted root could use it. This leg runs a second Gateway the way a bare-metal
# install does: the shipped unit file, unchanged but for this run's paths, started as
# root under the unit's capability bounding set, binding a privileged port, and dropping
# to a system user with the hardened profile. It has to record a session, start again on
# the state it left, and renew its identity into the data directory after the drop.
# Needs systemd and passwordless sudo; everything it installs is removed on exit.
SYSTEMD_UNIT="sl-fullstack-gateway-$$"
SYSTEMD_USER="${FS_SYSTEMD_USER:-sl-fs-gateway}"
SYSTEMD_USER_CREATED=""
SYSTEMD_INSTALLED=""
SYSTEMD_DIR="/run/sl-fullstack-$$"
SYSTEMD_DATA_DIR="/var/lib/sl-fullstack-gateway-$$"
FS_GW_SYSTEMD_SSH_PORT="${FS_GW_SYSTEMD_SSH_PORT:-822}"
GW_SYSTEMD_NAME="${GW_NAME}-systemd"
SYSTEMD_GENERATION=""
SYSTEMD_RESTART_GENERATION=""
SYSTEMD_HANDED_OVER=""

systemd_journal() { sudo journalctl -u "$SYSTEMD_UNIT" --no-pager -o cat 2>/dev/null || true; }
systemd_listening() { grep -c "outer SSH leg listening" <<<"$(systemd_journal)" || true; }
systemd_ssh() { FS_GW_SSH_PORT="$FS_GW_SYSTEMD_SSH_PORT" ssh_attempt "$@"; }

install_systemd_gateway() {
  command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] \
    || die "the systemd leg needs a host that runs systemd"
  sudo -n true 2>/dev/null || die "the systemd leg needs passwordless sudo: the unit starts the Gateway as root"
  local D="$WORKDIR" minted token caps
  mint_admin_token
  minted="$(api_ok POST /v1/gateway-enrollment-tokens "$(json gatewayName "$GW_SYSTEMD_NAME" ttlSeconds %7200)")"
  token="$(json_get "$minted" token)"
  [[ -n "$token" ]] || die "the mint returned no token for $GW_SYSTEMD_NAME: $minted"

  if ! id -u "$SYSTEMD_USER" >/dev/null 2>&1; then
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$SYSTEMD_USER" \
      || die "could not create the system user $SYSTEMD_USER"
    SYSTEMD_USER_CREATED=1
  fi
  SYSTEMD_INSTALLED=1
  # ProtectHome=yes hides /home, where CI checks the repository out, so the binary, its
  # config and the Control Plane's CA go under /run, root's, as /etc/sessionlayer is.
  sudo install -d -m 0755 "$SYSTEMD_DIR"
  sudo install -m 0755 "$GATEWAY_BIN" "$SYSTEMD_DIR/sessionlayer-gateway"
  sudo install -m 0644 "$D/ca.pem" "$SYSTEMD_DIR/cp-mtls-ca.pem"
  # installation/gateway.md's own step: `sudo install -d -m 0700 /var/lib/sessionlayer-gateway`.
  sudo install -d -m 0700 "$SYSTEMD_DATA_DIR"

  # The hardened profile of installation/gateway.md, this run's paths in place of
  # /etc/sessionlayer and /var/lib/sessionlayer-gateway. The spool threshold is the small
  # one, so a session spills ciphertext into the spool as run_as_user. A renew-ahead
  # fraction of 0 renews at once, and then about once a minute, all after the drop.
  CP_MTLS_ENDPOINT="$FS_GW_CP_MTLS_ENDPOINT" \
  CP_SERVER_NAME="$FS_GW_CP_SERVER_NAME" \
  GW_DATA_DIR="$SYSTEMD_DATA_DIR" \
  GW_ENROLL_TOKEN="$token" \
  GW_CA_PEM="$SYSTEMD_DIR/cp-mtls-ca.pem" \
  GW_NAME="$GW_SYSTEMD_NAME" \
  GW_SSH_ADDR="127.0.0.1:${FS_GW_SYSTEMD_SSH_PORT}" \
  GW_HARDENING='{}' \
  GW_SPOOL_THRESHOLD=65536 \
  GW_MAX_DECISION_TTL_SECS="$GW_MAX_DECISION_TTL_SECS" \
    envsubst '${CP_MTLS_ENDPOINT} ${CP_SERVER_NAME} ${GW_DATA_DIR} ${GW_ENROLL_TOKEN} ${GW_CA_PEM} ${GW_NAME} ${GW_SSH_ADDR} ${GW_HARDENING} ${GW_SPOOL_THRESHOLD} ${GW_MAX_DECISION_TTL_SECS}' \
    < "$SCRIPT_DIR/config/gateway-core.json.tmpl" > "$D/gateway-systemd.json"
  python3 - "$D/gateway-systemd.json" "$SYSTEMD_USER" "$SYSTEMD_DIR" "$SYSTEMD_DATA_DIR" <<'PY' \
    || die "could not render the systemd Gateway's config"
import json, sys
path, user, etc, data = sys.argv[1:]
with open(path) as f:
    cfg = json.load(f)
cfg["identity"].update(renew_ahead_fraction=0.0, renew_jitter_fraction=0.0)
cfg["hardening"] = {
    "run_as_user": user,
    "landlock": {
        "enabled": True,
        "read_only_paths": [etc, "/etc/ssl/certs", "/etc/resolv.conf", "/etc/hosts",
                            "/etc/nsswitch.conf", "/lib", "/lib64", "/usr/lib", "/dev", "/proc"],
        "read_write_paths": [data],
    },
    "seccomp": {"mode": "enforce"},
}
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
PY
  # Root's and 0600, like a gateway.json that carries its enrolment token.
  sudo install -m 0600 "$D/gateway-systemd.json" "$SYSTEMD_DIR/gateway.json"

  # The shipped unit file as it is. The drop-in names this run's binary, config and data
  # directory, and turns the restart on failure off, so a failed start fails the leg.
  sudo install -m 0644 "$GW_REPO/deploy/systemd/sessionlayer-gateway.service" \
    "/run/systemd/system/$SYSTEMD_UNIT.service"
  sudo install -d -m 0755 "/run/systemd/system/$SYSTEMD_UNIT.service.d"
  printf '%s\n' '[Service]' 'ExecStart=' \
    "ExecStart=$SYSTEMD_DIR/sessionlayer-gateway --config $SYSTEMD_DIR/gateway.json" \
    'ReadWritePaths=' "ReadWritePaths=$SYSTEMD_DATA_DIR" 'Restart=no' \
    "Environment=RUST_LOG=${GW_RUST_LOG:-info}" \
    | sudo tee "/run/systemd/system/$SYSTEMD_UNIT.service.d/fullstack.conf" >/dev/null
  sudo systemctl daemon-reload

  # The point of the leg: root here has CAP_CHOWN and no CAP_DAC_OVERRIDE.
  caps="$(systemctl show -p CapabilityBoundingSet --value "$SYSTEMD_UNIT")"
  grep -qw cap_chown <<<"$caps" || die "the unit's bounding set lost CAP_CHOWN: $caps"
  ! grep -qw cap_dac_override <<<"$caps" || die "the unit's bounding set grants CAP_DAC_OVERRIDE: $caps"
  ok "systemd: the shipped unit installed as $SYSTEMD_UNIT (bounding set: $caps); data dir $SYSTEMD_DATA_DIR is root's, 0700"
}

# Starts or restarts the unit and waits for one more "outer SSH leg listening" line.
start_systemd_gateway() {
  local verb="$1" seen deadline=$((SECONDS + 180))
  seen="$(systemd_listening)"
  sudo systemctl "$verb" "$SYSTEMD_UNIT" || die "systemctl $verb $SYSTEMD_UNIT failed:\n$(systemd_journal | tail -40)"
  until [[ "$(systemd_listening)" -gt "$seen" ]]; do
    ! systemctl is-failed --quiet "$SYSTEMD_UNIT" \
      || die "the systemd Gateway exited while starting:\n$(systemd_journal | tail -40)"
    [[ $SECONDS -lt $deadline ]] || die "the systemd Gateway's outer leg never started:\n$(systemd_journal | tail -40)"
    sleep 1
  done
}

# The serving process runs as the user with no capability left.
assert_systemd_gateway_dropped() {
  local pid uid gid status
  pid="$(systemctl show -p MainPID --value "$SYSTEMD_UNIT")"
  [[ -n "$pid" && "$pid" != 0 ]] || die "$SYSTEMD_UNIT has no main process"
  uid="$(id -u "$SYSTEMD_USER")"
  gid="$(id -g "$SYSTEMD_USER")"
  status="$(sudo cat "/proc/$pid/status")" || die "could not read /proc/$pid/status"
  [[ "$(awk '/^Uid:/ {print $2, $3, $4, $5}' <<<"$status")" == "$uid $uid $uid $uid" ]] \
    || die "the Gateway's uids are not all $SYSTEMD_USER's ($uid): $(grep '^Uid:' <<<"$status")"
  [[ "$(awk '/^Gid:/ {print $2, $3, $4, $5}' <<<"$status")" == "$gid $gid $gid $gid" ]] \
    || die "the Gateway's gids are not all $gid: $(grep '^Gid:' <<<"$status")"
  [[ "$(awk '/^CapPrm:/ {print $2}' <<<"$status")" == 0000000000000000 && \
     "$(awk '/^CapEff:/ {print $2}' <<<"$status")" == 0000000000000000 ]] \
    || die "the Gateway kept capabilities after the drop: $(grep '^Cap' <<<"$status")"
}

# Everything in the data directory is the user's, directories 0700 and files 0600.
assert_systemd_data_dir_private() {
  local uid gid listing bad want
  uid="$(id -u "$SYSTEMD_USER")"
  gid="$(id -g "$SYSTEMD_USER")"
  listing="$(sudo find "$SYSTEMD_DATA_DIR" -printf '%U %G %m %y %P\n')" || die "could not list $SYSTEMD_DATA_DIR"
  bad="$(awk -v u="$uid" -v g="$gid" '$1 != u || $2 != g || ($4 == "d" && $3 != "700") || ($4 == "f" && $3 != "600") || ($4 != "d" && $4 != "f")' <<<"$listing")"
  [[ -z "$bad" ]] || die "the data directory holds something not $SYSTEMD_USER's alone (uid $uid, dirs 0700, files 0600):\n$bad\n--- all ---\n$listing"
  for want in "f .gateway-identity.lock" "f identity.json" "f recording-hedge.key" "d recording-spool"; do
    grep -q " $want$" <<<"$listing" || die "the data directory has no ${want#* }:\n$listing"
  done
}

# A session through the systemd Gateway, its recording finalized and read with the
# customer key. The output is over the spool threshold, so it spills to disk first.
assert_systemd_session_records() {
  local marker="$1" D="$WORKDIR" before out recording="" deadline signed url decrypted
  mint_admin_token
  before="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY" \
    | python3 -c 'import json,sys; print(" ".join(i["id"] for i in json.load(sys.stdin).get("items") or []))')"
  out="$(systemd_ssh "$NODE_LOGIN" "$NODE_NAME" "head -c 120000 /dev/zero | base64; echo $marker")" \
    || die "a session through the systemd Gateway failed: $(tail -5 <<<"$out")\n--- journal ---\n$(systemd_journal | tail -30)"
  grep -q "^$marker$" <<<"$out" || die "the systemd Gateway did not carry the session: $(tail -5 <<<"$out")"
  deadline=$((SECONDS + 90))
  while [[ $SECONDS -lt $deadline ]]; do
    recording="$(api_ok GET "/v1/recordings?identity=$CLIENT_IDENTITY" | BEFORE="$before" python3 -c '
import json, os, sys
before = set(os.environ["BEFORE"].split())
for item in json.load(sys.stdin).get("items") or []:
    if item["id"] not in before and item.get("status") == "finalized":
        print(json.dumps(item))
        break')"
    [[ -n "$recording" ]] && break
    sleep 2
  done
  [[ -n "$recording" ]] \
    || die "the systemd Gateway's session has no finalized recording:\n$(systemd_journal | tail -30)"
  signed="$(api_ok POST "/v1/recordings/$(json_get "$recording" id)/export")"
  url="$(json_get "$signed" url)"
  rm -f "$D/systemd.bin"
  curl -sf -o "$D/systemd.bin" "$url" || die "the systemd session's export URL did not serve the object"
  printf '%s' "$recording" > "$D/record-systemd.json"
  decrypted="$("$DECRYPT_BIN" --record "$D/record-systemd.json" --allow-unanchored --payload \
      "$D/customer_key.pkcs8.der" "$D/systemd.bin" 2>"$D/decrypt-systemd.err")" \
    || die "the customer key could not read the systemd session's recording: $(cat "$D/decrypt-systemd.err")"
  grep -qx "STRUCTURE=complete" <<<"$decrypted" \
    || die "the systemd session's recording is not COMPLETE: $(sed -n '/^PAYLOAD:/q;p' <<<"$decrypted")"
  grep -q "$marker" <<<"$decrypted" || die "the systemd session's output is not in its decrypted recording"
}

systemd_generation() {
  sudo python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["generation"])' \
    "$SYSTEMD_DATA_DIR/identity.json" 2>/dev/null || true
}

# Waits for identity.json to carry a generation above $1, written by the renew-ahead loop
# of the process that dropped; sets SYSTEMD_RENEWED to it.
await_systemd_renewal() {
  local floor="$1" deadline=$((SECONDS + 150)) gen
  while :; do
    gen="$(systemd_generation)"
    [[ -n "$gen" && "$gen" -gt "$floor" ]] && break
    [[ $SECONDS -lt $deadline ]] \
      || die "the systemd Gateway did not renew its identity past generation $floor (now '${gen}'):\n$(systemd_journal | grep -iE 'renew|identity' | tail -20)"
    sleep 2
  done
  grep -q "renewed mTLS identity" <<<"$(systemd_journal)" \
    || die "identity.json moved to generation $gen with no renewal in the journal"
  SYSTEMD_RENEWED="$gen"
}

assert_systemd_run_as_user() {
  log "systemd: the shipped unit, hardening.run_as_user=$SYSTEMD_USER, root binding :$FS_GW_SYSTEMD_SSH_PORT then dropping"
  local SYSTEMD_RENEWED=""
  install_systemd_gateway
  start_systemd_gateway start
  assert_systemd_gateway_dropped
  assert_systemd_session_records "SYSTEMD_FIRST_$$"
  await_systemd_renewal 0
  SYSTEMD_GENERATION="$SYSTEMD_RENEWED"
  assert_systemd_data_dir_private
  SYSTEMD_HANDED_OVER="$(awk -F'handed_over=' '/privilege dropped after bind/ { split($2, n, " "); print n[1]; exit }' <<<"$(systemd_journal)")"
  [[ -n "$SYSTEMD_HANDED_OVER" && "$SYSTEMD_HANDED_OVER" -ge 1 ]] \
    || die "the first start did not hand the data directory over before the drop:\n$(systemd_journal | head -20)"
  ok "systemd: dropped to $SYSTEMD_USER after binding :$FS_GW_SYSTEMD_SSH_PORT; a session recorded and decrypted; the identity renewed to generation $SYSTEMD_GENERATION"

  # Root again, on a data directory that is now the user's and that root cannot open.
  start_systemd_gateway restart
  assert_systemd_gateway_dropped
  grep -q "handed_over=0" <<<"$(systemd_journal)" \
    || die "the restart changed the owner of something in the data directory:\n$(systemd_journal | grep 'privilege dropped')"
  grep -q "loaded persisted mTLS identity" <<<"$(systemd_journal)" \
    || die "the restarted Gateway did not load the identity it persisted:\n$(systemd_journal | tail -30)"
  assert_systemd_session_records "SYSTEMD_RESTARTED_$$"
  await_systemd_renewal "$SYSTEMD_GENERATION"
  SYSTEMD_RESTART_GENERATION="$SYSTEMD_RENEWED"
  assert_systemd_data_dir_private
  sudo systemctl stop "$SYSTEMD_UNIT" || die "could not stop $SYSTEMD_UNIT"
  ok "systemd: restarted on its own state, carried and recorded a session, and renewed to generation $SYSTEMD_RESTART_GENERATION; the data directory is $SYSTEMD_USER's alone"
}

# Removes what install_systemd_gateway put on the host. Runs from cleanup, on every exit.
teardown_systemd_gateway() {
  [[ -n "$SYSTEMD_INSTALLED" ]] || return 0
  sudo systemctl stop "$SYSTEMD_UNIT" >/dev/null 2>&1 || true
  sudo rm -rf "/run/systemd/system/$SYSTEMD_UNIT.service" "/run/systemd/system/$SYSTEMD_UNIT.service.d"
  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  sudo systemctl reset-failed "$SYSTEMD_UNIT" >/dev/null 2>&1 || true
  sudo rm -rf "$SYSTEMD_DIR" "$SYSTEMD_DATA_DIR"
  if [[ -n "$SYSTEMD_USER_CREATED" ]]; then sudo userdel "$SYSTEMD_USER" >/dev/null 2>&1 || true; fi
}

assert_cp_down() {
  log "CP-down: killing the real CP; a NEW session MUST fail closed (never fail-open)"
  kill "$CP_PID" 2>/dev/null || true
  local d=$((SECONDS + 25))
  while kill -0 "$CP_PID" 2>/dev/null && [[ $SECONDS -lt $d ]]; do sleep 1; done
  ! curl -sf "$CP_REST/v1/healthz" >/dev/null 2>&1 || die "CP still healthy after kill; cannot prove CP-down"
  local out rc=0
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo CPDOWN_SHOULD_NOT_RUN')" || rc=$?
  [[ $rc -ne 0 ]] || die "a session SUCCEEDED with the CP DOWN (fail-OPEN): $out"
  grep -q CPDOWN_SHOULD_NOT_RUN <<<"$out" && die "the command RAN with the CP down - fail-open: $out"
  ok "CP-down: with the real CP down, the new session failed closed (rc=$rc); the Gateway never fails open"
}

report() {
  cat <<EOF

$(printf '\033[32m========================================================\033[0m')
$(printf '\033[32m  FULL-STACK CROSS-REPO E2E PASSED (topology=%s)\033[0m' "$TOPOLOGY")
$(printf '\033[32m========================================================\033[0m')
  Real CP jar   : $CP_JAR  (mTLS :$FS_CP_MTLS_PORT, REST :$FS_CP_REST_PORT)
  Real Gateway  : $GATEWAY_BIN  (agentless, ssh :$FS_GW_SSH_PORT)
  Real node     : $NODE_NAME container, sshd :$NODE_PORT (session-CA cert auth, pinned host key)
  First install : bootstrap claim -> machine identity -> trust anchor + session CA ->
                  recording key + WORM ratchet -> rule + pin -> gateway token -> node,
                  every step over REST with the database unreachable
  Session       : ssh $NODE_LOGIN%$NODE_NAME@gw ran on the node via the REAL CP Authorize decision
  OTP           : a passcode issued over REST logged a key-less client in; reuse refused
  User cert     : user-facing CA moved onto Vault over REST; a key the user signed in Vault
                  logged in as $CLIENT_IDENTITY; refused before the move and from another mount
  Auto-pin      : an OTP login pinned the proven key; silent reconnect; lock denied it; revoke ended it;
                  a later login pinned it again as a new pin, never the revoked one
  FIDO2 cert    : ecdsa-sk and ed25519-sk keys signed in Vault logged in with a FIDO assertion
  FIDO2 pin     : a touch-only and a verify-required ecdsa-sk key, each proven before a
                  device-flow sign-in, were auto-pinned; the next connection authenticated
                  with the key alone; after a revoke the key fell back to the device flow
  ProxyJump     : ssh -J ran through the Gateway's inner hop after an allowed hop decision,
                  its host certificate signed by the host CA and verified with no TOFU; an
                  unregistered name, a lock and a deny rule got no certificate; another CA was refused
  Recording     : exported over REST and opened with the offline customer private key
  IdP groups    : membership from the CP's own snapshot of an OIDC double's tokens: a
                  device-flow sign-in let alice in (${GROUPS_DEVICE_ALLOW_SECS}s after approval) and
                  denied mallory; a pin refused on missing membership passed after an IdP
                  bearer; a group lock ended a member's shell in ${GROUPS_LOCK_TEARDOWN_SECS}s and spared
                  a non-member's; unknown membership fell under it in ${GROUPS_UNKNOWN_TEARDOWN_SECS}s; a
                  snapshot gone stale ended a shell ${GROUPS_STALE_TEARDOWN_SECS}s after its TTL, no new lock
  Break-glass   : with the IdP down, verify-required ecdsa-sk and ed25519-sk keys and a
                  single-use offline code opened alerted, recorded, time-boxed sessions; a
                  touch-only key and a lock were refused; every activation was reviewed
  Key Vault     : session CA rotated onto $KEYVAULT_URL over REST; a second session was
                  signed there (fail-closed proven with the vault stopped)
  AWS KMS       : session CA rotated on again, off Key Vault onto a key in local-kms
                  at $KMS_ENDPOINT; a session ran on a certificate signed there;
                  fail-closed proven with KMS stopped, then a fresh key adopted and a
                  normal session proven on it ($KMS_KEY_ARN)
  Replicas      : a second CP replica on the same database, the Gateway streaming from it;
                  a lock created on the other replica ended a live session in
                  ${HA_LOCK_TEARDOWN_SECS}s, a quarantine (kill) in ${HA_QUARANTINE_TEARDOWN_SECS}s,
                  and both releases let sessions through again
  Replica kill  : replica B killed with a session live: the session kept running, a new
                  session established in ${HA_KILL_NEW_SESSION_SECS}s via replica A, and a lock
                  on A ended the session in ${HA_KILL_LOCK_TEARDOWN_SECS}s
  Drain         : SIGTERM with a live session: it ended ${DRAIN_SESSION_ENDED}s after the
                  signal, the process exited at ${DRAIN_PROCESS_EXITED}s, and its recording
                  was finalized and decrypted; the Gateway restarted on its identity
  systemd       : the shipped unit started a second Gateway as root, which bound
                  :$FS_GW_SYSTEMD_SSH_PORT, handed its data directory to $SYSTEMD_USER and dropped
                  to it; it recorded a session, renewed its identity (generation
                  $SYSTEMD_GENERATION), restarted on its own state, recorded again and renewed
                  again (generation $SYSTEMD_RESTART_GENERATION), all in a data directory that
                  is $SYSTEMD_USER's alone
  Logs          : $WORKDIR/{cp,cp-groups,cp-groups-stale,gateway}.log, groups/idp-requests.log,
                  kms/kms.env; the systemd Gateway's journal in the evidence directory
EOF
}

# Under a hardened profile the recorder spills ciphertext to disk once a
# session exceeds the (deliberately small) spool threshold. That spool MUST land in
# a Landlock-allowed path (the data-dir), not /tmp - a /tmp spool would EACCES and,
# in strict mode, tear the session down mid-flight. Force a spill with a large-output
# session and assert it still succeeds; every non-hardened run skips this.
assert_spill() {
  case "${FS_HARDENING:-off}" in
    full | seccomp) : ;;
    *) return 0 ;;
  esac
  log "recorder spill: forcing a spill (>64KiB output) under hardening=$FS_HARDENING - must NOT tear down"
  local out rc=0
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'head -c 300000 /dev/zero | base64; echo SPILL_OK')" || rc=$?
  { [[ $rc -eq 0 ]] && grep -q SPILL_OK <<<"$out"; } \
    || die "large-output session failed under hardening - the ciphertext spool was likely EACCES'd (e.g. /tmp not in the Landlock set):\n$(tail -40 "$WORKDIR/gateway.log")"
  [[ -d "$WORKDIR/gw-data/recording-spool" ]] \
    || die "expected the spool dir under the data-dir (gw-data/recording-spool)"
  ok "recorder spill under hardening=$FS_HARDENING succeeded - spool in the data-dir, strict session intact"
}


# ── TOPOLOGY=agent: the outbound-agent leg ───────────────────────────────────
#
# What this topology proves that the core one structurally cannot: a node the Gateway
# NEVER dials. The Agent dials OUT to the Gateway and splices each dial-back to the sshd
# in its own container, and the Control Plane's view of whether that node is usable comes
# from a presence claim rather than from anything anyone can reach out and probe.
#
# The health arc it walks is the whole point, and every value in it is asserted:
#   unhealthy - the Agent joined a name nobody registered, so the CP auto-created the node
#               with NO host anchor. It holds a live control channel and is still unusable,
#               because the Gateway never TOFUs. Presence alone must NOT read as healthy.
#   healthy - after the anchor is repaired over REST, with owningGateway naming this
#               Gateway.
#   unknown - a second node, anchored at registration, that no Agent ever joins.
# A run that returned a constant would fail two of those three.

build_agent_node_image() {
  if [[ -z "${FS_FORCE_BUILD:-}" ]] && docker image inspect "$AGENT_NODE_IMAGE" >/dev/null 2>&1; then
    log "reusing existing agent-node image ($AGENT_NODE_IMAGE)"
    return
  fi
  log "building the agent-node fixture image ($AGENT_NODE_IMAGE)"
  docker build -q -t "$AGENT_NODE_IMAGE" \
    --build-arg "NODE_IMAGE=$NODE_IMAGE" "$SCRIPT_DIR/agent-node" >/dev/null \
    || die "agent-node image build failed"
}

# A join token scoped to a node name the CP has never seen. Minting does not require the
# node to exist - which is exactly how a node comes to exist with no anchor.
issue_agent_join_token() {
  operator_step "issue the agent join token" rest-only
  local minted listed
  minted="$(api_ok POST /v1/join-tokens "$(json nodeName "$NODE_NAME" ttlSeconds %7200)")"
  AGENT_JOIN_TOKEN="$(json_get "$minted" token)"
  [[ -n "$AGENT_JOIN_TOKEN" ]] || die "the join-token mint returned no token: $minted"
  listed="$(api_ok GET /v1/join-tokens)"
  ! grep -qF "$AGENT_JOIN_TOKEN" <<<"$listed" || die "the list response leaked the raw join token"
  ok "agent join token minted over REST (single-use, scoped to '$NODE_NAME')"
}

register_unjoined_agent_node() {
  operator_step "register a second agent node that no Agent will join" rest-only
  local created
  created="$(api_ok POST /v1/nodes "$(NODE="$UNJOINED_NODE" HK="$NODE_HOSTKEY_LINE" python3 -c '
import json, os
print(json.dumps({"name": os.environ["NODE"], "connectorKind": "agent",
                  "labels": {"env": "fullstack"}, "pinnedHostKey": os.environ["HK"]}))')")"
  UNJOINED_NODE_ID="$(json_get "$created" id)"
  [[ -n "$UNJOINED_NODE_ID" ]] || die "POST /v1/nodes returned no id for $UNJOINED_NODE: $created"
  ok "registered $UNJOINED_NODE (agent, anchored, unclaimed)"
}

# The advertise URL is an ADDRESS, not the Gateway's name, for the same reason the Agent's
# own endpoints are: it is handed to the Agent in a dial-back instruction, and the Agent
# resolves it AFTER Landlock has taken /etc/resolv.conf and /etc/hosts away from it. A named
# advertise URL produces a dial-back the agent simply refuses, which surfaces at the Gateway
# as an opaque "agent refused the dial-back". The verified identity is unaffected - the Agent
# checks the certificate against its configured --gateway-server-name.
launch_gateway_agent() {
  operator_step "start the Gateway with its agent transport, which enrols itself" rest-only
  log "rendering + launching the real Gateway (outbound-agent transport on :$FS_GW_AGENT_PORT)"
  CP_MTLS_ENDPOINT="$FS_GW_CP_MTLS_ENDPOINT" \
  CP_SERVER_NAME="$FS_GW_CP_SERVER_NAME" \
  GW_DATA_DIR="$WORKDIR/gw-data" \
  GW_ENROLL_TOKEN="$GW_ENROLL_TOKEN" \
  GW_CA_PEM="$WORKDIR/ca.pem" \
  GW_NAME="$GW_NAME" \
  GW_SSH_ADDR="127.0.0.1:${FS_GW_SSH_PORT}" \
  GW_AGENT_ADDR="0.0.0.0:${FS_GW_AGENT_PORT}" \
  GW_AGENT_ADVERTISE="wss://127.0.0.1:${FS_GW_AGENT_PORT}" \
    envsubst '${CP_MTLS_ENDPOINT} ${CP_SERVER_NAME} ${GW_DATA_DIR} ${GW_ENROLL_TOKEN} ${GW_CA_PEM} ${GW_NAME} ${GW_SSH_ADDR} ${GW_AGENT_ADDR} ${GW_AGENT_ADVERTISE}' \
    < "$SCRIPT_DIR/config/gateway-agent.json.tmpl" > "$WORKDIR/gateway.json"
  rm -rf "$WORKDIR/gw-data"; mkdir -p "$WORKDIR/gw-data"
  RUST_LOG="${GW_RUST_LOG:-info}" "$GATEWAY_BIN" --config "$WORKDIR/gateway.json" > "$WORKDIR/gateway.log" 2>&1 &
  GW_PID=$!; PIDS+=("$GW_PID")
  local deadline=$((SECONDS + 180))
  until grep -q "outer SSH leg listening" "$WORKDIR/gateway.log" 2>/dev/null; do
    kill -0 "$GW_PID" 2>/dev/null || { tail -40 "$WORKDIR/gateway.log" >&2; die "Gateway exited during startup (enrollment?)"; }
    [[ $SECONDS -lt $deadline ]] || { tail -40 "$WORKDIR/gateway.log" >&2; die "Gateway outer leg never started"; }
    sleep 1
  done
  grep -q "outbound-agent transport" "$WORKDIR/gateway.log" \
    || die "the Gateway started without its agent transport; the Agent would have nothing to dial:\n$(tail -40 "$WORKDIR/gateway.log")"
  ok "Gateway enrolled; outer SSH leg :$FS_GW_SSH_PORT, agent transport :$FS_GW_AGENT_PORT"
}

# The node container runs the REAL Agent binary, non-root, enrolling with the real CP over
# a real join token, then dialling out to the Gateway. Two constraints shape how it is
# started, and both were found by running it rather than by reading:
#
# 1. HOST networking, with the node's sshd on a port THIS HARNESS allocated. The Agent
#    dials out, so it needs to reach the CP and the Gateway, which are host processes; a
#    bridge container cannot necessarily reach them (on the box this was developed on, the
#    docker bridge cannot reach the host at all). Host networking removes that dependency -
#    but `--splice-addr 127.0.0.1:22` in a shared namespace would be the HOST's sshd, and on
#    a box that runs one that is a green run which proved nothing. Allocating the port here
#    and passing it as the splice address removes the ambiguity: the only thing listening on
#    FS_AGENT_NODE_PORT is the sshd this harness just started in this container.
# 2. Both endpoints are dialled by IP with the verified name supplied SEPARATELY, which is
#    not a shortcut around DNS but the only shape that works. The Agent applies Tier-0
#    hardening BEFORE it joins, and its Landlock read set is its CA file plus its join
#    material and nothing else, so /etc/resolv.conf, /etc/hosts and /etc/nsswitch.conf are
#    all unreadable by the time it dials; a hostname endpoint fails as an opaque "transport
#    error". TLS identity is unweakened - --cp-server-name / --gateway-server-name are what
#    the certificate is verified against, and they still have to match the CP-stamped SANs.
start_agent_node() {
  log "generating the node host key (the anchor is deliberately NOT registered yet)"
  local D="$WORKDIR"
  rm -f "$D/node_host_key" "$D/node_host_key.pub"
  ssh-keygen -t ed25519 -N '' -f "$D/node_host_key" -q
  NODE_HOSTKEY_LINE="$(awk '{print $1" "$2}' "$D/node_host_key.pub")"
  NODE_HOSTKEY_FP="$(ssh-keygen -lf "$D/node_host_key.pub" | awk '{print $2}')"

  docker rm -f "$AGENT_NODE_CONTAINER" >/dev/null 2>&1 || true
  docker create --name "$AGENT_NODE_CONTAINER" --network host \
    -e TRUSTED_USER_CA="$SESSION_CA_LINE" \
    -e AGENT_JOIN_TOKEN="$AGENT_JOIN_TOKEN" \
    -e AGENT_NODE_NAME="$NODE_NAME" \
    -e AGENT_CP_ENDPOINT="https://127.0.0.1:${FS_CP_MTLS_PORT}" \
    -e AGENT_CP_SERVER_NAME="controlplane" \
    -e AGENT_GATEWAY_ENDPOINT="wss://127.0.0.1:${FS_GW_AGENT_PORT}" \
    -e AGENT_GATEWAY_SERVER_NAME="$GW_NAME" \
    -e AGENT_SPLICE_ADDR="127.0.0.1:${FS_AGENT_NODE_PORT}" \
    -e AGENT_LOG="${AGENT_LOG:-info}" \
    "$AGENT_NODE_IMAGE" -p "$FS_AGENT_NODE_PORT" >/dev/null
  docker cp "$D/node_host_key"     "$AGENT_NODE_CONTAINER:/etc/ssh/ssh_host_ed25519_key"
  docker cp "$D/node_host_key.pub" "$AGENT_NODE_CONTAINER:/etc/ssh/ssh_host_ed25519_key.pub"
  docker cp "$AGENT_BIN"           "$AGENT_NODE_CONTAINER:/agent/sessionlayer-agent"
  docker cp "$D/ca.pem"            "$AGENT_NODE_CONTAINER:/agent/ca.pem"
  docker start "$AGENT_NODE_CONTAINER" >/dev/null

  local deadline=$((SECONDS + 120))
  until docker logs "$AGENT_NODE_CONTAINER" 2>&1 | grep -q "Server listening on"; do
    docker ps -q --filter "name=$AGENT_NODE_CONTAINER" | grep -q . \
      || { docker logs "$AGENT_NODE_CONTAINER" >&2; die "agent-node container exited"; }
    [[ $SECONDS -lt $deadline ]] || { agent_log >&2; die "the agent node's sshd never listened"; }
    sleep 1
  done
  ok "agent node up ($NODE_NAME; sshd in-container only, host key $NODE_HOSTKEY_FP)"
}

agent_log() { container_agent_log "$AGENT_NODE_CONTAINER"; }

node_view() {
  # NODES_BODY is kept for the failure path. A helper that answers "" for BOTH "the API
  # refused me" and "the node is not there yet" turns a broken query into a polling timeout
  # that blames the node - which is exactly how the first version of this wasted a run.
  NODES_BODY="$(api_ok GET /v1/nodes)"
  # NodeList's array is `nodes`, NOT the `items` every other list response in this API
  # uses. Reading `items` here yields "no such node" in EVERY state, which is a check that
  # can only ever fail - and, polled, one that blames the node for the parser's mistake.
  printf %s "$NODES_BODY" | NAME="$1" python3 -c '
import json, os, sys
want = os.environ["NAME"]
body = json.load(sys.stdin)
listed = body.get("nodes")
if listed is None:
    raise SystemExit("GET /v1/nodes has no `nodes` array; the response shape moved: %r" % body)
for node in listed:
    if node.get("name") == want:
        print(node["id"], node.get("health") or "-", node.get("owningGateway") or "-")
        break'
}

await_node_health() {
  local deadline=$((SECONDS + ${3:-120})) view
  while :; do
    view="$(node_view "$1")"
    read -r NODE_ID NODE_HEALTH NODE_OWNER <<<"${view:-- - -}"
    [[ "$NODE_HEALTH" != "$2" ]] || return 0
    [[ $SECONDS -lt $deadline ]] || {
      agent_log >&2
      printf 'GET /v1/nodes returned:\n%s\n' "$NODES_BODY" >&2
      die "node '$1' never reported health=$2 (last: health=$NODE_HEALTH owningGateway=$NODE_OWNER)"
    }
    sleep 2
  done
}

assert_agent_node_is_unhealthy_without_an_anchor() {
  log "the joined-but-anchorless node must read unhealthy, live control channel notwithstanding"
  await_node_health "$NODE_NAME" unhealthy 180
  AGENT_NODE_ID="$NODE_ID"
  local anchors count
  anchors="$(api_ok GET "/v1/nodes/$AGENT_NODE_ID/host-anchors")"
  # `anchors` is the array; a count taken from a key that does not exist is zero for the
  # wrong reason and would let this assertion pass against any response at all.
  count="$(python3 -c '
import json, sys
d = json.load(sys.stdin)
if "anchors" not in d:
    raise SystemExit("host-anchors response has no `anchors` array: %r" % d)
print(len(d["anchors"]))' <<<"$anchors")" \
    || die "could not read the anchor set: $anchors"
  [[ "$count" == 0 ]] \
    || die "the auto-created node already had $count anchor(s); the unhealthy reading proves nothing: $anchors"
  ok "auto-created node $NODE_NAME is unhealthy with zero anchors (id=$AGENT_NODE_ID)"
}

repair_host_anchor() {
  operator_step "repair the node's host anchor over REST" rest-only
  api_ok PUT "/v1/nodes/$AGENT_NODE_ID/host-anchors" \
    "$(json pinnedHostKey "$NODE_HOSTKEY_LINE")" >/dev/null
  local after
  after="$(api_ok GET "/v1/nodes/$AGENT_NODE_ID/host-anchors")"
  [[ "$(python3 -c 'import json,sys;print(len(json.load(sys.stdin)["anchors"]))' <<<"$after")" == 1 ]] \
    || die "the anchor PUT returned 2xx but the node still has no single anchor: $after"
  ok "host anchor written over REST (pinned $NODE_HOSTKEY_FP)"
}

assert_agent_node_is_healthy_and_owned() {
  log "with the anchor repaired, the node must read healthy and name its owner"
  await_node_health "$NODE_NAME" healthy 180
  [[ "$NODE_OWNER" == "$GW_NAME" ]] \
    || die "health is healthy but owningGateway is '$NODE_OWNER', not the Gateway holding the channel ('$GW_NAME')"
  ok "$NODE_NAME reports health=healthy owningGateway=$GW_NAME over GET /v1/nodes"
}

assert_unjoined_agent_node_is_unknown() {
  local view health
  view="$(node_view "$UNJOINED_NODE")"
  health="$(awk '{print $2}' <<<"$view")"
  [[ "$health" == unknown ]] \
    || die "an anchored agent node no Agent ever joined must read unknown, got '$health'"
  ok "$UNJOINED_NODE reports health=unknown (anchored, never claimed)"
}

# The reduced agent scenario. Deliberately NOT the core run's full chain: Key Vault, KMS
# and CP-down are proven there against the same binaries, and re-proving them here would
# spend the budget this leg needs. What is here is what only this topology can show.
main_agent() {
  NODE_NAME="${AGENT_NODE_NAME:-agent-01}"
  preflight
  build_artifacts
  build_agent_node_image
  start_infra
  prepare_agent_join_material   # the IdP and operator CA the Control Plane boots with
  start_cp

  claim_first_admin
  provision_admin_service_account
  export_trust_material
  provision_recording_key
  create_grants
  free_gateway_name
  issue_gateway_enrollment_token
  issue_agent_join_token
  launch_gateway_agent          # the agent transport must exist before the Agent dials it
  operator_flow_end

  start_agent_node
  assert_agent_node_is_unhealthy_without_an_anchor
  repair_host_anchor
  register_unjoined_agent_node
  operator_flow_end
  assert_agent_node_is_healthy_and_owned
  assert_unjoined_agent_node_is_unknown

  run_session
  export_and_decrypt_recording
  operator_flow_end

  assert_short_ttl_renewal
  assert_restart_then_renew
  assert_oidc_join
  assert_mtls_join
  assert_clone_locks_node
  report_agent
}

# ── Agent join methods and identity lifecycle (W-91) ─────────────────────────────────
# The workload IdP and the operator PKI the OIDC and mTLS joins are verified against, made
# before the Control Plane boots because it reads both from its configuration.
#
# The IdP is the minimum the Control Plane's verifier needs and nothing more: an RS256 key,
# its JWKS served on 127.0.0.1, and a token minted per node with openssl. The verifier
# checks the signature against that JWKS, the issuer, the audience, exp/nbf and that `sub`
# names the node joining, which is the same set of checks a Kubernetes ServiceAccount or a
# CI workload token goes through. The operator PKI is a P-256 CA and a leaf whose CN and SAN
# are the node name, which the Agent proves possession of by signing its CSR.
prepare_agent_join_material() {
  log "agent join: making the workload IdP and the operator PKI"
  local J="$WORKDIR/join" n
  rm -rf "$J"; mkdir -p "$J/idp" "$J/oidc" "$J/mtls"

  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$J/idp.key" 2>/dev/null \
    || die "could not generate the IdP signing key"
  n="$(openssl rsa -in "$J/idp.key" -noout -modulus | cut -d= -f2)"
  N="$n" python3 -c '
import base64, binascii, json, os
n = base64.urlsafe_b64encode(binascii.unhexlify(os.environ["N"])).decode().rstrip("=")
print(json.dumps({"keys": [{"kty": "RSA", "kid": "fs-idp-1", "use": "sig", "alg": "RS256",
                            "n": n, "e": "AQAB"}]}))' > "$J/idp/jwks.json"
  python3 -m http.server --bind 127.0.0.1 --directory "$J/idp" "$FS_AGENT_IDP_PORT" \
    > "$J/idp.log" 2>&1 &
  PIDS+=("$!")
  local deadline=$((SECONDS + 30))
  until curl -sf "http://127.0.0.1:$FS_AGENT_IDP_PORT/jwks.json" >/dev/null 2>&1; do
    [[ $SECONDS -lt $deadline ]] || die "the IdP's JWKS was never served on :$FS_AGENT_IDP_PORT"
    sleep 1
  done

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$J/operator-ca.key" 2>/dev/null
  openssl req -x509 -new -key "$J/operator-ca.key" -subj "/CN=fullstack operator CA" -days 2 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$J/operator-ca.pem" 2>/dev/null || die "could not make the operator CA"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$J/mtls/operator.key" 2>/dev/null
  openssl req -new -key "$J/mtls/operator.key" -subj "/CN=$AGENT_MTLS_NODE" -out "$J/operator.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
    "$AGENT_MTLS_NODE" > "$J/operator.ext"
  openssl x509 -req -in "$J/operator.csr" -CA "$J/operator-ca.pem" -CAkey "$J/operator-ca.key" \
    -CAcreateserial -days 1 -extfile "$J/operator.ext" -out "$J/mtls/operator.pem" 2>/dev/null \
    || die "could not issue the operator certificate"
  chmod 600 "$J/mtls/operator.key"
  AGENT_OPERATOR_CA_PEM="$(cat "$J/operator-ca.pem")"
  ok "agent join: IdP JWKS on :$FS_AGENT_IDP_PORT (issuer $AGENT_IDP_ISSUER), operator CA and a leaf for $AGENT_MTLS_NODE"
}

# A workload token for $1, signed by the IdP above. Minted when it is used, so it is fresh.
mint_workload_token() {
  local J="$WORKDIR/join" header payload signature
  b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  header="$(printf '{"alg":"RS256","kid":"fs-idp-1","typ":"JWT"}' | b64url)"
  payload="$(ISS="$AGENT_IDP_ISSUER" AUD="$AGENT_IDP_AUDIENCE" SUB="$1" python3 -c '
import json, os, time
now = int(time.time())
print(json.dumps({"iss": os.environ["ISS"], "aud": os.environ["AUD"], "sub": os.environ["SUB"],
                  "iat": now, "nbf": now - 5, "exp": now + 900}, separators=(",", ":")), end="")' | b64url)"
  signature="$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -sign "$J/idp.key" -binary | b64url)"
  printf '%s.%s.%s' "$header" "$payload" "$signature"
}

# Starts another agent node: $1 container, $2 node name, $3 its sshd port, $4 join method,
# $5 a directory copied to /agent/join, $6 a data dir copied to /agent/data (optional), $7
# "identity-only" to run without the Gateway (optional). Its host key is generated here and
# returned in JOINED_HOSTKEY_LINE.
start_joined_node() {
  local container="$1" name="$2" port="$3" method="$4" join_dir="$5" data_dir="${6:-}" mode="${7:-}"
  local D="$WORKDIR/nodes/$name" gateway=()
  rm -rf "$D"; mkdir -p "$D"
  ssh-keygen -t ed25519 -N '' -f "$D/host_key" -q
  JOINED_HOSTKEY_LINE="$(awk '{print $1" "$2}' "$D/host_key.pub")"
  [[ "$mode" == identity-only ]] || gateway=(
    -e AGENT_GATEWAY_ENDPOINT="wss://127.0.0.1:${FS_GW_AGENT_PORT}"
    -e AGENT_GATEWAY_SERVER_NAME="$GW_NAME"
  )
  docker rm -f "$container" >/dev/null 2>&1 || true
  docker create --name "$container" --network host \
    -e TRUSTED_USER_CA="$SESSION_CA_LINE" \
    -e AGENT_JOIN_METHOD="$method" \
    -e AGENT_JOIN_TOKEN="${AGENT_JOIN_TOKEN:-}" \
    -e AGENT_NODE_NAME="$name" \
    -e AGENT_CP_ENDPOINT="https://127.0.0.1:${FS_CP_MTLS_PORT}" \
    -e AGENT_CP_SERVER_NAME="controlplane" \
    "${gateway[@]}" \
    -e AGENT_SPLICE_ADDR="127.0.0.1:${port}" \
    -e AGENT_LOG="${AGENT_LOG:-info}" \
    "$AGENT_NODE_IMAGE" -p "$port" >/dev/null
  docker cp "$D/host_key"     "$container:/etc/ssh/ssh_host_ed25519_key"
  docker cp "$D/host_key.pub" "$container:/etc/ssh/ssh_host_ed25519_key.pub"
  docker cp "$AGENT_BIN"      "$container:/agent/sessionlayer-agent"
  docker cp "$WORKDIR/ca.pem" "$container:/agent/ca.pem"
  docker cp "$join_dir"       "$container:/agent/join"
  [[ -z "$data_dir" ]] || docker cp "$data_dir" "$container:/agent/data"
  docker start "$container" >/dev/null
}

# The Agent styles its log fields with ANSI escapes even into a file, so `generation=3` is
# not literal text until they are stripped.
# Fields are written with their Debug formatting, so a string field reads `join_method="oidc"`.
container_agent_log() {
  { docker exec "$1" cat /agent/agent.log 2>/dev/null || true; } | sed 's/\x1b\[[0-9;]*m//g'
}

# The agent's exit status, once it has exited; empty while it runs.
container_agent_exit() { docker exec "$1" cat /agent/agent.exit 2>/dev/null || true; }

# SIGHUP is the Agent's "renew now". Delivered to the agent binary itself, not to the su
# that started it. Matched by its command name (`sessionlayer-agent`, which the kernel cuts
# to 15 characters): the hardened Agent is not dumpable, so its /proc exe link is closed to
# a container root without CAP_SYS_PTRACE, while comm stays readable.
signal_agent_renew() {
  local signalled
  signalled="$(docker exec "$1" sh -c '
n=0
for p in /proc/[0-9]*; do
  if [ "$(cat "$p/comm" 2>/dev/null)" = sessionlayer-ag ]; then kill -HUP "${p#/proc/}" && n=$((n+1)); fi
done
echo $n')" || die "could not signal the agent in $1"
  [[ "$signalled" == 1 ]] || die "expected one agent process in $1 to signal, found $signalled"
}

# The highest identity generation the agent in $1 has logged as active or renewed.
agent_generation() {
  { container_agent_log "$1" \
    | grep -E 'renewed mTLS identity|mTLS identity active|loaded persisted mTLS identity' \
    | sed -n 's/.*generation=\([0-9][0-9]*\).*/\1/p' | sort -n | tail -1; } || true
}

# Waits until the agent in $1 has logged a renewal to a generation above $2; prints it.
await_agent_renewal() {
  local container="$1" above="$2" limit="$3" deadline=$((SECONDS + $3)) generation
  while :; do
    generation="$({ container_agent_log "$container" | grep 'renewed mTLS identity' \
      | sed -n 's/.*generation=\([0-9][0-9]*\).*/\1/p' | sort -n | tail -1; } || true)"
    [[ -n "$generation" && "$generation" -gt "$above" ]] && { printf '%s' "$generation"; return 0; }
    [[ $SECONDS -lt $deadline ]] || {
      container_agent_log "$container" | tail -20 >&2
      die "the agent in $container renewed nothing above generation $above within ${limit}s"
    }
    sleep 2
  done
}

# A joined node is anchored over REST and has to carry a session, which is what "joined"
# is for: an identity the Gateway accepts on the agent channel, and a node the CP routes to.
anchor_and_prove_session() {
  local name="$1" hostkey="$2" container="$3" marker="$4" out
  await_node_health "$name" unhealthy 180
  api_ok PUT "/v1/nodes/$NODE_ID/host-anchors" "$(json pinnedHostKey "$hostkey")" >/dev/null
  await_node_health "$name" healthy 180
  [[ "$NODE_OWNER" == "$GW_NAME" ]] \
    || die "$name is healthy but owned by '$NODE_OWNER', not '$GW_NAME'"
  out="$(ssh_attempt "$NODE_LOGIN" "$name" "echo $marker")" \
    || die "a session to $name failed: $out\n--- agent ---\n$(container_agent_log "$container" | tail -20)"
  grep -q "$marker" <<<"$out" || die "the session to $name did not run: $out"
}

assert_oidc_join() {
  log "agent join: a node joins with an OIDC workload token and carries a session"
  local J="$WORKDIR/join"
  mint_workload_token "$AGENT_OIDC_NODE" > "$J/oidc/oidc.jwt"
  chmod 600 "$J/oidc/oidc.jwt"
  mint_admin_token
  start_joined_node "$AGENT_OIDC_CONTAINER" "$AGENT_OIDC_NODE" "$FS_AGENT_OIDC_NODE_PORT" oidc "$J/oidc"
  anchor_and_prove_session "$AGENT_OIDC_NODE" "$JOINED_HOSTKEY_LINE" "$AGENT_OIDC_CONTAINER" "OIDC_JOINED_$$"
  grep -Eq 'join_method="?oidc"?( |$)' <<<"$(container_agent_log "$AGENT_OIDC_CONTAINER")" \
    || die "the $AGENT_OIDC_NODE agent did not log an OIDC join:\n$(container_agent_log "$AGENT_OIDC_CONTAINER" | tail -20)"
  ok "agent join: $AGENT_OIDC_NODE joined with an OIDC workload token (iss $AGENT_IDP_ISSUER, sub = node name) and carried a session"
}

assert_mtls_join() {
  log "agent join: a node joins with an operator mTLS certificate and carries a session"
  mint_admin_token
  start_joined_node "$AGENT_MTLS_CONTAINER" "$AGENT_MTLS_NODE" "$FS_AGENT_MTLS_NODE_PORT" mtls "$WORKDIR/join/mtls"
  anchor_and_prove_session "$AGENT_MTLS_NODE" "$JOINED_HOSTKEY_LINE" "$AGENT_MTLS_CONTAINER" "MTLS_JOINED_$$"
  grep -Eq 'join_method="?mtls"?( |$)' <<<"$(container_agent_log "$AGENT_MTLS_CONTAINER")" \
    || die "the $AGENT_MTLS_NODE agent did not log an mTLS join:\n$(container_agent_log "$AGENT_MTLS_CONTAINER" | tail -20)"
  ok "agent join: $AGENT_MTLS_NODE joined with an operator certificate (CN/SAN = node name, CSR proof of possession) and carried a session"
}

# The token-joined node's identity has a 90s TTL here, so its renew-ahead loop must renew it
# on the TTL schedule, with no operator action, and the node must keep carrying sessions.
assert_short_ttl_renewal() {
  log "agent identity: the ${AGENT_IDENTITY_TTL} identity must renew on its TTL schedule and keep carrying sessions"
  local out
  AGENT_RENEWED_GENERATION="$(await_agent_renewal "$AGENT_NODE_CONTAINER" 0 180)"
  grep -q 'renew-ahead: TTL fraction reached' <<<"$(agent_log)" \
    || die "the renewal was not the TTL schedule's:\n$(agent_log | tail -20)"
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo RENEWED_OK')" \
    || die "a session after the renewal failed: $out"
  grep -q RENEWED_OK <<<"$out" || die "the session after the renewal did not run: $out"
  ok "agent identity: renewed on its TTL schedule to generation $AGENT_RENEWED_GENERATION, and the node still carries sessions"
}

# A restarted Agent loads the identity it persisted (its join token was single-use and is
# spent) and goes on renewing it.
assert_restart_then_renew() {
  log "agent identity: a restarted Agent must keep its persisted identity and go on renewing it"
  local before out
  before="$(agent_generation "$AGENT_NODE_CONTAINER")"
  [[ -n "$before" ]] || die "no generation logged before the restart:\n$(agent_log | tail -20)"
  docker restart "$AGENT_NODE_CONTAINER" >/dev/null || die "could not restart $AGENT_NODE_CONTAINER"
  local deadline=$((SECONDS + 60))
  until grep -q 'loaded persisted mTLS identity' <<<"$(agent_log)"; do
    ! grep -q 'no persisted identity - joining' <<<"$(agent_log)" \
      || die "the restarted Agent tried to join again instead of loading its identity:\n$(agent_log | tail -20)"
    [[ $SECONDS -lt $deadline ]] || die "the restarted Agent never loaded its identity:\n$(agent_log | tail -20)"
    sleep 1
  done
  AGENT_RESTART_GENERATION="$(await_agent_renewal "$AGENT_NODE_CONTAINER" "$before" 180)"
  await_node_health "$NODE_NAME" healthy 120
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo RESTARTED_OK')" \
    || die "a session after the Agent restart failed: $out"
  grep -q RESTARTED_OK <<<"$out" || die "the session after the restart did not run: $out"
  ok "agent identity: after a restart the Agent loaded generation $before, renewed it to $AGENT_RESTART_GENERATION, and the node carries sessions"
}

# A copy of the token-joined node's data dir runs elsewhere and renews first. When the real
# Agent then renews from the generation it holds, the Control Plane sees a generation
# mismatch: it locks the node and the identity, and the real Agent exits 3 - terminal, as
# its exit-code contract says, rather than crash-looping. The clone renews first and the
# real Agent second because that order is the one where the real Agent is refused; the
# whole sequence runs right after a scheduled renewal so the TTL loop cannot interleave.
# authz.decision events the CP recorded as denied by a lock for one node ($1); with $2, only
# those naming that lock in lock_id. A lock is checked inside Authorize, before any dial to
# the node, so the decision names the lock whether or not the node is reachable.
locked_denials_for_node() {
  api_ok GET "/v1/audit-events?action=authz.decision&outcome=denied&nodeId=$1" | LOCK_ID="${2:-}" python3 -c '
import json, os, sys
want = os.environ["LOCK_ID"]
items = json.load(sys.stdin).get("items") or []
print(sum(1 for e in items
          if (e.get("detail") or {}).get("reason") == "LOCKED"
          and (not want or (e.get("detail") or {}).get("lock_id") == want)))'
}

assert_clone_locks_node() {
  log "agent identity: a cloned data dir must lock the node in the CP and make the real Agent exit 3"
  local D="$WORKDIR" generation locks clone_lock out locked_before locked_after
  mint_admin_token
  locked_before="$(locked_denials_for_node "$AGENT_NODE_ID")"
  [[ "$locked_before" == 0 ]] \
    || die "the CP already recorded $locked_before lock denial(s) for node $AGENT_NODE_ID before any clone"
  generation="$(await_agent_renewal "$AGENT_NODE_CONTAINER" "$(agent_generation "$AGENT_NODE_CONTAINER")" 180)"
  rm -rf "$D/clone-data"
  docker cp "$AGENT_NODE_CONTAINER:/agent/data" "$D/clone-data" || die "could not copy the agent's data dir"

  start_joined_node "$AGENT_CLONE_CONTAINER" "$NODE_NAME" "$FS_AGENT_CLONE_NODE_PORT" token \
    "$D/join/oidc" "$D/clone-data" identity-only
  local deadline=$((SECONDS + 60))
  until grep -q 'loaded persisted mTLS identity' <<<"$(container_agent_log "$AGENT_CLONE_CONTAINER")"; do
    [[ $SECONDS -lt $deadline ]] \
      || die "the clone never loaded the copied identity:\n$(container_agent_log "$AGENT_CLONE_CONTAINER" | tail -20)"
    sleep 1
  done
  signal_agent_renew "$AGENT_CLONE_CONTAINER"
  await_agent_renewal "$AGENT_CLONE_CONTAINER" "$generation" 60 >/dev/null

  signal_agent_renew "$AGENT_NODE_CONTAINER"
  deadline=$((SECONDS + 60))
  until [[ -n "$(container_agent_exit "$AGENT_NODE_CONTAINER")" ]]; do
    [[ $SECONDS -lt $deadline ]] || die "the real Agent did not exit after the clone renewed:\n$(agent_log | tail -20)"
    sleep 1
  done
  [[ "$(container_agent_exit "$AGENT_NODE_CONTAINER")" == 3 ]] \
    || die "the real Agent exited $(container_agent_exit "$AGENT_NODE_CONTAINER"), not 3:\n$(agent_log | tail -20)"
  grep -q 'generation mismatch' <<<"$(agent_log)" \
    || die "the real Agent exited 3 without logging the generation mismatch:\n$(agent_log | tail -20)"

  mint_admin_token
  locks="$(api_ok GET /v1/locks)"
  clone_lock="$(NODE_ID_WANT="$AGENT_NODE_ID" python3 -c '
import json, os, sys
want = os.environ["NODE_ID_WANT"]
for lock in json.load(sys.stdin).get("locks") or []:
    target = lock.get("target") or {}
    if want in (target.get("nodeIds") or []) and "clone" in (lock.get("reason") or ""):
        print(lock["id"]); sys.exit(0)
sys.exit(1)' <<<"$locks")" || die "no clone lock on node $AGENT_NODE_ID in the CP: $locks"
  out="$(ssh_attempt "$NODE_LOGIN" "$NODE_NAME" 'echo SHOULD_NOT_RUN')" && die "a session to the locked node succeeded: $out"
  ! grep -q SHOULD_NOT_RUN <<<"$out" || die "a command ran on the locked node: $out"
  # The real Agent has exited, so the node is offline too: the refusal alone does not show
  # the lock caused it. The Control Plane's decision record does, and names the lock.
  deadline=$((SECONDS + 15))
  until locked_after="$(locked_denials_for_node "$AGENT_NODE_ID" "$clone_lock")" && [[ "$locked_after" -gt 0 ]]; do
    [[ $SECONDS -lt $deadline ]] \
      || die "the refused session left no authz.decision denied with reason LOCKED and lock_id $clone_lock for node $AGENT_NODE_ID:\n$(api_ok GET "/v1/audit-events?action=authz.decision&outcome=denied&nodeId=$AGENT_NODE_ID")"
    sleep 1
  done
  ok "agent identity: the clone renewed first; the real Agent's renewal locked node $AGENT_NODE_ID in the CP (clone lock $clone_lock) and the Agent exited 3; the next session was denied by the CP naming that lock ($locked_after decision(s), no lock denial before the clone)"
}

report_agent() {
  cat <<EOF

$(printf '\033[32m========================================================\033[0m')
$(printf '\033[32m  FULL-STACK AGENT-TOPOLOGY E2E PASSED\033[0m')
$(printf '\033[32m========================================================\033[0m')
  Real CP jar   : $CP_JAR  (mTLS :$FS_CP_MTLS_PORT, REST :$FS_CP_REST_PORT)
  Real Gateway  : $GATEWAY_BIN  (ssh :$FS_GW_SSH_PORT, agent transport :$FS_GW_AGENT_PORT)
  Real Agent    : $AGENT_BIN  (in $AGENT_NODE_CONTAINER, non-root, real join token)
  Node health   : $NODE_NAME  unhealthy (joined, anchorless) -> healthy, owningGateway=$GW_NAME
                  $UNJOINED_NODE  unknown (anchored, never claimed)
  Session       : ssh $NODE_LOGIN%$NODE_NAME@gw spliced through the Agent's own channel -
                  the Gateway holds no dial address for this node and never dialled it
  Recording     : exported over REST and opened with the offline customer private key
  Renewal       : ${AGENT_IDENTITY_TTL} identity renewed on schedule to generation $AGENT_RENEWED_GENERATION;
                  after an Agent restart, renewed on to $AGENT_RESTART_GENERATION from its persisted identity
  Joins         : $AGENT_OIDC_NODE by OIDC workload token, $AGENT_MTLS_NODE by operator certificate,
                  each carrying a session
  Clone         : a copied data dir renewed first; the real Agent was locked as a clone
                  in the CP and exited 3
  Logs          : $WORKDIR/{cp,gateway}.log, docker exec $AGENT_NODE_CONTAINER cat /agent/agent.log
EOF
}

main() {
  if [[ "$TOPOLOGY" == agent ]]; then main_agent; return; fi
  preflight
  build_artifacts
  start_infra
  start_keyvault_double
  start_kms
  start_vault
  assert_cp_refuses_insecure_kms_endpoint
  start_cp

  claim_first_admin
  provision_admin_service_account
  export_trust_material
  provision_recording_key
  create_grants
  free_gateway_name
  issue_gateway_enrollment_token
  start_node
  register_node
  launch_gateway
  run_session
  export_and_decrypt_recording
  operator_flow_end

  assert_recording_store_integrity
  assert_audit_dimensions
  assert_channel_revalidate
  assert_spill
  assert_deny_closed
  assert_otp_login
  assert_vault_user_cert_login
  assert_auto_pin
  assert_sk_user_cert_login
  assert_proxy_jump

  start_groups_leg
  assert_groups_device_flow_allow
  assert_sk_auto_pin_after_device_flow
  assert_groups_device_flow_deny
  assert_groups_bearer_capture
  assert_groups_lock_precision
  assert_groups_unknown_membership
  assert_groups_stale_snapshot
  assert_break_glass
  end_groups_leg

  assert_keyvault_untouched_before_rotation
  adopt_session_ca_onto_keyvault
  redistribute_trust_for_keyvault_ca
  promote_keyvault_session_ca
  assert_keyvault_backed_session
  assert_keyvault_wrong_key_rejected
  assert_keyvault_credential_flow
  operator_flow_end

  assert_keyvault_fail_closed  # the vault double stays down from here

  assert_kms_endpoint_override_is_logged
  assert_kms_untouched_before_rotation
  adopt_session_ca_onto_kms
  redistribute_trust_for_kms_ca
  promote_kms_session_ca
  assert_kms_backed_session
  assert_kms_wrong_key_rejected
  operator_flow_end
  assert_kms_fail_closed

  start_cp_replica_behind_lb
  assert_lock_across_replicas
  assert_quarantine_across_replicas
  assert_cp_replica_kill

  assert_sigterm_drain
  assert_systemd_run_as_user
  assert_cp_down
  report
}
main "$@"
