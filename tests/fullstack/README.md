# Full-stack cross-repo E2E (`tests/fullstack/`)

The **only** test that runs the real Control Plane jar, the real Gateway binary, a
real node (Debian-13 OpenSSH), and a real stock `ssh` client **together**, driving a
session through the **real CP `Authorize` decision**. Every per-repo Docker E2E uses
a `MockCp`; this one does not - so it is the only place the actual CP authorization,
session-cert signing, and recording paths are exercised end to end.

It is also the platform's **first-install acceptance test**: the whole install is
performed over the REST API with the database made unreachable, and the run ends by
decrypting the session's recording with a private key the Control Plane never saw.

It lives inside the Gateway repo (committed) so it can run in CI.
`.github/workflows/fullstack-e2e.yml` checks out CP + Agent + Gateway, builds the CP
boot jar and the Agent binary, and invokes `run.sh` with the env interface below.

## External env interface (what CI sets)

| var | required | meaning |
|-----|----------|---------|
| `CP_JAR` | **yes** | path to the real `controlplane-*.jar` boot jar |
| `AGENT_BIN` | for `TOPOLOGY=agent\|all` | path to the real `sessionlayer-agent` executable |
| `GATEWAY_BIN` | no | prebuilt `sessionlayer-gateway` binary; if unset, `run.sh` runs `cargo build -p gateway` |
| `TOPOLOGY` | no | `core` · `agent` · `all`. CI runs `core` and `agent` as parallel matrix jobs; a dispatch naming one runs only that one |

Everything else - infra (Postgres + SeaweedFS via `infra-compose.yml`), the node/client
container images (`tests/fixtures/{sshd,ssh-client}`), CP launch, provisioning, and the
real Gateway/Agent launch - the harness stands up itself.

Ports default **high** and are all env-overridable, so a run coexists with a developer's
already-running parent dev stack: `FS_PG_PORT` (55432), `FS_S3_PORT` (59000),
`FS_CP_MTLS_PORT` (19443), `FS_CP_REST_PORT` (18080), `FS_GW_SSH_PORT` (12201),
`FS_KMS_PORT` (14566), `FS_KMS_BACKEND_PORT` (14567), `FS_IDP_PORT` (19555), and
`FS_GW_SYSTEMD_SSH_PORT` (822, privileged on purpose). Scratch
lives in `SL_FS_WORKDIR` (`/tmp/sl-fullstack`) - a fixed, shared path, so a second run's
`preflight` (`rm -rf "$WORKDIR"`) can delete a prior run's logs on a box where more than
one of these runs. `cleanup` therefore copies `cp.log`, `gateway.log` and the Key Vault
double's `requests.log` out to `SL_FS_EVIDENCE_DIR` (`/tmp/sl-fullstack-evidence` by
default) **before** anything else, into a `<timestamp>-<pid>` subdirectory unique to that
run regardless of overrides - unconditionally, on every exit, success or failure, since a
failed run is exactly the one whose evidence is most worth keeping. `KEEP_UP=1` leaves
everything running for inspection too.

Three knobs shape the run rather than the ports: `BOOTSTRAP_USER` names the escape-hatch
operator (its password is generated per run and never leaves the harness);
`GW_MAX_DECISION_TTL_SECS` (8) caps the Control Plane's `decision_ttl` on the Gateway so
scenario 6a can cross the re-`Authorize` boundary inside a test run; and
`FS_REVALIDATE_WAIT_SECS` (the cap plus five) is how long scenario 6a holds the connection
open before opening its second channel. The wait is deliberately separate from the cap:
raising the cap above the wait, changing nothing else, must make that scenario fail with
exactly one decision, and an assertion that cannot be made to fail is indistinguishable
from one that never runs.

## Run it

The CP jar starves easily on a small box, so hold the shared build lock for the whole
live run - a concurrent `cargo`/`mvn` gate has been observed starving the CP JVM into
false gRPC `Cancelled` results:

```bash
CP_JAR=/path/controlplane-0.1.0.jar \
  flock /tmp/sl-build.lock bash tests/fullstack/run.sh
```

Beyond `docker`/`openssl`/`ssh-keygen`/`curl`/`python3`/`java` (all checked by
`preflight`), the Key Vault CA leg (row 13) needs `keytool` (bundled with the JDK) and
**passwordless `sudo`**: `ensure_keyvault_hostname` maps `127.0.0.1 sl.vault.azure.net`
in `/etc/hosts` if it is not already there, because the Key Vault double's TLS
certificate and the real SDK's challenge-resource check both require it to be served
from a hostname, never an IP - see `keyvault/README.md`. If `sudo -n` fails, the run
dies naming that reason rather than silently degrading.

The systemd leg (row 17) needs a host that runs systemd and passwordless `sudo`, since the
unit starts the Gateway as root. It installs the unit under `/run/systemd/system`, the
binary, config and Control Plane CA under `/run/sl-fullstack-<pid>`, and the data directory
at `/var/lib/sl-fullstack-gateway-<pid>`, creates the system user `sl-fs-gateway`
(`FS_SYSTEMD_USER`) if it does not exist, and removes all of them on exit unless `KEEP_UP`
is set. The Gateway's journal is copied into the evidence directory.

The AWS KMS leg (row 14) needs no host tooling beyond `docker`, `curl`, `openssl` and
`python3`: it runs `nsmithuk/local-kms` and drives it with plain JSON calls, so neither an
AWS CLI nor an AWS account is involved. Set `KMS_IMAGE` to use a different image.

Every image the harness pulls - Postgres, SeaweedFS, local-kms, Vault, and the Debian base
of the node and client fixtures - is pinned by digest and pulled from the project's mirror,
`ghcr.io/sessionlayer/mirror` (`.github/mirror-images.txt` lists what it holds).

## The first install, and what the no-database guard actually proves

Every step of the install is an API call. In order:

| Step | Call |
|---|---|
| Bootstrap the first admin | the printed credential, scraped from `cp.log`, surrendered to `POST /v1/bootstrap/claim` naming the Basic escape-hatch username as the subject |
| Hand over to a machine identity | `POST /v1/service-accounts`, `POST /v1/service-accounts/{id}/credentials`, `POST /v1/role-bindings`, then `POST /v1/oauth2/token` |
| Export the trust material | `GET /v1/cas/mtls/trust-anchor` and `GET /v1/cas/session/public-key` |
| Provision the recording key + WORM default | `PUT /v1/operator-settings/recording-customer-key`, `PUT /v1/operator-settings` |
| Grant access | `POST /v1/rules`, `POST /v1/pins` |
| Admit the Gateway | `GET /v1/gateways?name=…` (+ `DELETE /v1/gateways/{id}` if the name is held), then `POST /v1/gateway-enrollment-tokens` |
| Register the node | `POST /v1/nodes` (agentless, dial address + `pinnedHostKey`; the CP creates the pinned host anchor, so no TOFU) |
| Retrieve the recording | `GET /v1/recordings`, `POST /v1/recordings/{id}/export` |

**The first credential.** Something has to be first. Deployment configuration arms the
HTTP Basic escape hatch (`sessionlayer.rest-security.basic-auth.*`, CIDR-scoped to
127.0.0.1); the Control Plane prints a one-time bootstrap credential to its log on a first
boot; the claim binds `platform-admin` to whichever subject it names, and the escape-hatch
username is that subject, so the Basic caller resolves every permission. The escape hatch
is then used only to create a real machine identity, and everything after that runs on a
client-credentials bearer. The harness computes the bcrypt hash with the Control Plane's
own `spring-security-crypto`, lifted out of `CP_JAR`, so no static credential lives here
and no bcrypt tool is needed on the runner.

**The guard.** `psql`, `pg_dump`, `pg_restore` and `pg_isready` are shadowed by `exit 97`
stubs for the entire run. The phases that are pure REST additionally shadow `docker`,
because this harness reaches Postgres as `docker compose exec postgres psql` - a host-PATH
stub can never intercept that, which is why the previous, narrower shim could not have
failed. And `db_fixture`, the one function that talks to the database, refuses outright
while any operator step is open: a shell function bypasses `PATH` entirely, so neither
stub would have caught it.

Each of those three routes fails differently, so one of them passing says nothing about
the others. All three have been put back inside a guarded step and watched to kill a real
run - the host binary, the container route, and the shell function - and the guards have
been checked to lift correctly afterwards too, since one that never released `docker`
would break teardown. Neither half is worth assuming.

Two details that are subtler than they look:

- **Node `TrustedUserCAKeys` is the SESSION CA, not the mTLS CA.** The inner-leg user
  certificate is signed by `ca_kind='session'`, so that is the key a node must trust. The
  export returns it as a ready-to-paste OpenSSH line, and the harness checks that
  `ssh-keygen -l` agrees with the fingerprint the API served.
- **Recording is mandatory and fails closed** without a customer key, so a Control Plane
  with none refuses every session - which is what made this the step that used to force an
  operator to hold a database credential. The SeaweedFS WORM store needs only
  `SESSIONLAYER_RECORDING_WORM_ENDPOINT`; the CP auto-creates the object-lock bucket.

## What still uses the database

One function, outside the guarded region, and it is an assertion rather than a step:
`assert_recording_store_integrity`. It reads `content_digest`, which has no API projection
by design - internal tamper-evidence, not something an operator acts on - and it reads
the object's retention (S3 `GetObjectRetention`) straight from the object store, because
the object lock is a property of the store rather than of the Control Plane's metadata, so
no endpoint could report it. Both reasons are recorded at the call site.

Freeing a Gateway name before re-enrolment used to be the harness's other database call.
It is now `GET /v1/gateways?name=…` followed by `DELETE /v1/gateways/{id}?force=true`,
inside the guarded flow like every other operator step - which is also the recovery path
the disaster-recovery guide describes.

## Scenario matrix - live here vs referenced per-repo

A scenario is listed **LIVE** only if this run actually asserts it; otherwise the
real-binary coverage that does prove it is named. Honest env scope is the point: a row
claimed here that `run.sh` does not assert would be worse than no table at all.

| # | scenario | status |
|---|----------|--------|
| 0 | **First install with no database credential**: bootstrap claim → machine identity → trust anchor + session CA → recording key + WORM ratchet → rule + pin → Gateway token → node registration, every step over REST with `psql`, `docker` and `db_fixture` all refusing | **LIVE (core)** |
| 1 | **CORE**: `ssh deploy%web-01@gw` runs on the real node through the real CP `Authorize` | **LIVE (core)** |
| 2 | **Recording export + decrypt-proof**: the recording is retrieved through `POST /v1/recordings/{id}/export`, is opaque SLREC2 of the recorded size with no plaintext, reads COMPLETE with the customer private key through the Gateway's SLREC2 reader to the original session (marker present), and its hash-chain recomputes to the finalized head; the stored object is COMPLIANCE-locked, matches the recorded `content_digest`, and reads COMPLETE and ANCHORED against the Control Plane's record | **LIVE (core)** |
| 3 | **Audit dimensions**: the connect/authorize event is searchable by each of source_ip / access_model / capability / node_label / correlation_id, and one correlationId returns the connect→recording chain | **LIVE (core)** |
| 4 | **Bridge multi-host inner-cert** regression guard: node on a distinct SNAT IP → the session succeeds, which it cannot if the inner cert carries a client-IP `source-address` pin | **LIVE (`TOPOLOGY=all` / `FS_NODE_NETMODE=bridge`)** |
| 5 | **Deny-path** fail-closed (deny-wins): an ungranted login is refused by the real CP with a generic denial | **LIVE (core)** |
| 6 | **CP-down** fail-closed: the real CP is killed → a new session fails closed, never fail-open | **LIVE (core)** |
| 6a | **Per-channel re-`Authorize`**: a ControlMaster channel opened past `decision_ttl` succeeds **and** a second `authz.decision` is recorded against the same session id | **LIVE (core)** |
| 7 | **Outbound-agent** connector + **node health**: the real Agent binary enrols against the real CP with a real join token and dials out to the Gateway, which never holds a dial address for the node. The node's `health` is asserted through `GET /v1/nodes` at every value it can take: `unhealthy` for the node the Agent's join auto-created, which holds a live control channel and has NO host anchor and so aborts every session; `healthy` with `owningGateway` naming this Gateway once the anchor is repaired over `PUT /v1/nodes/{id}/host-anchors`; and `unknown` for a second node that is anchored but that no Agent ever claimed. A real `ssh` session is then spliced through the Agent's own channel and its recording exported and decrypted offline | **LIVE (`TOPOLOGY=agent`)** |
| 8 | Lock mid-session teardown of a live recorded session | referenced: `recorder_it.rs` (real binaries, both strict + best_effort) |
| 9 | JIT self-approval refused | referenced: `breakglass_it.rs` / CP JIT ITs |
| 10 | Break-glass can't override a Lock / FIDO2 | referenced: `breakglass_it.rs` (real `sk-dummy`) |
| 11 | HA owner-kill fail-closed | referenced: `ha_e2e.rs` + `ha_instance_kill_it.rs` |
| 12 | Wrong host key rejected (no TOFU) | referenced: `hostverify` + `inner_leg_it.rs` |
| 13 | **Key Vault CA backend**: before rotation, the vault double receives zero requests despite the Control Plane booting fully configured for it ("configuring changes nothing until rotated", asserted, not just observed). The session CA is then rotated onto an Azure-Key-Vault-backed key over REST (no database credential; `POST /v1/cas/{id}/rotate`), authenticated via the App Service managed-identity credential (a real challenge/token round trip, verified to fetch the token exactly once), the CP is proven to be publishing the vault's own public key, trust is redistributed to the node, and a real session's certificate is signed there (the vault double's sign count increases). A session while the vault is signing with the WRONG key is refused and issues no certificate (checked via the absence of a successful `session.sign` audit event for that session - not "no recording appeared", which is created regardless of inner-leg outcome and was this scenario's own bug the first time it ran for real), and a normal session succeeds again immediately after restoring the double - a permanent scenario on every run, not a one-off manual exercise. With the vault stopped a new session fails closed by the same certificate-issuance check, with the vault's sign count staying flat as a second, independent signal - not by parsing the issued certificate (no seam puts one on disk without a Gateway code change) - and never falls back to `local` | **LIVE (core)** - see the CI note below |

| 14 | **AWS KMS CA backend**: the Control Plane refuses to start behind **either** endpoint-override gate, each proven by booting the real jar - omitting `allow-endpoint-override` is refused for the redirect itself, and permitting the override with a plaintext URL is still refused for the scheme - and the startup warning naming the redirected endpoint is asserted, since that is an override's only runtime trace. Before rotation, KMS serves zero calls beyond the harness's own, despite the Control Plane booting fully configured for it. The session CA - by then on Key Vault - is rotated **on again** to a KMS-held key over REST with no database credential, the Control Plane is proven to publish the key KMS itself generated, trust is redistributed, and a real session's inner-leg certificate is signed there (KMS's own request log records the `Sign`; it recorded none before). The pinned ARN is then re-created from **different key material**, so it resolves, answers and signs with the wrong key: the session is refused and issues no certificate even though KMS's sign count *rises*, which is what separates the pinned-key check from an unreachable KMS - a permanent scenario on every run, not a manual exercise. With the KMS container stopped, a new session fails closed and issues no certificate, KMS's sign count staying flat as a second, independent signal. Both failure scenarios end by restoring KMS and running a normal session, so "it failed" is distinguishable from "the harness broke" | **LIVE (core)** |
| 15 | **IdP groups**: SSH group membership comes from the Control Plane's own snapshot of what its IdP asserted, never from the Gateway. With the Control Plane pointed at an OIDC double: (1) a device-flow login, approved through the real verification page, IdP and confirmation page, captures alice's groups and a group allow lets her in; (2) mallory's sign-in captures a group a group deny names, and she gets the generic denial; (3) carol's pin login is refused while her membership is missing and allowed once an IdP bearer for her has been presented to the REST API; (4) a group lock ends a member's live shell (`endReason=locked`) and spares a non-member's past a resync; (5) a lock on a group nobody is in ends the shell of an identity that never signed in, and refuses its next login with `group_membership_unknown_deny`; (6) with a one-minute snapshot TTL, a snapshot going stale ends a live shell under an existing lock with no new lock, refuses the next login on `stale` membership, and a fresh bearer lets it in again | **LIVE (core)** - see below |
| 16 | **Auto-pin** (FR-AUTH-10/11): a fresh key nobody pinned is refused on its own; the client signs with it and then completes a REST-issued OTP, and the Control Plane pins that proven key (`GET /v1/pins` lists it with `origin=auto`). The next connection gets in on the key alone, with no prompt. A lock on the identity denies the pinned key and leaves the pin listed; after `DELETE /v1/pins/{id}` and the lock's removal, the key no longer gets in without a fresh login. That fresh login pins it again as a new pin with a new `id`, never the revoked one, and the next connection is silent again. That a key only offered, never signed with, is not pinned is proven in `outer_leg_it.rs` | **LIVE (core)** |

| 17 | **The shipped systemd unit with the privilege drop**: a second Gateway runs under `deploy/systemd/sessionlayer-gateway.service` as shipped (a drop-in only names this run's binary, config and data directory, and turns off the restart on failure), so it starts as root with the unit's capability bounding set, `CAP_CHOWN` and no `CAP_DAC_OVERRIDE`. It binds a privileged port (`FS_GW_SYSTEMD_SSH_PORT`, 822), hands its root-owned 0700 data directory to a system user, and drops to it under the hardened profile (`run_as_user`, Landlock, seccomp `enforce`); its process then holds that user's uids and gids and no capability. It enrolls, carries a session that spills into the spool and whose recording decrypts, and renews its identity into the data directory. Restarted, it loads that identity from the directory root can no longer open, changes no owner, records another session and renews again. After each start every entry in the data directory is the user's, directories 0700 and files 0600 | **LIVE (core)**; needs systemd and passwordless `sudo`, see [Run it](#run-it) |

Do not claim a row is LIVE unless `run.sh` asserts it.

### The Key Vault CA leg (row 13) depends on the Control Plane it is run against

Row 13 exercises `--sessionlayer.ca.azure.*`, the Azure Key Vault CA backend.
`.github/workflows/fullstack-e2e.yml` builds the CP jar from `ControlPlane`'s
`main` branch, so this leg requires that the checked-out Control Plane carries
the `azure_keyvault` backend; against a Control Plane checkout that predates
it, point `CP_JAR` at a jar that includes it instead. Every other row is
unaffected: the Key Vault properties are passed to `start_cp` unconditionally,
but a Control Plane without the feature simply ignores an unbound property,
and the first session in row 1 still runs on the `local` backend regardless.

**Row 14 has the same dependency, and it fails louder.** The AWS KMS leg needs a
Control Plane carrying the `aws_kms` backend. Against one that does not, an
unbound `sessionlayer.ca.aws.*` is ignored and the Control Plane boots happily
- which is exactly what `assert_cp_refuses_insecure_kms_endpoint` refuses to
accept, so the run fails at the first boot-guard case rather than further in. That is the check
working: a Control Plane that starts with a plaintext KMS endpoint is
indistinguishable, from this side, from one that has no KMS support at all, and
neither is a Control Plane this leg can make a claim about. Dispatch the
workflow with `cp_ref` pointed at the branch carrying the backend, or merge that
branch first.

The double now issues Key Vault's real `WWW-Authenticate` challenge, so the Control Plane
needs a `TokenCredential` that can actually obtain a token in a harness with no real
Entra tenant. Resolved: `--sessionlayer.ca.azure.credential=managed-identity` against the
double's own App Service managed-identity endpoint - no Control Plane code change, and
the credential documented as the production recommendation. See `keyvault/README.md` for
the verified transcript.

### The AWS KMS CA leg (row 14) runs against local-kms, not a double of our own

There is no hand-written KMS double in this repo. `nsmithuk/local-kms` (pinned by digest)
performs real P-256 key generation and real `ECDSA_SHA_256` DIGEST signing over the real
AWS JSON protocol, so the leg exercises the Control Plane's genuine SDK path - request
signing, endpoint resolution, the credential chain, the DER `SEQUENCE{r,s}` response -
rather than a double of our own interface. local-kms does not authenticate requests, so the
harness creates keys with plain JSON calls; the ARN and SPKI it reports are what every
later assertion is judged against.

Four things about this leg are easy to get wrong:

- **The counter is a request log in front of KMS, not KMS's own output.** local-kms logs a
  successful `Sign` but nothing for a successful `GetPublicKey`, and this leg counts both.
  So the Control Plane is pointed at `kms/request_log_proxy.py` on `FS_KMS_PORT`, which
  relays every request to local-kms (on `FS_KMS_BACKEND_PORT`) unchanged and appends one
  `<target> => <status>` line per request to `kms/requests.log`, flushed before the
  response is relayed. Counts match `TrentService.Sign => 200`; the `=> 200` is
  load-bearing, because a refused `Sign` is logged with the same target and a 4xx, and
  counting it would read as a signature that never happened. `start_kms` reads the
  baseline through the same polling helper the assertions use, so a run where the log
  stops recording dies there naming it, instead of every later check silently counting
  zero.
- **The log outlives the container.** It is a file on the host, so stopping, pruning or
  re-creating the local-kms container never takes the counter with it - which is what the
  fail-closed scenario's flat sign count depends on.
- **The ports are fixed** (`FS_KMS_PORT`, `FS_KMS_BACKEND_PORT`), unlike the Key Vault
  double's OS-assigned one. The Control Plane's `endpoint-override` is bound at boot, and
  the fail-closed scenario restarts KMS - which is exactly when docker hands a `0` host port
  a different number. "KMS down" stops both the container and the request log in front of
  it, so the Control Plane gets a connection refused, never a proxy error.
- **Recovery is a second adoption, not a restart.** `restore_kms_and_run_a_session` creates
  a fresh key, rotates onto it and runs a real session, reusing the same functions the
  first adoption used. That is what the loss of a real KMS key would force an operator to
  do, and what a pruned container - re-created with an empty key store - forces here.

The wrong-key scenario re-creates local-kms from a seed file that imports a freshly
generated keypair under the pinned key id, so the pinned ARN now names a second, unrelated
keypair. Against real KMS that is the shape a repointed **alias** produces, which is why
the key-reference grammar refuses aliases outright; it cannot be produced by rotating a real
KMS key, because asymmetric key material never rotates in place. The scenario asserts the
impostor genuinely differs from the pinned key before trusting anything it concludes - if
the seed ever left the same ARN with the same material, every later assertion would pass
while testing nothing.

The rotation is deliberately sequenced **after** the Key Vault leg rather than instead of
it: the session CA is already on Key Vault when this starts, so it is a
key-service-to-key-service rotation and no signature in it can be served by a
database-held private key. `assert_keyvault_fail_closed` has also stopped the vault double
by then, so a session that runs at all here cannot have been vault-signed either.

### The IdP-groups leg (row 15) restarts the Control Plane around itself

`idp/oidc_double.py` is the OpenID Provider: discovery, an RS256 JWKS, `/authorize` that
signs in the user named by `login_hint` at once, and `/token` for `authorization_code` with
PKCE S256 that echoes the nonce. It refuses what a real provider would: an unknown client, a
different redirect URI, a method other than S256, a reused code, a wrong secret or verifier.
A test-only `/mint?user=` returns an ID token, which the leg presents to the REST API as the
bearer a Dashboard sign-in would. The users and their groups are fixed in the double. It is
a host process like the replica legs' load balancer, so there is no image to pin. It needs
only the Python standard library and `openssl`, which signs.

The Control Plane is restarted with OIDC enabled for this leg rather than configured with
it from boot. The legs before it run against exactly the Control Plane they always have.
`end_groups_leg` restarts it once more with none of the leg's settings, so the Key Vault,
KMS, replica, drain and CP-down legs after it do too. The restarted processes log to
`cp-groups.log` and `cp-groups-stale.log`; the last restart appends to `cp.log`. While the
leg runs, the lock feed resyncs every 5s, not every 10s. Step 6 needs its own restart with
`sessionlayer.groups.snapshot-ttl=PT1M`, since that has to expire inside a run.

The browser half of the device flow is curl with one cookie jar. It enters the code, follows
the redirect to the double, follows the double back to the callback, and approves on the
confirmation page. The SSH half needs no terminal. An empty one-time passcode starts the
device flow, and OpenSSH prints the Gateway's verification URL and code on stderr, as it
prints any keyboard-interactive instruction.

Each user's membership is asserted three ways:

- `GET /v1/group-snapshots`: `source`, `state`, `groups` and `staleAt`;
- the `groups.snapshot.capture` audit event: what was captured, from where, and when the
  IdP asserted it;
- the `authz.decision` audit event: `group_membership` and the unknown-membership flags.

Teardowns are read from `endReason` in `GET /v1/sessions`. Like rows 13 and 14, the leg
needs a Control Plane that has the feature. Here that means group snapshots and their API,
which ControlPlane `main` has.

The group deny on `contractors` exists only for step 2. Under the default stale policy, a
deny that names a group applies to every identity whose membership is unknown. While it
existed it would also refuse dave, who never signs in, and whom step 5 needs logged in.

## Cross-repo defects only this harness can surface

Finding a real cross-repo bug the per-repo `MockCp` suites structurally cannot is the whole
point of running the real binaries together. Two are permanently guarded here.

### The inner-leg certificate must carry no client-IP `source-address`

The inner-leg session certificate is presented **by the Gateway** to the node, and the
Gateway dials the node with a plain `TcpStream::connect` (`gateway-core/src/ssh/connector.rs`,
no source preservation). So a `source-address` critical option pinned to the outer client's
IP is checked by the node's `sshd` against the **Gateway's** peer address, not the client's.
The two coincide only in a single-host all-loopback topology. Anywhere else - any real
multi-host or NAT deployment, and any docker bridge port-map where the node sees the SNAT
`172.17.0.1` - the node rejects an otherwise-valid, CA-trusted certificate with
`Authentication tried for deploy with valid certificate but not from a permitted source
address … Refused by certificate options`, and the Gateway surfaces the generic "node
offline".

The Control Plane therefore **omits** `source-address` on that certificate. What binds it
is stronger and does not depend on topology: it is session-bound, short-TTL, single-use,
node-host-verified, and its key never leaves the Gateway. Source-IP enforcement lives
on the outer leg and in `Authorize`, where the address is the client's. The
Control Plane's unit guard is `SessionSigningIT.mintedInnerCertOmitsSourceAddress`. This is
a deliberate deviation from the original "source-address pinned" intent, which is
unimplementable as written.

`FS_NODE_NETMODE=bridge` is the live guard: it runs the node on a docker port-map so its
`sshd` observes a distinct IP from the client. Every per-repo real-node test passes with a
client-IP pin in place, because `MockCp` omits the option entirely; and even here the
default `FS_NODE_NETMODE=loopback` would match `127.0.0.1` and pass. Only the bridge
variant fails.

### The per-channel re-`Authorize`

A re-`Authorize` runs with the **same** `session_id`, so it collides with the row the first
`Authorize` wrote. A Control Plane that inserts rather than refreshing that row rolls back
the whole allow transaction and surfaces a plain DENY, breaking every multiplexed channel -
a second shell, `scp`/`sftp`, ControlMaster reuse - on any connection older than
`decision_ttl`. `MockCp` has no `ssh_session` table and cannot exhibit it, and a one-shot
`ssh <cmd>` opens its only channel immediately and never crosses the boundary. Scenario 6a
is the only place the composition is exercised: it lowers `ssh.reeval.max_decision_ttl_secs`,
opens a ControlMaster, waits past the cap, and opens a second channel - asserting both that
it runs **and** that the Control Plane recorded a second `authz.decision` for that session
id, because success alone is also what a re-validate that never ran looks like.
