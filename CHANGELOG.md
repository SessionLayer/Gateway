# Changelog

Notable changes to the SessionLayer Gateway, by release. Versions follow
[Semantic Versioning](https://semver.org/); release tags are `vX.Y.Z`.

## 1.0.1 (unreleased)

### Fixed

- **A Gateway with `hardening.run_as_user` set refused every session**
  (#139). It created its identity, recording spool and keys in `data_dir` as
  root, before the privilege drop, and after the drop it could not use them.
  Handing the directory to the user did not help either: the systemd unit gives
  root no `CAP_DAC_OVERRIDE`, so the next start could not open it. A Gateway
  that drops privileges now does two things as root. It takes its listening
  sockets, and if `data_dir` is still root's, it makes the directory and
  everything in it `run_as_user`'s, with the unit's `CAP_CHOWN`. It then drops
  before it opens `data_dir` or calls the Control Plane, so enrolment, renewal,
  the spool and the keys are handled as `run_as_user` on every start. A client
  that connects while the Gateway starts waits until it serves. The data-dir
  lock file is now created `0600`, like the rest of `data_dir`. The container
  image and the chart start unprivileged and never drop, so nothing changes for
  them.
- **A node anchored by its ECDSA host key aborted every session when it also
  had an Ed25519 key** (#138). The inner leg offered russh's default host-key
  algorithms, Ed25519 first, so such a node presented its Ed25519 key, and the
  Gateway refused it as unverified (`host_verification_failed`). The inner leg
  now offers the node's anchored key types first: those of its pinned keys,
  and with a host-CA anchor, the type of the key its host certificate
  certifies. The other algorithms follow, so a node that holds none of the
  anchored types is still refused as unverified. Which keys verify is
  unchanged.

### What to configure

- With `run_as_user` set, `data_dir` has to be either root's and private
  (`0700`, as `install -d -m 0700` creates it) or already `run_as_user`'s. A
  root-owned `data_dir` that others can read or enter, or one that belongs to a
  third user, stops the start. Root follows the path only through directories
  that are root's and that nobody else can write (or that are sticky), and
  only through symbolic links that are root's; any other route stops the start.
  A configured `ssh.recorder.spool_dir` outside `data_dir` is handed over the
  same way. Under the systemd unit it must also be added to `ReadWritePaths`
  (and to Landlock's `read_write_paths`), or `ProtectSystem=strict` keeps it
  read-only and the Gateway stops at startup.
- `ha.drain.readyz_addr` is bound after the drop, so with `run_as_user` set it
  has to be an unprivileged port.
- The Gateway still reads its config file as root. The other files the config
  names (`bootstrap.ca_cert_path`, `ssh.recorder.upload_ca_pem_path`, and
  `ssh.host_key_path` when it is outside `data_dir`) are read after the drop,
  so `run_as_user` has to be able to read them.

## 1.0.0 (2026-12-13)

1.0.0 is the first stable release of the Gateway. It speaks gRPC protocol
`1.1` to the Control Plane and wire protocol `1.0` to Agents, and seals
recordings in SLREC2, all from Contracts `v2.0.0`.

It is a fresh install. There is no upgrade from 0.0.x: a 0.0.x Gateway cannot
talk to a 1.0 Control Plane, and a 1.0 Gateway enrolls anew
([No upgrade from 0.0.x](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md#no-upgrade-from-00x)).
What 1.0 does not do is listed in
[Known limitations](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md),
and which versions belong together in
[Compatibility and support](https://github.com/SessionLayer/Documentation/blob/main/docs/operations/compatibility.md).
The security review's one accepted finding about the Gateway, that enough source
addresses can hold the pre-authentication limit full (RT-005, Medium), is a
known limitation
([Pre-authentication limits can be filled from many source addresses](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md#pre-authentication-limits-can-be-filled-from-many-source-addresses)).

### Summary

- **The binary is `sessionlayer-gateway`**, with `--version-json` in the shape
  of the Control Plane's `GET /v1/version` (#32).
- **Protocols.** Every Control Plane channel negotiates its version, and a wire
  protocol error is answered with `ERROR` (#41). The device-flow start carries
  the SSH target (#48). Contracts are vendored at the 2.0.0 line (#45, #66,
  #91, #114).
- **Pre-authentication** is bounded in time, per source and in total, the way
  OpenSSH's `MaxStartups` and `PerSourceMaxStartups` are (#39). The SSH key
  decoders refuse a certificate whose CA key is itself a certificate, and a
  public-key blob over 16 KiB, before the client has authenticated (#128).
- **Recording.** Recordings are sealed in SLREC2, and the Gateway reads them
  back (#51). The recording store's CA is required at startup (#31). The
  finalize audit lists are bounded and report what they leave out (#42). The
  spool refuses an unsafe spool directory and a sidecar that is not a regular
  file, and its quarantine is bounded by the spool capacity (#70). The reader
  releases the verified prefix of an INCOMPLETE recording with `--forensic`
  (#96).
- **Sessions.** A session ends at its signed deadline in every expiry mode
  (#43); JIT sessions end with their approved window by default (#37). The
  per-connection channel cap counts open channels (#34), and the outer
  transport's idle timer sits past the idle bound (#50).
- **Keys.** The key a user proved in an OTP or device-flow login is sent for
  pinning (#60). Break-glass requires user presence and verification, accepts
  `sk-ssh-ed25519` keys (#62), and reports a refused signature's flags to the
  Control Plane, which audits and alerts on it (#91).
- **Readiness and drain.** The Gateway reports unready while it has no live
  lock feed (#55), and a draining one inside its pre-drain grace (#101). The
  `SIGTERM` drain is proven on the real process (#46), and the chart's
  termination grace fits the worst-case drain (#44). A replacement pod waits
  for the draining pod's data-dir lock instead of exiting (#71). Liveness and
  startup probe the readiness port, not SSH (#73).
- **ProxyJump** is EXPERIMENTAL: it logs a warning at startup, and its gaps are
  documented (#38). A hop is authorized before the Gateway asks for its host
  certificate (#114), and a deny rule refusing a hop is tested through a real
  Control Plane (#118).
- **Control Plane channel.** `bootstrap.server_name` is honoured on the runtime
  channel (#28), and the channel is rebuilt when the credential renews (#30).
  The chart keeps the Gateway identity across restarts (#29).
- **Hardening and observability.** A regular file in the Landlock lists gets
  only the rights a file can hold, so the default ruleset is fully enforced
  (#72). The shipped collector configuration produces the span metrics the RED
  alerts select (#95), and the lock-feed alert pages on an outage, not on one
  unhealthy push (#102). Logs carry no ANSI escapes unless stdout is a terminal
  (#64).
- **Releases.** Release assets follow one naming scheme, releases go through a
  verified draft, and the chart is published to OCI (#40). The amd64 and arm64
  binaries are built twice in a pinned build image and must match, and the
  image carries them as built (#105).
- **Dependencies.** `p256` 0.14 and `ssh-key` 0.7 replace the versions an
  advisory flagged (#47); rustls is at 0.23.48 (#66); the OpenTelemetry crates
  are at 0.33 (#113); the RustCrypto release candidates moved to their final
  releases (#126).
- **Tests.** Full-stack legs run against real Control Plane replicas: locks and
  quarantine (#52), a replica kill (#54), OTP login (#56), Agent join and clone
  lock (#57), a Vault-issued user certificate (#63), group-snapshot
  authorization (#65), break-glass with the IdP down (#81) and with a
  touch-only key (#99), FIDO2 user certificates and auto-pin (#106), and
  ProxyJump (#114). The four charts install on kind nightly (#61), from the
  published release (#125), with the IdP served over HTTPS (#129).

### Fixed in the release candidates

- **A pre-authentication crash** (1.0.0-rc.1, #128; security review finding
  RT-006, High, verified fixed on installed 1.0.0-rc.3). The `ssh-key` release
  candidate the Gateway builds on decoded a certificate whose CA key is itself a
  certificate by recursing into it, once per nesting level. A chain that fits
  in one SSH packet overflowed a worker thread's stack and aborted the Gateway,
  and russh's publickey authentication reached that decoder before the client
  had authenticated. The Gateway now builds `ssh-key` from a vendored copy
  (`third_party/ssh-key`) with the 0.7.0 fixes backported: a certificate as a
  CA key is refused, and so are more than 256 principals. As a second,
  independent limit, a publickey request whose key blob exceeds 16 KiB is
  refused without being decoded. Real keys and certificates are far smaller.
- **Dependencies moved for advisories and yanked releases.** `p521` 0.14.1 for
  RUSTSEC-2026-0662 (1.0.0-rc.2, #130): the Gateway signs P-521 only through
  SSH's SHA-512 path, so nothing it signed was affected and no key needs
  rotating. `ecdsa` 0.17.1 (#123) and `serde` 1.0.230 (#119), after 0.17.0 and
  1.0.229 were yanked, and `serde_json` 1.0.157 for RUSTSEC-2026-0659 (#104),
  in 1.0.0-rc.1. `curve25519-dalek` 5.1.0 for RUSTSEC-2026-0620 (1.0.0-rc.1,
  #126).
- **The deploy documentation and example manifest** name the release they ship
  with, not `v0.0.2` (1.0.0-rc.2, #131).

### What to configure

- `ssh.recorder.spool_quarantine_bytes` bounds the spool files a crash leaves
  in `<spool_dir>/quarantine/`. Unset, it is `spool_capacity_bytes`, and it may
  not be set lower. Nothing clears the quarantine on its own: recover the files
  with the offline decrypt tool's `--forensic` mode, then delete them.
- A configured spool directory that is missing, not a directory, or writable by
  its group or others stops the Gateway at startup. The chart and the example
  manifest set `fsGroupChangePolicy: OnRootMismatch`, because the kubelet's
  default re-applies group write to the data volume at every mount.
- `identity.data_dir_lock_wait_secs` (default 90) is how long a starting
  Gateway waits for another process's data-dir lock. The chart renders it from
  `terminationGracePeriodSeconds`.
- Break-glass keys must be generated with `ssh-keygen -O verify-required` and
  without `-O no-touch-required`: a signature that does not assert both user
  presence and user verification is refused.

## 0.0.2 (superseded)

The `v0.0.2` tag was moved after its first release run, so two different
builds were published under this one version. Treat `v0.0.2` as superseded and
install a later release. Release tags are now protected: they can no longer be
moved or deleted.
