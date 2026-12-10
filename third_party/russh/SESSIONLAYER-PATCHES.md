# SessionLayer patches to the vendored russh

This directory is russh 0.62.2 from crates.io plus the patches below. Each change
from upstream carries a `[SessionLayer patch]` marker, so
`grep -rn "SessionLayer patch" third_party/russh/src` lists every patched site.
Keep this list and the markers in step. A russh upgrade carries each patch forward,
or drops it with the reason recorded here.

## 1. Host certificates for ProxyJump

- **Files:** `src/server/mod.rs` (`Config::host_certificates`),
  `src/negotiation.rs`, `src/server/kex.rs`, `src/client/kex.rs`.
- **What:** when `host_certificates` is set and the client negotiates a
  `*-cert-v01@openssh.com` host-key algorithm, the server sends the certificate
  as K_S and signs the exchange hash with the matching plain key.
- **Why:** russh 0.62 cannot present an SSH host certificate. ProxyJump needs one,
  so a stock client with one `@cert-authority` line verifies the Gateway without
  TOFU.
- **Safety:** with `host_certificates` empty (the default), the plain host-key path
  is byte-for-byte upstream.
- **Tests:** the Gateway's ProxyJump and host-verification tests
  (`gateway-core/tests/ssh/forward_e2e.rs`, `gateway-core/src/ssh/hostverify.rs`).

## 2. Global-request replies only when asked (RFC 4254 §4)

- **Files:** `src/server/encrypted.rs` (`tcpip-forward`, `cancel-tcpip-forward`).
- **What:** the server answers `SSH_MSG_REQUEST_SUCCESS`/`FAILURE` only when the
  request's `want_reply` is TRUE.
- **Why:** upstream replied unconditionally. For a client that pipelines global
  requests, that made it unclear which request a reply answered.

## 3. Security-key assertion for public-key and certificate authentication

- **Files:** `src/server/mod.rs` (`SkAssertion`,
  `Handler::auth_publickey_with_sk_assertion`,
  `Handler::auth_openssh_certificate_with_sk_assertion`) and
  `src/server/encrypted.rs` (`is_security_key`, `sk_assertion`, the signature-type
  check, and the dispatch to the two hooks).
- **What:**
  - After russh verifies a publickey signature, it calls
    `auth_publickey_with_sk_assertion(user, key, sk_assertion)` instead of
    `auth_publickey`. For a certificate it calls
    `auth_openssh_certificate_with_sk_assertion(user, cert, sk_assertion)` instead of
    `auth_openssh_certificate`.
  - `sk_assertion` is the flags byte and counter of an `sk-*` signature (OpenSSH
    PROTOCOL.u2f). It is `Some` exactly when the signing key (the certified key, for
    a certificate) is `sk-ssh-ed25519@openssh.com` or
    `sk-ecdsa-sha2-nistp256@openssh.com`.
  - Both defaults ignore the assertion and call the upstream method, so a handler
    that overrides neither behaves as upstream. The policy is the handler's.
- **Signature type:** a security-key signature must name its key's own algorithm,
  as sshd requires. `ssh-key`'s sk verifier splits the trailing flags and counter
  off whatever the signature is labelled, so a signature relabelled
  `x@example.com`, `ssh-ed25519` or `*-cert-v01@openssh.com` would verify with no
  assertion attached. russh now refuses it as an invalid signature, before any
  handler runs.
- **Why:** `ssh-key` verifies an `sk-*` signature over its flags and counter but
  never checks the flag bits, and upstream russh hands the handler only the key or
  certificate. So nothing could check user presence (0x01) or user verification
  (0x04). The Gateway requires user presence for every security key on every path,
  sshd's default (`auth2-pubkey.c`). Break-glass also requires user verification
  (FR-ACC-6, Q-8=a).
- **Binding:** the flags are read from the same bytes the verifier checked: the
  five-byte tail of the verified `Signature::as_bytes()`, which `ssh-key`'s verifier
  splits off and signs over. They are read only after the signature-type check
  above.
- **Tests:** `src/server/encrypted.rs` (`mod tests`):
  - a valid UP-only signature is refused by a handler that requires UP and UV;
  - a valid UP+UV signature is accepted;
  - flipped flag bits fail verification, so the handler is never reached;
  - a relabelled sk signature is refused even by a handler that accepts anything;
  - an sk certificate login hands the certificate hook its assertion;
  - a non-`sk` key never yields an assertion;
  - a handler that implements only `auth_publickey` still runs.

  The Gateway's policy: `gateway-core/src/ssh/handler.rs` (unit tests) and
  `gateway-core/tests/lifecycle/breakglass_it.rs` (handler-level, and end to end
  with OpenSSH's `sk-dummy`).

## 4. A bound on the public-key blob of a `publickey` request

- **Files:** `src/server/encrypted.rs` (`MAX_PUBLICKEY_BLOB_LEN`,
  `server_read_auth_request_pk`).
- **What:** a `publickey` userauth request whose public-key blob is larger than
  16 KiB is answered with `SSH_MSG_USERAUTH_FAILURE`, as any refused key is, and
  logged at `warn`. The blob is never decoded and the handler never sees it. The
  connection stays open, within the usual attempt limits.
- **Why:** before authentication, a client can hand the key decoder up to a whole
  packet (256 KiB) of input. ssh-key 0.7.0-rc.11 decoded a certificate nested in its
  own CA key field recursively, so one request could overflow the stack and abort the
  Gateway. The vendored ssh-key now refuses such a certificate
  (`third_party/ssh-key/SESSIONLAYER-PATCHES.md` §1); this bound is a second,
  independent limit on what reaches the decoder.
- **The limit:** real keys and certificates are far smaller. An Ed25519 key blob is
  51 bytes; an RSA-16384 key, OpenSSH's largest RSA size, 2,071 bytes. A certificate
  with an RSA-16384 key and an RSA-16384 CA, OpenSSH's maximum of 256 principals of
  32 bytes each, a 32-byte key ID and ssh-keygen's default extensions encodes to
  15,701 bytes.
- **Tests:** `src/server/encrypted.rs` (`mod tests`):
  - a valid CA-signed certificate of 16 KiB + 1 byte is refused with
    `SSH_MSG_USERAUTH_FAILURE` and never reaches the handler;
  - a valid certificate of exactly 16 KiB is decoded and offered to the handler.

  These run against the published ssh-key rc.11 in this crate's own `Cargo.lock`;
  the bound does not depend on the ssh-key patches.

## Manifest

`Cargo.toml` differs from upstream in two places, each marked `[SessionLayer]`
(`Cargo.toml.orig` is upstream's original and is left as published):

- An empty `[workspace]` table, so this crate is not part of the Gateway workspace.
- Dependency requirements: upstream pins release candidates of curve25519-dalek,
  ed25519-dalek and p256/p384/p521, and names release-candidate floors for digest
  and signature. They now require the final releases, with curve25519-dalek at 5.1
  or later for the RUSTSEC-2026-0620 fix. ssh-key stays `=0.7.0-rc.11`: the 0.7.0
  final moved to ssh-encoding 0.4, which this russh and russh-cryptovec 0.62 do not
  use. The optional rsa and pkcs1 pins stay as upstream has them; the Gateway never
  enables the `rsa` feature. No source file changed for this.
