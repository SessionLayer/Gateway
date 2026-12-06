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

## 3. Security-key assertion for public-key authentication

- **Files:** `src/server/mod.rs` (`SkAssertion`,
  `Handler::auth_publickey_with_sk_assertion`), `src/server/encrypted.rs`
  (`sk_assertion` and its one call site).
- **What:** after russh verifies a plain public key's signature, it calls
  `auth_publickey_with_sk_assertion(user, key, sk_assertion)` instead of
  `auth_publickey`. `sk_assertion` is the flags byte and counter of an `sk-*`
  signature (OpenSSH PROTOCOL.u2f). The default implementation ignores it and calls
  `auth_publickey`, so a handler that does not override it behaves as upstream.
- **Why:** `ssh-key` verifies an `sk-*` signature over its flags and counter but
  never checks the flag bits, and upstream russh hands the handler only the key. So
  nothing could check user presence (0x01) or user verification (0x04), which
  break-glass requires (FR-ACC-6, Q-8=a; the check sshd makes in
  `auth2-pubkey.c`).
- **Binding:** the flags are read from the same bytes the verifier checked: the
  five-byte tail of the verified `Signature::as_bytes()`, which `ssh-key`'s
  verifier splits off and signs over. They are read only when the key is
  `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com` and the
  signature names the same algorithm. Any other key, and certificates, get `None`.
- **Tests:** `src/server/encrypted.rs` (`mod tests`):
  - a valid UP-only signature is refused by a handler that requires UP and UV;
  - a valid UP+UV signature is accepted;
  - flipped flag bits fail verification, so the handler is never reached;
  - a non-`sk` key never yields an assertion;
  - a handler that implements only `auth_publickey` still runs.

  End to end with OpenSSH's `sk-dummy`:
  `gateway-core/tests/lifecycle/breakglass_it.rs`.
