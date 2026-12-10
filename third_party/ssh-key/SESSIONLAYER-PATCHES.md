# SessionLayer patches to the vendored ssh-key

This directory is ssh-key 0.7.0-rc.11 from crates.io plus the patches below, less the
files under "Files left out". The published `.crate` file has SHA-256
`f9a32fae177b74a22aa9c5b01bf7e68b33545be32d9e381e248058d2adc15ce3`, the checksum the
crates.io index records for it. Each change from upstream carries a
`[SessionLayer patch]` marker (`[SessionLayer]` in `Cargo.toml`), so
`grep -rn "\[SessionLayer" third_party/ssh-key` lists every patched site. Keep this
list and the markers in step.

The Gateway's `[patch.crates-io]` makes russh and gateway-core build this copy.
ssh-key stays on 0.7.0-rc.11 because its 0.7.0 final moved to ssh-encoding 0.4,
which russh 0.62 and russh-cryptovec 0.62 do not use. Both patches are backports
from 0.7.0, so once russh moves to ssh-key 0.7.0 or later, delete this directory and
its `[patch.crates-io]` entry.

## 1. A certificate's CA key is never a certificate

- **Files:** `src/certificate.rs` (`decode_signature_key`, called from
  `Certificate::decode_as`).
- **What:** decoding a certificate refuses one whose signature (CA) key has a
  certificate algorithm name, with `Error::CertificateFieldInvalid(Field::SignatureKey)`.
  Any other signature key is decoded with `KeyData::decode_as`, which never decodes a
  certificate.
- **Why:** rc.11 decoded the signature key with `KeyData::decode`. That decodes a
  certificate-typed key as a certificate and then decodes that certificate's signature
  key the same way. Certificates nested in each other's CA key field therefore recursed
  once per level, as deep as the input went, and a deep enough chain overflowed the
  thread's stack. A stack overflow aborts the whole process, not one task. Every decode
  of untrusted key bytes reached this code: `Certificate::from_bytes`, `KeyData::decode`
  and `PublicKey::from_bytes`, and through them russh's server `publickey`
  authentication and the client's parsing of a server's host keys. A chain that fits in
  one SSH packet was enough to abort the Gateway before authentication.
  draft-ietf-sshm-cert §2.1.1 says implementations "MUST NOT accept certificate keys
  as CA keys", and OpenSSH refuses them.
- **Upstream:** ssh-key 0.7.0, RustCrypto/SSH#604: the same check and the same error.
  Not backported: #604's check in `certificate::Builder::sign`, which refuses to sign
  with a certificate key. The Gateway only signs with keys it generated.

## 2. At most 256 principals

- **Files:** `src/certificate.rs` (`MAX_PRINCIPALS`, `decode_principals`, called from
  `Certificate::decode_as`).
- **What:** decoding refuses a certificate that names more than 256 principals, with
  `Error::CertificateFieldInvalid(Field::ValidPrincipals)`.
- **Why:** rc.11 decoded the list with no limit, so its length was bounded only by the
  input: tens of thousands of principals, each a separate allocation, from one packet.
  256 is OpenSSH's `SSHKEY_CERT_MAX_PRINCIPALS`.
- **Upstream:** ssh-key 0.7.0, RustCrypto/SSH#633: the same limit and the same error.
  0.7.0 reserves each entry with `try_reserve`, which needs ssh-encoding 0.4's
  allocation error; this pushes as rc.11's `Vec::decode` did. Not backported: #633's
  limit in `certificate::Builder::valid_principal`. The Gateway builds certificates
  only in tests, and the tests below rely on the rc.11 builder to sign a valid
  257-principal certificate.

## Tests

- `tests/sessionlayer_patches.rs`:
  - `a_certificate_nested_in_its_ca_key_field_is_refused_on_a_small_stack` decodes a
    chain 1,000 certificates deep with `Certificate::from_bytes`, `KeyData::decode`
    and `PublicKey::from_bytes` on a 256 KiB stack, and also a chain of two. Without
    patch 1 the test binary dies of a stack overflow (SIGABRT). A single certificate
    of the same encoding still decodes.
  - `a_ca_signed_user_certificate_still_decodes_and_validates`: a certificate signed
    by an Ed25519 CA, and upstream's ssh-keygen fixtures with an Ed25519 CA and a
    P-256 CA, decode and validate.
  - `at_most_256_principals_are_accepted`: a validly signed certificate with 256
    principals decodes and validates; one with 257 is refused.
- CI's `vendored ssh-key patch tests` step runs them, with upstream's certificate,
  certificate-builder and public-key tests, using the features the Gateway builds
  ssh-key with.
- `gateway-core/src/ssh/hostverify.rs`
  (`a_host_key_nesting_certificates_is_refused_not_recursed_into`) checks that the
  Gateway links this copy: it decodes the 1,000-deep chain through russh's
  `parse_public_key` on a 256 KiB stack.

## Manifest and lock

`Cargo.toml.orig` is upstream's original and is left as published. `Cargo.toml`
differs from upstream in three places, each marked `[SessionLayer]`:

- An empty `[workspace]` table, so this crate is not part of the Gateway workspace.
- No `[[test]]` entries for the four tests under "Files left out".
- A `[[test]]` entry for `tests/sessionlayer_patches.rs`. The published manifest
  lists its tests explicitly (`autotests = false`).

`Cargo.lock`, which only the patch tests use, has the versions the Gateway's
`Cargo.lock` resolves, the RustCrypto final releases, in place of the release
candidates the crate was published with. `rsa` stays at 0.10.0-rc.18, as published;
no feature the Gateway enables compiles it.

## Files left out

GitHub push protection refuses private keys, even upstream's throwaway test keys, so
the crate's private-key test fixtures are not vendored. These are the 32 files under
`tests/examples` that hold an OpenSSH or PuTTY private key:

- the `id_*` keys without a `.pub` suffix, encrypted or not;
- the `.ppk` and `.ppk2` files;
- `padless_wonder`, `non_utf8_comment` and `puttygen_overpadded`.

The four upstream tests that read them are left out too: `tests/private_key.rs`,
`tests/encrypted_private_key.rs`, `tests/sshsig.rs` and `tests/dot_ssh.rs`. They test
private-key and SSHSIG handling, which the patches do not touch. Every other file is
as published, and `src/` differs from it only by the patches above. To compare, unpack
the `.crate` file and `diff -r` it against this directory.
