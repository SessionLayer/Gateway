//! [SessionLayer patch] Tests for the certificate-decoding patches listed in
//! `SESSIONLAYER-PATCHES.md`: a certificate's CA key is never a certificate, and a
//! certificate names at most 256 principals.

#![cfg(all(
    feature = "alloc",
    feature = "ed25519",
    feature = "p256",
    feature = "rand_core"
))]

use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
use core::str::FromStr;
use ssh_key::{
    Algorithm, Certificate, Error, Fingerprint, HashAlg, PrivateKey, PublicKey,
    certificate::{self, CertType, Field},
    encoding::{Decode, Encode},
    public::KeyData,
};

/// Issued 2020-09-13, valid 2022-04-15, expires 2023-11-14 (as in `certificate_builder.rs`).
const ISSUED_AT: u64 = 1600000000;
const VALID_AT: u64 = 1650000000;
const EXPIRES_AT: u64 = 1700000000;

const PRNG_SEED: [u8; 32] = [7; 32];

/// The refused certificate is this many levels deep. Decoding it one stack frame
/// per level overflows a 2 MiB stack, let alone `SMALL_STACK`.
const DEPTH: usize = 1000;

/// The stack the decoding runs on. A decoder that recurses per level overflows
/// it, and a stack overflow aborts the whole test process, so the test cannot
/// pass on such a decoder.
const SMALL_STACK: usize = 256 * 1024;

/// An `ssh-ed25519` user certificate whose CA key field holds `ca_key`, the
/// encoding of a public key or of another certificate. The signature is all zeros:
/// decoding never checks it.
fn certificate_with_ca_key(ca_key: &[u8]) -> Vec<u8> {
    let mut cert = Vec::new();
    "ssh-ed25519-cert-v01@openssh.com"
        .encode(&mut cert)
        .unwrap();
    [0u8; 32].as_slice().encode(&mut cert).unwrap(); // nonce
    [1u8; 32].as_slice().encode(&mut cert).unwrap(); // certified key
    0u64.encode(&mut cert).unwrap(); // serial
    1u32.encode(&mut cert).unwrap(); // user certificate
    "nested".encode(&mut cert).unwrap(); // key id
    [0u8; 0].as_slice().encode(&mut cert).unwrap(); // valid principals: any
    ISSUED_AT.encode(&mut cert).unwrap();
    EXPIRES_AT.encode(&mut cert).unwrap();
    [0u8; 0].as_slice().encode(&mut cert).unwrap(); // critical options
    [0u8; 0].as_slice().encode(&mut cert).unwrap(); // extensions
    [0u8; 0].as_slice().encode(&mut cert).unwrap(); // reserved
    ca_key.encode(&mut cert).unwrap();
    let mut signature = Vec::new();
    "ssh-ed25519".encode(&mut signature).unwrap();
    [0u8; 64].as_slice().encode(&mut signature).unwrap();
    signature.encode(&mut cert).unwrap();
    cert
}

/// `depth` certificates, each one the CA key of the next. The innermost CA key is
/// a plain Ed25519 key, so `depth == 1` is an ordinary certificate.
fn nested_certificate(depth: usize) -> Vec<u8> {
    let mut blob = Vec::new();
    "ssh-ed25519".encode(&mut blob).unwrap();
    [2u8; 32].as_slice().encode(&mut blob).unwrap();
    for _ in 0..depth {
        blob = certificate_with_ca_key(&blob);
    }
    blob
}

fn on_a_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// The three ways a certificate gets decoded: on its own, as key data (how russh
/// reads a `publickey` request), and as a public key.
fn decode_all_ways(blob: Vec<u8>) -> [Result<(), Error>; 3] {
    on_a_small_stack(move || {
        [
            Certificate::from_bytes(&blob).map(drop),
            KeyData::decode(&mut blob.as_slice()).map(drop),
            PublicKey::from_bytes(&blob).map(drop),
        ]
    })
}

#[test]
fn a_certificate_nested_in_its_ca_key_field_is_refused_on_a_small_stack() {
    let refused = Err(Error::CertificateFieldInvalid(Field::SignatureKey));
    assert_eq!(
        decode_all_ways(nested_certificate(DEPTH)),
        [refused.clone(), refused.clone(), refused.clone()],
        "a certificate {DEPTH} levels deep"
    );
    // One level is enough: a CA key must never be a certificate
    // (draft-ietf-sshm-cert §2.1.1).
    assert_eq!(
        decode_all_ways(nested_certificate(2)),
        [refused.clone(), refused.clone(), refused],
        "a certificate signed by a certificate"
    );
    // The same encoding with a plain CA key decodes, so the refusals above are
    // the nesting's and not a malformed blob's.
    assert_eq!(
        decode_all_ways(nested_certificate(1)),
        [Ok(()), Ok(()), Ok(())]
    );
}

fn ca_signed_user_certificate(principals: usize) -> (Certificate, Fingerprint) {
    let mut rng = ChaCha8Rng::from_seed(PRNG_SEED);
    let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let user = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let mut builder = certificate::Builder::new_with_random_nonce(
        &mut rng,
        user.public_key(),
        ISSUED_AT,
        EXPIRES_AT,
    )
    .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.key_id("alice").unwrap();
    for n in 0..principals {
        builder.valid_principal(format!("user{n}")).unwrap();
    }
    builder.extension("permit-pty", "").unwrap();
    let cert = builder.sign(&ca).unwrap();
    (cert, ca.fingerprint(HashAlg::Sha256))
}

#[test]
fn a_ca_signed_user_certificate_still_decodes_and_validates() {
    let (cert, ca) = ca_signed_user_certificate(1);
    let bytes = cert.to_bytes().unwrap();

    let decoded = Certificate::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, cert);
    decoded.validate_at(VALID_AT, &[ca]).unwrap();

    let KeyData::Certificate(embedded) = KeyData::decode(&mut bytes.as_slice()).unwrap() else {
        panic!("a certificate blob decodes as a certificate");
    };
    assert_eq!(*embedded, cert);
    embedded.validate_at(VALID_AT, &[ca]).unwrap();

    // Certificates from ssh-keygen (upstream's fixtures), with an Ed25519 CA and a
    // P-256 CA, so decoding is not only checked against this crate's own encoder.
    for (openssh, ca) in [
        (
            include_str!("examples/id_ed25519-cert.pub"),
            "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ",
        ),
        (
            include_str!("examples/id_ed25519-cert-with-p256-ca.pub"),
            "SHA256:JQ6FV0rf7qqJHZqIj4zNH8eV0oB8KLKh9Pph3FTD98g",
        ),
    ] {
        let cert = Certificate::from_str(openssh).unwrap();
        // Within both fixtures' validity (`VALID_TIMESTAMP` in `certificate.rs`).
        cert.validate_at(1750000000, &[Fingerprint::from_str(ca).unwrap()])
            .unwrap();
        let bytes = cert.to_bytes().unwrap();
        let decoded = Certificate::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.to_bytes().unwrap(), bytes);
        assert!(
            KeyData::decode(&mut bytes.as_slice())
                .unwrap()
                .is_certificate()
        );
    }
}

#[test]
fn at_most_256_principals_are_accepted() {
    let (cert, ca) = ca_signed_user_certificate(256);
    let bytes = cert.to_bytes().unwrap();
    let decoded = Certificate::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.valid_principals().len(), 256);
    decoded.validate_at(VALID_AT, &[ca]).unwrap();
    assert!(KeyData::decode(&mut bytes.as_slice()).is_ok());

    // Validly signed by the same CA: only the count is wrong.
    let (cert, ca) = ca_signed_user_certificate(257);
    cert.validate_at(VALID_AT, &[ca]).unwrap();
    let bytes = cert.to_bytes().unwrap();
    let refused = Some(Error::CertificateFieldInvalid(Field::ValidPrincipals));
    assert_eq!(Certificate::from_bytes(&bytes).err(), refused);
    assert_eq!(KeyData::decode(&mut bytes.as_slice()).err(), refused);
}
