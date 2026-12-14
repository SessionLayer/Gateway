use rustls::crypto::{
    ring as ring_suites, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom,
    WebPkiSupportedAlgorithms,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use std::sync::Arc;
use webpki::ring as webpki_algs;

/// The *ring*-backed provider every TLS endpoint in the process uses.
///
/// rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider()` because
/// *ring* has no post-quantum key exchange. This assembles the same provider from
/// the public *ring* building blocks instead: the default cipher suites and key
/// exchange groups, webpki's *ring* signature verification algorithms, and *ring*
/// for randomness and private keys. The key exchange is classical, as before.
pub fn ring_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ring_suites::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: ring_suites::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SIGNATURE_VERIFICATION_ALGORITHMS,
        secure_random: &Ring,
        key_provider: &Ring,
    }
}

pub fn install_ring_provider() -> bool {
    if CryptoProvider::get_default().is_some() {
        return false;
    }
    ring_provider().install_default().is_ok()
}

pub fn crypto_provider_installed() -> bool {
    CryptoProvider::get_default().is_some()
}

#[derive(Debug)]
struct Ring;

impl SecureRandom for Ring {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        use ring::rand::SecureRandom as _;
        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| GetRandomFailed)
    }
}

impl KeyProvider for Ring {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        ring_suites::sign::any_supported_type(&key_der)
    }
}

/// The table rustls itself pairs with *ring*: every algorithm webpki verifies with
/// *ring*, and the TLS signature schemes each one serves.
static SIGNATURE_VERIFICATION_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P256_SHA256,
        webpki_algs::ECDSA_P256_SHA384,
        webpki_algs::ECDSA_P384_SHA256,
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ED25519,
        webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P256_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                webpki_algs::ECDSA_P256_SHA256,
                webpki_algs::ECDSA_P384_SHA256,
            ],
        ),
        (SignatureScheme::ED25519, &[webpki_algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installing_the_provider_is_idempotent_and_leaves_one_installed() {
        let _ = install_ring_provider();
        assert!(crypto_provider_installed());
        let _ = install_ring_provider();
        assert!(crypto_provider_installed());
    }

    /// The provider is assembled by hand, so it is held to the one rustls builds for
    /// *ring*: a rustls upgrade that changes a suite, a group or a signature mapping
    /// fails here rather than silently leaving this provider behind.
    #[test]
    #[allow(deprecated)]
    fn the_provider_matches_the_one_rustls_builds_for_ring() {
        let ours = ring_provider();
        let theirs = rustls::crypto::ring::default_provider();

        let suites = |p: &CryptoProvider| {
            p.cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>()
        };
        assert_eq!(suites(&ours), suites(&theirs));

        let groups = |p: &CryptoProvider| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>();
        assert_eq!(groups(&ours), groups(&theirs));

        let algorithm_ids = |a: &WebPkiSupportedAlgorithms| {
            a.all
                .iter()
                .map(|alg| (alg.public_key_alg_id(), alg.signature_alg_id()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            algorithm_ids(&ours.signature_verification_algorithms),
            algorithm_ids(&theirs.signature_verification_algorithms)
        );
        let mapping = |a: &WebPkiSupportedAlgorithms| {
            a.mapping
                .iter()
                .map(|(scheme, algs)| {
                    let ids = algs
                        .iter()
                        .map(|alg| (alg.public_key_alg_id(), alg.signature_alg_id()))
                        .collect::<Vec<_>>();
                    (*scheme, ids)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            mapping(&ours.signature_verification_algorithms),
            mapping(&theirs.signature_verification_algorithms)
        );
        assert_eq!(ours.fips(), theirs.fips());
    }

    #[test]
    fn the_provider_draws_randomness_and_loads_a_private_key() {
        let provider = ring_provider();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        provider.secure_random.fill(&mut a).unwrap();
        provider.secure_random.fill(&mut b).unwrap();
        assert_ne!(a, b);

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let signing = provider.key_provider.load_private_key(der).unwrap();
        assert_eq!(signing.algorithm(), rustls::SignatureAlgorithm::ECDSA);
    }
}
