//! Node host-identity verification - **no TOFU**.
//!
//! Two anchors, checked in order: a CP-supplied host cert verified against the trusted
//! host-CA key(s) and BOUND to the plain host key the node presents at KEX, then an
//! explicitly pinned host key. Anything else is an abort - never trust-on-first-use.

use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::Fingerprint;
use russh::keys::{Certificate, HashAlg, PublicKey};

#[derive(Clone, Default)]
pub(crate) struct HostTrust {
    pub host_ca_keys: Vec<Vec<u8>>,
    pub expected_principals: Vec<String>,
    pub host_certificates: Vec<Vec<u8>>,
    pub pinned_host_keys: Vec<Vec<u8>>,
}

impl HostTrust {
    pub fn is_empty(&self) -> bool {
        self.host_ca_keys.is_empty()
            && self.host_certificates.is_empty()
            && self.pinned_host_keys.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostVerified {
    HostCa,
    Pinned,
}

#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum HostVerifyError {
    #[error("no host-verification material supplied for the node (misconfiguration; never TOFU)")]
    NoMaterial,
    #[error("presented host key matched neither a trusted host-CA cert nor a pinned key")]
    Untrusted,
}

pub(crate) struct HostVerifier {
    trust: HostTrust,
}

impl HostVerifier {
    pub fn new(trust: HostTrust) -> Self {
        Self { trust }
    }

    pub fn verify(&self, key: &PublicKey) -> Result<HostVerified, HostVerifyError> {
        if self.trust.is_empty() {
            return Err(HostVerifyError::NoMaterial);
        }
        if self.verify_host_ca(key) {
            return Ok(HostVerified::HostCa);
        }
        if self.verify_pinned(key) {
            return Ok(HostVerified::Pinned);
        }
        Err(HostVerifyError::Untrusted)
    }

    fn verify_host_ca(&self, presented: &PublicKey) -> bool {
        if self.trust.host_certificates.is_empty() || self.trust.host_ca_keys.is_empty() {
            return false;
        }
        // Require an explicit expected principal for the host-CA path: an
        // unconstrained host cert cannot be tied to THIS node (fail closed).
        if self.trust.expected_principals.is_empty() {
            return false;
        }
        let ca_fingerprints: Vec<Fingerprint> = self
            .trust
            .host_ca_keys
            .iter()
            .filter_map(|b| PublicKey::from_bytes(b).ok())
            .map(|k| k.fingerprint(HashAlg::Sha256))
            .collect();
        if ca_fingerprints.is_empty() {
            return false;
        }
        let now = unix_now();
        self.trust.host_certificates.iter().any(|blob| {
            let Ok(cert) = Certificate::from_bytes(blob) else {
                return false;
            };
            cert.cert_type() == CertType::Host
                && cert.validate_at(now, &ca_fingerprints).is_ok()
                && cert
                    .valid_principals()
                    .iter()
                    .any(|p| self.trust.expected_principals.iter().any(|e| e == p))
                && cert.public_key() == presented.key_data()
        })
    }

    fn verify_pinned(&self, presented: &PublicKey) -> bool {
        self.trust.pinned_host_keys.iter().any(|b| {
            PublicKey::from_bytes(b)
                .map(|k| k.key_data() == presented.key_data())
                .unwrap_or(false)
        })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::PrivateKey;

    fn host_key(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    #[test]
    fn no_material_aborts_never_tofu() {
        let v = HostVerifier::new(HostTrust::default());
        let key = host_key(1);
        assert!(matches!(
            v.verify(key.public_key()),
            Err(HostVerifyError::NoMaterial)
        ));
    }

    #[test]
    fn pinned_key_match_verifies() {
        let node = host_key(2);
        let trust = HostTrust {
            pinned_host_keys: vec![node.public_key().to_bytes().unwrap()],
            ..HostTrust::default()
        };
        assert_eq!(
            HostVerifier::new(trust).verify(node.public_key()).unwrap(),
            HostVerified::Pinned
        );
    }

    #[test]
    fn unknown_key_aborts_no_tofu() {
        let pinned = host_key(3);
        let impostor = host_key(4);
        let trust = HostTrust {
            pinned_host_keys: vec![pinned.public_key().to_bytes().unwrap()],
            ..HostTrust::default()
        };
        assert!(matches!(
            HostVerifier::new(trust).verify(impostor.public_key()),
            Err(HostVerifyError::Untrusted)
        ));
    }

    #[test]
    fn host_ca_material_without_a_cert_does_not_verify() {
        let ca = host_key(5);
        let node = host_key(6);
        let trust = HostTrust {
            host_ca_keys: vec![ca.public_key().to_bytes().unwrap()],
            expected_principals: vec!["node1".to_string()],
            host_certificates: Vec::new(),
            pinned_host_keys: Vec::new(),
        };
        assert!(HostVerifier::new(trust).verify(node.public_key()).is_err());
    }

    #[test]
    fn is_empty_detects_missing_anchors() {
        assert!(HostTrust::default().is_empty());
        let node = host_key(7);
        let trust = HostTrust {
            pinned_host_keys: vec![node.public_key().to_bytes().unwrap()],
            ..HostTrust::default()
        };
        assert!(!trust.is_empty());
    }

    /// `depth` certificates, each one the CA key of the next, around a plain Ed25519
    /// key. Signatures are zeros: decoding never checks them.
    fn nested_certificate(depth: usize) -> Vec<u8> {
        use russh::keys::ssh_encoding::Encode;

        let mut blob = Vec::new();
        "ssh-ed25519".encode(&mut blob).unwrap();
        [2u8; 32].as_slice().encode(&mut blob).unwrap();
        for _ in 0..depth {
            let mut cert = Vec::new();
            "ssh-ed25519-cert-v01@openssh.com"
                .encode(&mut cert)
                .unwrap();
            [0u8; 32].as_slice().encode(&mut cert).unwrap(); // nonce
            [1u8; 32].as_slice().encode(&mut cert).unwrap(); // certified key
            0u64.encode(&mut cert).unwrap(); // serial
            2u32.encode(&mut cert).unwrap(); // host certificate
            "node".encode(&mut cert).unwrap(); // key id
            [0u8; 0].as_slice().encode(&mut cert).unwrap(); // valid principals
            0u64.encode(&mut cert).unwrap(); // valid after
            u64::MAX.encode(&mut cert).unwrap(); // valid before
            for _ in 0..3 {
                // critical options, extensions, reserved
                [0u8; 0].as_slice().encode(&mut cert).unwrap();
            }
            blob.encode(&mut cert).unwrap(); // CA key: the previous level
            let mut signature = Vec::new();
            "ssh-ed25519".encode(&mut signature).unwrap();
            [0u8; 64].as_slice().encode(&mut signature).unwrap();
            signature.encode(&mut cert).unwrap();
            blob = cert;
        }
        blob
    }

    /// A node's host key reaches russh's `parse_public_key` at key exchange, before
    /// `verify` sees it, and client public keys reach the same ssh-key decoder before
    /// authentication. The Gateway builds ssh-key from `third_party/ssh-key`, which
    /// refuses a certificate whose CA key is a certificate; the release candidate on
    /// crates.io decoded such a chain one stack frame per level, so a peer could
    /// overflow a worker's stack and abort the process. Decoding on a 256 KiB stack
    /// aborts this test, rather than failing it, if the Gateway ever links an ssh-key
    /// without the check, for instance if its `[patch.crates-io]` entry is dropped.
    #[test]
    fn a_host_key_nesting_certificates_is_refused_not_recursed_into() {
        use russh::keys::ssh_key::certificate::Field;

        let well_formed = nested_certificate(1);
        assert!(russh::keys::key::parse_public_key(&well_formed).is_ok());
        assert!(Certificate::from_bytes(&well_formed).is_ok());

        let nested = nested_certificate(1000);
        let (parsed, decoded) = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                (
                    russh::keys::key::parse_public_key(&nested).map(drop),
                    Certificate::from_bytes(&nested).map(drop),
                )
            })
            .unwrap()
            .join()
            .unwrap();
        let refused = russh::keys::ssh_key::Error::CertificateFieldInvalid(Field::SignatureKey);
        assert!(
            matches!(&parsed, Err(russh::keys::Error::SshKey(e)) if *e == refused),
            "{parsed:?}"
        );
        assert_eq!(decoded, Err(refused));
    }
}
