//! Node host-identity verification - **no TOFU**.
//!
//! Two anchors, checked in order: a CP-supplied host cert verified against the trusted
//! host-CA key(s) and BOUND to the plain host key the node presents at KEX, then an
//! explicitly pinned host key. Anything else is an abort - never trust-on-first-use.

use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::Fingerprint;
use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey};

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

    /// The host-key algorithms the inner leg offers the node, most preferred first.
    ///
    /// The server presents the host key of the first algorithm on the client's list
    /// that it has a key for (RFC 4253 §7.1), so a node with several host keys shows
    /// the one this list puts first. The algorithms of the keys the node's anchors
    /// name come first: the pinned keys, and with a usable host-CA anchor, the keys
    /// its host certificates certify (the node presents the plain key, which
    /// [`verify`](Self::verify) binds to a certificate). The rest of russh's
    /// defaults follow in their own order, so a node that has none of the anchored
    /// key types still completes key exchange and is refused here, as an unverified
    /// host, not as a failed handshake. OpenSSH's client orders its list the same
    /// way from `known_hosts`.
    ///
    /// The order only chooses which of an honest node's keys is presented. It
    /// trusts nothing: whatever key arrives still has to pass [`verify`](Self::verify).
    pub fn host_key_algorithms(&self) -> Vec<Algorithm> {
        let anchored: Vec<Algorithm> = self
            .trust
            .pinned_host_keys
            .iter()
            .filter_map(|b| PublicKey::from_bytes(b).ok())
            .map(|k| k.algorithm())
            .chain(self.certified_key_algorithms())
            .collect();
        order_by_anchors(&russh::Preferred::DEFAULT.key, &anchored)
    }

    /// The algorithms of the keys the host certificates certify, when the host-CA
    /// path can verify at all (the preconditions of `verify_host_ca`).
    fn certified_key_algorithms(&self) -> Vec<Algorithm> {
        if self.trust.host_ca_keys.is_empty() || self.trust.expected_principals.is_empty() {
            return Vec::new();
        }
        self.trust
            .host_certificates
            .iter()
            .filter_map(|b| Certificate::from_bytes(b).ok())
            .filter(|c| c.cert_type() == CertType::Host)
            .map(|c| c.public_key().algorithm())
            .collect()
    }
}

/// `defaults` with the algorithms that suit a key of an `anchored` type moved to
/// the front, each part keeping the order of `defaults`. An RSA key suits every RSA
/// signature algorithm (`rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa`); any other key
/// suits only its own algorithm. An anchored type outside `defaults` adds nothing,
/// since the inner leg could not verify the node's signature with it.
fn order_by_anchors(defaults: &[Algorithm], anchored: &[Algorithm]) -> Vec<Algorithm> {
    let suits = |offered: &Algorithm| {
        anchored.iter().any(|key| match key {
            Algorithm::Rsa { .. } => matches!(offered, Algorithm::Rsa { .. }),
            key => key == offered,
        })
    };
    let (first, rest): (Vec<Algorithm>, Vec<Algorithm>) =
        defaults.iter().cloned().partition(|a| suits(a));
    first.into_iter().chain(rest).collect()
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

    const P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGaCuHYywgYPiceoAe/l5+rCIyMly2PVwYdPT1NdIKeqpUJAYMZZ4eqpgWw4XxaSf8WaXfRy1nTUCkGM/SX+dTc=";
    const P384: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLjMyGJH8ApNQhu3MVGN5eiU3vWQlebY3isjUFxyTQ2UTIc7Y6o3Ebv5Sr9kGpJ10Qv6DVxMORXFM85+NmUU0h5miGpPy1SLyrfdt6VFr53XAmX1L3x8cUrlpwkxC5g2+g==";
    const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCRstmEiv8u6uCMJFUw6grby0yYSl2ys1CeYKFltgvH8fdaxaNO3F+6JG8Uktp+8+uQrAMLzi948u+xMxrek0U0b7kV9/MQqLza5iQayGuh3/Z8wSCHtpsrqJLfQSN+XRWfx87+VxDOXmImaE0/psJplly+CYjzxYId0ADraIsPZOOLKMftUwLSE2nL4fFXp8PBS1q9zE83/bCf2wcKDosYItt0Yr1rezRffrxOzgNY1pLGP1LQayvPlbzuZYXAYk7b5G0Yo7thGtUoStGuL4lh2dWtCBNFhSfnYUD1oSsYAugndIN+Fvmnuwsgkwv7vg4YED9YZpGPUJzo7R1RVzvv";

    fn wire(openssh: &str) -> Vec<u8> {
        PublicKey::from_openssh(openssh)
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    fn offered(trust: HostTrust) -> Vec<String> {
        HostVerifier::new(trust)
            .host_key_algorithms()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn defaults() -> Vec<String> {
        russh::Preferred::DEFAULT
            .key
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The same algorithms as russh's defaults, each once, whatever the order.
    fn assert_permutation_of_defaults(got: &[String]) {
        let mut got = got.to_vec();
        let mut want = defaults();
        got.sort();
        want.sort();
        assert_eq!(got, want);
    }

    fn host_cert(certified: &str, ca: &PrivateKey) -> Vec<u8> {
        use russh::keys::ssh_key::certificate::Builder;
        let key = PublicKey::from_openssh(certified).unwrap();
        let now = unix_now();
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let mut builder =
            Builder::new_with_random_nonce(&mut rng, key.key_data().clone(), now - 60, now + 3600)
                .unwrap();
        builder.cert_type(CertType::Host).unwrap();
        builder.valid_principal("node1").unwrap();
        builder.key_id("node1").unwrap();
        builder.sign(ca).unwrap().to_bytes().unwrap()
    }

    #[test]
    fn russh_defaults_lead_with_ed25519() {
        // The defect this ordering fixes: russh offers Ed25519 first, so a node that
        // has an Ed25519 key presents it, whatever key the node was pinned by.
        assert_eq!(defaults()[0], "ssh-ed25519");
    }

    #[test]
    fn a_pinned_ecdsa_key_leads_the_offer() {
        let got = offered(HostTrust {
            pinned_host_keys: vec![wire(P256)],
            ..HostTrust::default()
        });
        assert_eq!(got[0], "ecdsa-sha2-nistp256");
        assert_eq!(&got[1..], {
            let mut rest = defaults();
            rest.retain(|a| a != "ecdsa-sha2-nistp256");
            rest
        });
        assert_permutation_of_defaults(&got);
    }

    #[test]
    fn a_pinned_rsa_key_brings_every_rsa_signature_algorithm_forward() {
        let got = offered(HostTrust {
            pinned_host_keys: vec![wire(RSA)],
            ..HostTrust::default()
        });
        assert_eq!(&got[..3], ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]);
        assert_permutation_of_defaults(&got);
    }

    #[test]
    fn several_anchors_keep_the_default_order_among_themselves() {
        let ed = host_key(8);
        let got = offered(HostTrust {
            pinned_host_keys: vec![wire(P384), ed.public_key().to_bytes().unwrap()],
            ..HostTrust::default()
        });
        assert_eq!(&got[..2], ["ssh-ed25519", "ecdsa-sha2-nistp384"]);
        assert_permutation_of_defaults(&got);
    }

    #[test]
    fn a_host_ca_anchor_brings_the_certified_key_type_forward() {
        let ca = host_key(9);
        let trust = HostTrust {
            host_ca_keys: vec![ca.public_key().to_bytes().unwrap()],
            expected_principals: vec!["node1".to_string()],
            host_certificates: vec![host_cert(P384, &ca)],
            pinned_host_keys: Vec::new(),
        };
        let got = offered(trust.clone());
        assert_eq!(got[0], "ecdsa-sha2-nistp384");
        assert_permutation_of_defaults(&got);

        // Without an expected principal the host-CA path cannot verify, so its
        // certificates do not reorder anything.
        let got = offered(HostTrust {
            expected_principals: Vec::new(),
            ..trust
        });
        assert_eq!(got, defaults());
    }

    #[test]
    fn no_usable_anchor_offers_the_defaults_unchanged() {
        assert_eq!(offered(HostTrust::default()), defaults());
        assert_eq!(
            offered(HostTrust {
                pinned_host_keys: vec![b"not a key".to_vec()],
                ..HostTrust::default()
            }),
            defaults()
        );
    }

    #[test]
    fn the_order_changes_nothing_about_what_verifies() {
        let ecdsa = PublicKey::from_openssh(P256).unwrap();
        let other = PublicKey::from_openssh(P384).unwrap();
        let verifier = HostVerifier::new(HostTrust {
            pinned_host_keys: vec![ecdsa.to_bytes().unwrap()],
            ..HostTrust::default()
        });
        assert_eq!(verifier.verify(&ecdsa).unwrap(), HostVerified::Pinned);
        assert!(matches!(
            verifier.verify(&other),
            Err(HostVerifyError::Untrusted)
        ));
        assert!(matches!(
            verifier.verify(host_key(10).public_key()),
            Err(HostVerifyError::Untrusted)
        ));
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
