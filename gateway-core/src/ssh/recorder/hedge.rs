//! The writer's hedge key (spec 6.2, RFC 8937 Section 3): a dedicated Ed25519 key that
//! signs exactly one message, `tag1`, so that
//! `hedge_secret = SHA-256(Sig(sk_hedge, tag1))` stays secret even after a restart on
//! which the CSPRNG is predictable. It never signs anything an attacker can choose.
//! Ed25519 is deterministic, as RFC 8937 requires.

use std::io;
use std::path::Path;

use ssh_key::private::Ed25519Keypair;

use super::slrec2::{hedge_tag1, HedgeSecret};

fn sign(key: &Ed25519Keypair, msg: &[u8]) -> Result<ssh_key::Signature, io::Error> {
    // `signature` 3, the version ssh-key 0.7 and p256 0.14 share.
    use p256::ecdsa::signature::Signer;
    key.try_sign(msg)
        .map_err(|e| io::Error::other(format!("signing the hedge tag: {e}")))
}

/// `Sig(sk_hedge, tag1)` for `gateway_id`: the 64-byte Ed25519 signature.
pub fn tag1_signature(keypair: &Ed25519Keypair, gateway_id: &str) -> io::Result<Vec<u8>> {
    Ok(sign(keypair, &hedge_tag1(gateway_id))?.as_bytes().to_vec())
}

/// `hedge_secret` for `gateway_id` under `keypair`.
pub fn hedge_secret(keypair: &Ed25519Keypair, gateway_id: &str) -> io::Result<HedgeSecret> {
    Ok(HedgeSecret::from_signature(&tag1_signature(
        keypair, gateway_id,
    )?))
}

/// Loads the hedge key from `path`, creating it (mode 0600) on first start, and derives
/// the hedge secret for `gateway_id`.
pub fn load_or_create(path: &Path, gateway_id: &str) -> io::Result<HedgeSecret> {
    let keypair = match std::fs::read_to_string(path) {
        Ok(pem) => parse(path, &pem)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => create(path)?,
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("reading the recording hedge key {}: {e}", path.display()),
            ))
        }
    };
    hedge_secret(&keypair, gateway_id)
}

fn parse(path: &Path, pem: &str) -> io::Result<Ed25519Keypair> {
    let key = ssh_key::PrivateKey::from_openssh(pem).map_err(|e| {
        io::Error::other(format!(
            "parsing the recording hedge key {}: {e}",
            path.display()
        ))
    })?;
    key.key_data().ed25519().cloned().ok_or_else(|| {
        io::Error::other(format!(
            "the recording hedge key {} is not an Ed25519 key",
            path.display()
        ))
    })
}

fn create(path: &Path) -> io::Result<Ed25519Keypair> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut seed[..])
        .map_err(|e| io::Error::other(format!("the CSPRNG failed: {e}")))?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    let pem = ssh_key::PrivateKey::from(keypair.clone())
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| io::Error::other(format!("encoding the recording hedge key: {e}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(pem.as_bytes())?;
            f.sync_all()?;
            Ok(keypair)
        }
        // Another process created it first: use that one.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            parse(path, &std::fs::read_to_string(path)?)
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("creating the recording hedge key {}: {e}", path.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hedge_key_is_created_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recording-hedge.key");
        let a = load_or_create(&path, "gw-1").unwrap();
        let b = load_or_create(&path, "gw-1").unwrap();
        assert_eq!(
            a.as_bytes(),
            b.as_bytes(),
            "same key, same tag: same secret"
        );
        let c = load_or_create(&path, "gw-2").unwrap();
        assert_ne!(a.as_bytes(), c.as_bytes(), "tag1 binds the gateway id");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn hedge_secret_is_sha256_of_the_ed25519_signature_over_tag1() {
        // The `writer-hedge-tag1` construction: an Ed25519 key from a fixed seed.
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = Ed25519Keypair::from_seed(&seed);
        let tag1 = hedge_tag1("gw-test");
        let mut want = b"SessionLayer/recording/SLREC2/hedge-tag1".to_vec();
        want.extend_from_slice(&7u16.to_be_bytes());
        want.extend_from_slice(b"gw-test");
        assert_eq!(tag1, want);
        let sig = sign(&kp, &tag1).unwrap();
        use sha2::Digest;
        let expect: [u8; 32] = sha2::Sha256::digest(sig.as_bytes()).into();
        assert_eq!(hedge_secret(&kp, "gw-test").unwrap().as_bytes(), &expect);
    }
}
