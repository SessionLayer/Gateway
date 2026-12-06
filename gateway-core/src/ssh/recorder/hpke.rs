//! HPKE (RFC 9180) in base mode, for the one suite SLREC2 uses: `DHKEM(P-256,
//! HKDF-SHA256)` (KEM 0x0010), `HKDF-SHA256` (KDF 0x0001) and `AES-256-GCM` (AEAD
//! 0x0002), single-shot, one message at sequence number 0.
//!
//! The sender takes its ephemeral key pair as an input rather than drawing it: the
//! SLREC2 writer derives it from the hedged randomness (`DeriveKeyPair(ikm_e)`) and
//! needs `pkE` before it can compute `info`. That is the `Encap` of RFC 9180 Section
//! 4.1 with `GenerateKeyPair()` replaced by `DeriveKeyPair`, the way the RFC's own test
//! vectors use `ikmE`. The tests below run the RFC's test-vector entry for this suite.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::{Hkdf, HkdfExtract};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroizing;

/// `Nsecret`, `Nk`, `Nn`, `Nh` and `Nsk` for this suite.
const N_SECRET: usize = 32;
const N_K: usize = 32;
const N_N: usize = 12;
const N_SK: usize = 32;

/// Length of `SerializePublicKey` for P-256: an uncompressed SEC1 point.
pub const N_ENC: usize = 65;

const KEM_SUITE_ID: &[u8] = b"KEM\x00\x10";
const HPKE_SUITE_ID: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x02";
const VERSION_LABEL: &[u8] = b"HPKE-v1";
const MODE_BASE: u8 = 0x00;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HpkeError {
    #[error("HPKE DeriveKeyPair found no valid scalar")]
    DeriveKeyPair,
    #[error("HPKE encapsulated key is not a valid P-256 point")]
    InvalidEnc,
    #[error("HPKE open failed")]
    Open,
    #[error("HPKE seal failed")]
    Seal,
}

/// The secret values of one HPKE context. Kept so the SLREC2 test vectors can publish
/// them as debugging intermediates; production code only uses `seal`/`open`.
pub struct Context {
    pub shared_secret: Zeroizing<[u8; N_SECRET]>,
    pub key: Zeroizing<[u8; N_K]>,
    pub base_nonce: [u8; N_N],
}

impl Context {
    fn aead(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key[..]).expect("HPKE key is 32 bytes")
    }

    /// `ComputeNonce(seq) = xor(base_nonce, I2OSP(seq, Nn))` (RFC 9180 Section 5.2).
    fn compute_nonce(&self, seq: u64) -> [u8; N_N] {
        let mut seq_bytes = [0u8; N_N];
        seq_bytes[N_N - 8..].copy_from_slice(&seq.to_be_bytes());
        core::array::from_fn(|i| self.base_nonce[i] ^ seq_bytes[i])
    }

    /// `Seal` of the context's one message, at sequence number 0.
    pub fn seal(&self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, HpkeError> {
        self.aead()
            .encrypt(&self.compute_nonce(0).into(), Payload { msg: pt, aad })
            .map_err(|_| HpkeError::Seal)
    }

    /// `Open` at sequence number 0.
    pub fn open(&self, aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        self.aead()
            .decrypt(&self.compute_nonce(0).into(), Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| HpkeError::Open)
    }
}

/// `LabeledExtract(salt, label, ikm)`. RFC 9180's empty salt is HKDF's absent salt,
/// `None`: RFC 5869 sets an absent salt to HashLen zero bytes, which HMAC treats exactly
/// as an empty key.
fn labeled_extract(suite_id: &[u8], salt: Option<&[u8]>, label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
    let mut ex = HkdfExtract::<Sha256>::new(salt);
    ex.input_ikm(VERSION_LABEL);
    ex.input_ikm(suite_id);
    ex.input_ikm(label);
    ex.input_ikm(ikm);
    ex.finalize().1
}

fn labeled_expand(prk: &Hkdf<Sha256>, suite_id: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) {
    let len = u16::try_from(out.len()).expect("HPKE output length fits a u16");
    prk.expand_multi_info(
        &[&len.to_be_bytes()[..], VERSION_LABEL, suite_id, label, info],
        out,
    )
    .expect("HPKE output length is within the HKDF-SHA256 limit");
}

/// `SerializePublicKey` (RFC 9180 Section 7.1.1): the uncompressed SEC1 encoding.
pub fn serialize_public_key(pk: &PublicKey) -> [u8; N_ENC] {
    let point = pk.to_sec1_point(false);
    let mut out = [0u8; N_ENC];
    out.copy_from_slice(point.as_bytes());
    out
}

/// `DeserializePublicKey` with the validation of RFC 9180 Section 7.1.4: exactly the
/// 65-byte uncompressed form, coordinates below the field prime, on the curve and not
/// the identity.
pub fn deserialize_public_key(enc: &[u8]) -> Result<PublicKey, HpkeError> {
    if enc.len() != N_ENC || enc[0] != 0x04 {
        return Err(HpkeError::InvalidEnc);
    }
    PublicKey::from_sec1_bytes(enc).map_err(|_| HpkeError::InvalidEnc)
}

/// `DeriveKeyPair` for `DHKEM(P-256, HKDF-SHA256)` (RFC 9180 Section 7.1.3).
pub fn derive_key_pair(ikm: &[u8]) -> Result<SecretKey, HpkeError> {
    let dkp_prk = labeled_extract(KEM_SUITE_ID, None, b"dkp_prk", ikm);
    for counter in 0u8..=255 {
        let mut candidate = Zeroizing::new([0u8; N_SK]);
        labeled_expand(
            &dkp_prk,
            KEM_SUITE_ID,
            b"candidate",
            &[counter],
            &mut candidate[..],
        );
        // The P-256 bitmask is 0xFF: no bits are cleared. `from_slice` rejects 0 and
        // any value not below the group order, which is the loop condition of 7.1.3.
        if let Ok(sk) = SecretKey::from_slice(&candidate[..]) {
            return Ok(sk);
        }
    }
    Err(HpkeError::DeriveKeyPair)
}

fn dh(sk: &SecretKey, pk: &PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

fn extract_and_expand(dh: &[u8], kem_context: &[&[u8]]) -> Zeroizing<[u8; N_SECRET]> {
    let eae_prk = labeled_extract(KEM_SUITE_ID, None, b"eae_prk", dh);
    let context: Vec<u8> = kem_context.concat();
    let mut shared_secret = Zeroizing::new([0u8; N_SECRET]);
    labeled_expand(
        &eae_prk,
        KEM_SUITE_ID,
        b"shared_secret",
        &context,
        &mut shared_secret[..],
    );
    shared_secret
}

fn key_schedule_base(shared_secret: Zeroizing<[u8; N_SECRET]>, info: &[u8]) -> Context {
    let mut psk_id_hash = [0u8; 32];
    psk_id_hash.copy_from_slice(&extract_prk(HPKE_SUITE_ID, b"psk_id_hash", b""));
    let mut info_hash = [0u8; 32];
    info_hash.copy_from_slice(&extract_prk(HPKE_SUITE_ID, b"info_hash", info));
    let mut ctx = [0u8; 65];
    ctx[0] = MODE_BASE;
    ctx[1..33].copy_from_slice(&psk_id_hash);
    ctx[33..].copy_from_slice(&info_hash);

    let secret = labeled_extract(HPKE_SUITE_ID, Some(&shared_secret[..]), b"secret", b"");
    let mut key = Zeroizing::new([0u8; N_K]);
    labeled_expand(&secret, HPKE_SUITE_ID, b"key", &ctx, &mut key[..]);
    let mut base_nonce = [0u8; N_N];
    labeled_expand(&secret, HPKE_SUITE_ID, b"base_nonce", &ctx, &mut base_nonce);
    Context {
        shared_secret,
        key,
        base_nonce,
    }
}

/// `LabeledExtract` returning the PRK bytes themselves (for `psk_id_hash` and
/// `info_hash`, which RFC 9180 uses as values, not as HKDF keys).
fn extract_prk(suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut ex = HkdfExtract::<Sha256>::new(None);
    ex.input_ikm(VERSION_LABEL);
    ex.input_ikm(suite_id);
    ex.input_ikm(label);
    ex.input_ikm(ikm);
    Zeroizing::new(ex.finalize().0.to_vec())
}

/// `SetupBaseS` with a caller-supplied ephemeral key pair. Returns `enc` and the
/// sender context.
pub fn setup_base_s(pk_r: &PublicKey, sk_e: &SecretKey, info: &[u8]) -> ([u8; N_ENC], Context) {
    let enc = serialize_public_key(&sk_e.public_key());
    setup_base_s_with_enc(pk_r, sk_e, &enc, info)
}

/// `SetupBaseS` where `enc` is the byte string committed to in `kem_context`. Only the
/// test-vector generator passes bytes other than `SerializePublicKey(pkE)`, to build
/// objects whose ephemeral key uses a non-canonical point encoding.
pub fn setup_base_s_with_enc(
    pk_r: &PublicKey,
    sk_e: &SecretKey,
    enc: &[u8; N_ENC],
    info: &[u8],
) -> ([u8; N_ENC], Context) {
    let dh = dh(sk_e, pk_r);
    let pk_rm = serialize_public_key(pk_r);
    let shared_secret = extract_and_expand(&dh[..], &[&enc[..], &pk_rm[..]]);
    (*enc, key_schedule_base(shared_secret, info))
}

/// `SetupBaseR`. `enc` must already have passed `deserialize_public_key`; it is taken
/// again here as bytes because `kem_context` commits to the bytes as received.
pub fn setup_base_r(enc: &[u8], sk_r: &SecretKey, info: &[u8]) -> Result<Context, HpkeError> {
    let pk_e = deserialize_public_key(enc)?;
    let dh = dh(sk_r, &pk_e);
    let pk_rm = serialize_public_key(&sk_r.public_key());
    let shared_secret = extract_and_expand(&dh[..], &[enc, &pk_rm[..]]);
    Ok(key_schedule_base(shared_secret, info))
}

/// `SealBase` (RFC 9180 Section 6.1) with a caller-supplied ephemeral key pair.
pub fn seal_base(
    pk_r: &PublicKey,
    sk_e: &SecretKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<([u8; N_ENC], Vec<u8>), HpkeError> {
    let (enc, ctx) = setup_base_s(pk_r, sk_e, info);
    Ok((enc, ctx.seal(aad, pt)?))
}

/// `OpenBase` (RFC 9180 Section 6.1).
pub fn open_base(
    enc: &[u8],
    sk_r: &SecretKey,
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    setup_base_r(enc, sk_r, info)?.open(aad, ct)
}

/// Whether `bytes` is the SEC1 encoding of a point on P-256 other than the identity.
pub fn is_valid_point(bytes: &[u8]) -> bool {
    PublicKey::from_sec1_bytes(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // The base-mode entry for suite (0x0010, 0x0001, 0x0002) of the RFC 9180 test
    // vectors (cfrg/draft-irtf-cfrg-hpke@5f503c5 test-vectors.json, SHA-256
    // 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6).
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c";
    const PK_EM: &str = "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0";
    const SK_EM: &str = "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e";
    const IKM_R: &str = "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3";
    const PK_RM: &str = "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c";
    const SK_RM: &str = "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2";
    const ENC: &str = PK_EM;
    const SHARED_SECRET: &str = "48893fecd82f7c3456af6a42d8f56325d21e08c10fa81299986aaff54cde7b49";
    const KEY: &str = "ee16802a936d5f544771131900ee6973d0551de9e852ece2ef34bf0d5f9e1d1d";
    const BASE_NONCE: &str = "9bc50980832a7b4b58c40161";
    const AAD0: &str = "436f756e742d30";
    const PT0: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const CT0: &str = "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f";

    /// The PRKs held in `Hkdf` are erased on drop: its HMAC is made of SHA-256 cores
    /// (and a block buffer), which zeroize themselves with `sha2`'s `zeroize`.
    #[test]
    fn hkdf_states_are_zeroized_on_drop() {
        fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroized_on_drop::<sha2::Sha256>();
        zeroized_on_drop::<<sha2::Sha256 as sha2::digest::block_api::CoreProxy>::Core>();
    }

    #[test]
    fn rfc9180_derive_key_pair_reproduces_both_key_pairs() {
        let sk_e = derive_key_pair(&unhex(IKM_E)).unwrap();
        assert_eq!(sk_e.to_bytes().to_vec(), unhex(SK_EM));
        assert_eq!(
            serialize_public_key(&sk_e.public_key()).to_vec(),
            unhex(PK_EM)
        );
        let sk_r = derive_key_pair(&unhex(IKM_R)).unwrap();
        assert_eq!(sk_r.to_bytes().to_vec(), unhex(SK_RM));
        assert_eq!(
            serialize_public_key(&sk_r.public_key()).to_vec(),
            unhex(PK_RM)
        );
    }

    #[test]
    fn rfc9180_sender_reproduces_enc_context_and_first_ciphertext() {
        let sk_e = derive_key_pair(&unhex(IKM_E)).unwrap();
        let pk_r = deserialize_public_key(&unhex(PK_RM)).unwrap();
        let (enc, ctx) = setup_base_s(&pk_r, &sk_e, &unhex(INFO));
        assert_eq!(enc.to_vec(), unhex(ENC));
        assert_eq!(ctx.shared_secret.to_vec(), unhex(SHARED_SECRET));
        assert_eq!(ctx.key.to_vec(), unhex(KEY));
        assert_eq!(ctx.base_nonce.to_vec(), unhex(BASE_NONCE));
        assert_eq!(ctx.seal(&unhex(AAD0), &unhex(PT0)).unwrap(), unhex(CT0));
    }

    #[test]
    fn rfc9180_recipient_reproduces_context_and_opens_first_ciphertext() {
        let sk_r = SecretKey::from_slice(&unhex(SK_RM)).unwrap();
        let ctx = setup_base_r(&unhex(ENC), &sk_r, &unhex(INFO)).unwrap();
        assert_eq!(ctx.shared_secret.to_vec(), unhex(SHARED_SECRET));
        assert_eq!(ctx.key.to_vec(), unhex(KEY));
        assert_eq!(ctx.base_nonce.to_vec(), unhex(BASE_NONCE));
        assert_eq!(
            ctx.open(&unhex(AAD0), &unhex(CT0)).unwrap().to_vec(),
            unhex(PT0)
        );
        assert_eq!(
            open_base(&unhex(ENC), &sk_r, &unhex(INFO), &unhex(AAD0), &unhex(CT0))
                .unwrap()
                .to_vec(),
            unhex(PT0)
        );
    }

    #[test]
    fn open_fails_under_a_different_info_or_aad() {
        let sk_r = SecretKey::from_slice(&unhex(SK_RM)).unwrap();
        assert_eq!(
            open_base(&unhex(ENC), &sk_r, b"other", &unhex(AAD0), &unhex(CT0)).err(),
            Some(HpkeError::Open)
        );
        assert_eq!(
            open_base(&unhex(ENC), &sk_r, &unhex(INFO), b"", &unhex(CT0)).err(),
            Some(HpkeError::Open)
        );
    }

    #[test]
    fn deserialize_rejects_other_encodings_and_off_curve_points() {
        let mut hybrid = unhex(ENC);
        hybrid[0] = 0x06 | (hybrid[64] & 1);
        assert_eq!(
            deserialize_public_key(&hybrid).err(),
            Some(HpkeError::InvalidEnc)
        );
        let mut off = unhex(ENC);
        off[1] ^= 1;
        assert_eq!(
            deserialize_public_key(&off).err(),
            Some(HpkeError::InvalidEnc)
        );
        let mut zero = vec![0x04];
        zero.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            deserialize_public_key(&zero).err(),
            Some(HpkeError::InvalidEnc)
        );
        assert_eq!(
            deserialize_public_key(&unhex(ENC)[..33]).err(),
            Some(HpkeError::InvalidEnc)
        );
    }
}
