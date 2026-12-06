//! The SLREC2 session-recording container: constants, key identifier, header, frame
//! nonce and associated data, hash chain, trailer and the RFC 8937 randomness hedge.
//! Normative source: Contracts `contracts/recording/slrec-v2.md` (cited as "spec"
//! with its section numbers below).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::hpke;

pub use super::chain::{chain_of, format_sha256, hex_lower, ChainState};

/// `"SLREC2"`: the container identifier and version (spec 3).
pub const MAGIC: &[u8; 6] = b"SLREC2";
/// HPKE base mode, `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM` (spec 5.3).
pub const ALG_HPKE_P256: u8 = 0x01;
pub const COMMON_HEADER_LEN: usize = 44;
pub const HEADER_LEN: usize = 161;
/// Header bytes `[0..INFO_END)` are committed to by the HPKE `info`.
pub const INFO_END: usize = 113;
pub const ENC_LEN: usize = 65;
pub const WRAPPED_KEY_LEN: usize = 48;
pub const FRAME_HEADER_LEN: usize = 5;
pub const TAG_LEN: usize = 16;
pub const FRAME_PT_MAX_MIN: u32 = 4096;
pub const FRAME_PT_MAX_MAX: u32 = 1 << 20;
/// Divisor and additive term of the frame-count bound (spec 7.2).
pub const MIN_AVG: u64 = 4096;
pub const FLUSH_ALLOWANCE: u64 = 65_536;
pub const TRAILER_LEN: usize = 49;
pub const FINAL_CT_LEN: usize = TRAILER_LEN + TAG_LEN;
pub const FINAL_FRAME_LEN: usize = FRAME_HEADER_LEN + FINAL_CT_LEN;
pub const MIN_OBJECT_LEN: u64 = (HEADER_LEN + FINAL_FRAME_LEN) as u64;
pub const MAX_OBJECT_LEN: u64 = 1 << 38;

pub const TYPE_DATA: u8 = 0x00;
pub const TYPE_FINAL: u8 = 0x01;
pub const STATUS_COMPLETE: u8 = 0x00;
pub const STATUS_TRUNCATED: u8 = 0x01;

const INFO_LABEL: &[u8] = b"SessionLayer/recording/SLREC2";
const HEDGE_LABEL: &[u8] = b"SessionLayer/recording/SLREC2/hedge";
const HEDGE_TAG1_LABEL: &[u8] = b"SessionLayer/recording/SLREC2/hedge-tag1";

/// The fixed DER prefix of `CANONICAL_SPKI` (spec 4.2): `id-ecPublicKey`, `secp256r1`,
/// and a BIT STRING holding the 65-byte uncompressed point.
pub const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The P-256 field prime, big-endian.
pub const P256_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Slrec2Error {
    #[error("the customer key is not a valid P-256 SubjectPublicKeyInfo")]
    CustomerKey,
    #[error("frame_pt_max is outside [4096, 1048576]")]
    FramePtMax,
    #[error("HPKE failure: {0}")]
    Hpke(#[from] hpke::HpkeError),
    #[error("HPKE returned an enc that differs from the header bytes")]
    EncMismatch,
    #[error("a recording or gateway id is 64 KiB or longer")]
    IdTooLong,
}

/// `CANONICAL_SPKI(Q)` (spec 4.2).
pub fn canonical_spki(pk: &PublicKey) -> [u8; 91] {
    let mut out = [0u8; 91];
    out[..26].copy_from_slice(&SPKI_PREFIX);
    out[26..].copy_from_slice(&hpke::serialize_public_key(pk));
    out
}

/// `kid = SHA-256(CANONICAL_SPKI(Q))` (spec 4.3), from the decoded point.
pub fn kid(pk: &PublicKey) -> [u8; 32] {
    Sha256::digest(canonical_spki(pk)).into()
}

/// Decodes a customer key delivered as a DER `SubjectPublicKeyInfo`, in any encoding
/// of the point the DER parser accepts. The decoder rejects points off the curve,
/// coordinates not below `p` and the point at infinity (spec 4.1).
pub fn decode_customer_key(spki_der: &[u8]) -> Result<PublicKey, Slrec2Error> {
    PublicKey::from_public_key_der(spki_der).map_err(|_| Slrec2Error::CustomerKey)
}

/// `nonce(index, type) = 00 00 00 || u64(index) || u8(type)` (spec 7.3): read as an
/// RFC 5116 Section 3.2 nonce, a 3-byte zero Fixed field and a 9-byte Counter of value
/// `256 * index + type`, so it is the low 12 bytes of that counter.
pub fn nonce(index: u64, frame_type: u8) -> [u8; 12] {
    let counter = (u128::from(index) << 8) | u128::from(frame_type);
    counter.to_be_bytes()[4..]
        .try_into()
        .expect("the low 12 bytes of a u128")
}

/// `aad(index, type) = u64(index) || u8(type)` (spec 7.3).
pub fn aad(index: u64, frame_type: u8) -> [u8; 9] {
    let mut a = [0u8; 9];
    a[..8].copy_from_slice(&index.to_be_bytes());
    a[8] = frame_type;
    a
}

/// `info = "SessionLayer/recording/SLREC2" || SHA-256(header[0..113))` (spec 6.3).
pub fn hpke_info(header_prefix: &[u8]) -> [u8; 61] {
    debug_assert_eq!(header_prefix.len(), INFO_END);
    let mut info = [0u8; 61];
    info[..29].copy_from_slice(INFO_LABEL);
    info[29..].copy_from_slice(&Sha256::digest(header_prefix));
    info
}

/// `header[0..113)` (spec 6.3).
pub fn header_prefix(frame_pt_max: u32, kid: &[u8; 32], enc: &[u8; ENC_LEN]) -> [u8; INFO_END] {
    let mut h = [0u8; INFO_END];
    h[..6].copy_from_slice(MAGIC);
    h[6] = ALG_HPKE_P256;
    h[7] = 0x00;
    h[8..12].copy_from_slice(&frame_pt_max.to_be_bytes());
    h[12..44].copy_from_slice(kid);
    h[44..46].copy_from_slice(&(ENC_LEN as u16).to_be_bytes());
    h[46..111].copy_from_slice(enc);
    h[111..113].copy_from_slice(&(WRAPPED_KEY_LEN as u16).to_be_bytes());
    h
}

/// The upper bound of the frame-count rule (spec 7.2):
/// `ceil(pt_len / MIN_AVG) + FLUSH_ALLOWANCE`.
pub fn frame_count_bound(pt_len: u64) -> u64 {
    pt_len.div_ceil(MIN_AVG) + FLUSH_ALLOWANCE
}

/// The 49-byte plaintext of the FINAL frame (spec 7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trailer {
    pub status: u8,
    pub pt_len: u64,
    pub chain_count: u64,
    pub chain_head: [u8; 32],
}

impl Trailer {
    pub fn encode(&self) -> [u8; TRAILER_LEN] {
        let mut t = [0u8; TRAILER_LEN];
        t[0] = self.status;
        t[1..9].copy_from_slice(&self.pt_len.to_be_bytes());
        t[9..17].copy_from_slice(&self.chain_count.to_be_bytes());
        t[17..].copy_from_slice(&self.chain_head);
        t
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; TRAILER_LEN] = bytes.try_into().ok()?;
        Some(Self {
            status: bytes[0],
            pt_len: u64::from_be_bytes(bytes[1..9].try_into().ok()?),
            chain_count: u64::from_be_bytes(bytes[9..17].try_into().ok()?),
            chain_head: bytes[17..].try_into().ok()?,
        })
    }
}

/// The writer's `hedge_secret` (spec 6.2). Held for the life of the process and used
/// for nothing else.
pub struct HedgeSecret(Zeroizing<[u8; 32]>);

impl HedgeSecret {
    /// `hedge_secret = SHA-256(Sig(sk_hedge, tag1))` with a deterministic signature.
    /// `signature` is that signature over [`hedge_tag1`]`(gateway_id)`.
    pub fn from_signature(signature: &[u8]) -> Self {
        Self(Zeroizing::new(Sha256::digest(signature).into()))
    }

    /// The weaker fallback of spec 6.2: drawn from the CSPRNG at start-up.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut s[..])?;
        Ok(Self(s))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `okm = HKDF-Expand(HKDF-Extract(salt = hedge_secret, ikm = G), tag2, 64)`, split
    /// into `data_key` and `ikm_e` (spec 6.2).
    #[allow(clippy::type_complexity)]
    pub fn derive(
        &self,
        g: &[u8; 32],
        recording_id: &str,
        counter: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), Slrec2Error> {
        let rid = recording_id.as_bytes();
        let rid_len = u16::try_from(rid.len()).map_err(|_| Slrec2Error::IdTooLong)?;
        let hk = Hkdf::<Sha256>::new(Some(&self.0[..]), g);
        let mut okm = Zeroizing::new([0u8; 64]);
        hk.expand_multi_info(
            &[
                HEDGE_LABEL,
                &rid_len.to_be_bytes(),
                rid,
                &counter.to_be_bytes(),
            ],
            &mut okm[..],
        )
        .expect("64 bytes is within the HKDF-SHA256 limit");
        let mut data_key = Zeroizing::new([0u8; 32]);
        let mut ikm_e = Zeroizing::new([0u8; 32]);
        data_key.copy_from_slice(&okm[..32]);
        ikm_e.copy_from_slice(&okm[32..]);
        Ok((data_key, ikm_e))
    }
}

/// `tag1 = "SessionLayer/recording/SLREC2/hedge-tag1" || u16(|gateway_id|) || gateway_id`.
pub fn hedge_tag1(gateway_id: &str) -> Result<Vec<u8>, Slrec2Error> {
    let id = gateway_id.as_bytes();
    let len = u16::try_from(id.len()).map_err(|_| Slrec2Error::IdTooLong)?;
    let mut t = Vec::with_capacity(HEDGE_TAG1_LABEL.len() + 2 + id.len());
    t.extend_from_slice(HEDGE_TAG1_LABEL);
    t.extend_from_slice(&len.to_be_bytes());
    t.extend_from_slice(id);
    Ok(t)
}

/// The debugging intermediates of spec 16.2, for the test vectors.
pub struct Intermediates {
    pub kid: [u8; 32],
    pub data_key: Zeroizing<[u8; 32]>,
    pub ikm_e: Zeroizing<[u8; 32]>,
    pub sk_e: Zeroizing<[u8; 32]>,
    pub enc: [u8; ENC_LEN],
    pub info: [u8; 61],
    pub shared_secret: Zeroizing<[u8; 32]>,
    pub hpke_key: Zeroizing<[u8; 32]>,
    pub hpke_base_nonce: [u8; 12],
}

/// Seals frames under one object's data key. Dropping it erases the AES key schedule
/// (`aes-gcm`'s `zeroize` feature); the writer drops it once the FINAL frame is sealed.
pub struct FrameSealer {
    cipher: Aes256Gcm,
}

impl FrameSealer {
    pub fn new(data_key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(data_key).expect("data key is 32 bytes"),
        }
    }

    /// `type || u32(ct_len) || AES-256-GCM-Encrypt(data_key, nonce, pt, aad)`.
    pub fn seal(&self, index: u64, frame_type: u8, pt: &[u8]) -> Vec<u8> {
        let ct = self
            .cipher
            .encrypt(
                &nonce(index, frame_type).into(),
                Payload {
                    msg: pt,
                    aad: &aad(index, frame_type),
                },
            )
            .expect("AES-256-GCM encryption of a frame cannot fail");
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + ct.len());
        frame.push(frame_type);
        frame.extend_from_slice(
            &u32::try_from(ct.len())
                .expect("a frame is at most 2^20 + 16 bytes")
                .to_be_bytes(),
        );
        frame.extend_from_slice(&ct);
        frame
    }

    pub fn open(&self, index: u64, frame_type: u8, ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.cipher
            .decrypt(
                &nonce(index, frame_type).into(),
                Payload {
                    msg: ct,
                    aad: &aad(index, frame_type),
                },
            )
            .ok()
            .map(Zeroizing::new)
    }
}

/// The 161-byte header of a new object, and the sealer for its frames (spec 6.2, 6.3).
pub struct OpenedObject {
    pub header: [u8; HEADER_LEN],
    pub sealer: FrameSealer,
    /// Present only when asked for: production erases `skE`, the HPKE context and its
    /// own copy of `data_key` as soon as `wrapped_key` is computed (W9).
    pub intermediates: Option<Intermediates>,
}

/// Opens a new object: derives `data_key` and the ephemeral key pair from the hedge,
/// builds the header and seals the data key to the customer key with HPKE. The
/// intermediates are returned only when `keep_intermediates` is set, for the test
/// vectors.
pub fn open_object(
    customer_key: &PublicKey,
    frame_pt_max: u32,
    hedge: &HedgeSecret,
    g: &[u8; 32],
    recording_id: &str,
    counter: u64,
    keep_intermediates: bool,
) -> Result<OpenedObject, Slrec2Error> {
    if !(FRAME_PT_MAX_MIN..=FRAME_PT_MAX_MAX).contains(&frame_pt_max) {
        return Err(Slrec2Error::FramePtMax);
    }
    let (data_key, ikm_e) = hedge.derive(g, recording_id, counter)?;
    let sk_e = hpke::derive_key_pair(&ikm_e[..])?;
    let enc = hpke::serialize_public_key(&sk_e.public_key());
    let kid = kid(customer_key);
    let prefix = header_prefix(frame_pt_max, &kid, &enc);
    let info = hpke_info(&prefix);
    let (sealed_enc, ctx) = hpke::setup_base_s(customer_key, &sk_e, &info);
    if sealed_enc != enc {
        return Err(Slrec2Error::EncMismatch);
    }
    let wrapped = ctx.seal(b"", &data_key[..])?;
    let mut header = [0u8; HEADER_LEN];
    header[..INFO_END].copy_from_slice(&prefix);
    header[INFO_END..].copy_from_slice(&wrapped);
    let sealer = FrameSealer::new(&data_key);
    let intermediates = keep_intermediates.then(|| {
        let mut sk_e_bytes = Zeroizing::new([0u8; 32]);
        sk_e_bytes.copy_from_slice(&sk_e.to_bytes());
        Intermediates {
            kid,
            data_key: data_key.clone(),
            ikm_e: ikm_e.clone(),
            sk_e: sk_e_bytes,
            enc,
            info,
            shared_secret: ctx.shared_secret.clone(),
            hpke_key: ctx.key.clone(),
            hpke_base_nonce: ctx.base_nonce,
        }
    });
    // `sk_e`, `ctx`, `ikm_e` and this copy of `data_key` are zeroized as they drop here.
    Ok(OpenedObject {
        header,
        sealer,
        intermediates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_and_aad_carry_index_and_type() {
        for idx in [0u64, 255, 256, 65_536, 1 << 32, (1 << 34) - 1] {
            let n = nonce(idx, TYPE_FINAL);
            assert_eq!(&n[..3], &[0, 0, 0]);
            assert_eq!(&n[3..11], &idx.to_be_bytes());
            assert_eq!(n[11], TYPE_FINAL);
            let a = aad(idx, TYPE_DATA);
            assert_eq!(&a[..8], &idx.to_be_bytes());
            assert_eq!(a[8], TYPE_DATA);
        }
    }

    #[test]
    fn frame_count_bound_matches_the_spec_examples() {
        assert_eq!(frame_count_bound(0), 65_536);
        assert_eq!(frame_count_bound(65_553), 65_553);
        assert_eq!(frame_count_bound(4096), 65_537);
        assert_eq!(frame_count_bound(4097), 65_538);
    }

    #[test]
    fn trailer_round_trips() {
        let t = Trailer {
            status: STATUS_TRUNCATED,
            pt_len: 0x0102_0304_0506_0708,
            chain_count: 9,
            chain_head: [7u8; 32],
        };
        assert_eq!(Trailer::decode(&t.encode()), Some(t));
        assert_eq!(Trailer::decode(&[0u8; 48]), None);
    }

    #[test]
    fn oversized_ids_are_refused_not_panicked_on() {
        let h = HedgeSecret::from_bytes([0x5a; 32]);
        let long = "x".repeat(65_536);
        assert_eq!(
            h.derive(&[0; 32], &long, 0).err(),
            Some(Slrec2Error::IdTooLong)
        );
        assert_eq!(hedge_tag1(&long).err(), Some(Slrec2Error::IdTooLong));
        assert!(h.derive(&[0; 32], &long[..65_535], 0).is_ok());
    }

    #[test]
    fn hedge_separates_counter_and_recording_id() {
        let h = HedgeSecret::from_bytes([0x5a; 32]);
        let g = [1u8; 32];
        let a = h.derive(&g, "r-1", 0).unwrap();
        let b = h.derive(&g, "r-1", 1).unwrap();
        let c = h.derive(&g, "r-2", 0).unwrap();
        assert_ne!(a.0[..], b.0[..]);
        assert_ne!(a.0[..], c.0[..]);
        assert_ne!(a.1[..], b.1[..]);
        assert_ne!(a.0[..], a.1[..]);
    }
}
