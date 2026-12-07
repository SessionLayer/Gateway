//! The Gateway's own SLREC2 reader (spec 10). It runs the shared conformance vectors
//! and checks what the writer produced in tests; it is not on any serving path.

use std::collections::HashMap;
use std::fmt;

use p256::SecretKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::hpke;
use super::slrec2::{
    self, chain_of, format_sha256, hex_lower, hpke_info, FrameSealer, Trailer, ALG_HPKE_P256,
    ENC_LEN, FINAL_CT_LEN, FRAME_HEADER_LEN, FRAME_PT_MAX_MAX, FRAME_PT_MAX_MIN, HEADER_LEN,
    INFO_END, MAGIC, MAX_OBJECT_LEN, MIN_AVG, P256_P, STATUS_COMPLETE, STATUS_TRUNCATED, TAG_LEN,
    TYPE_DATA, TYPE_FINAL, WRAPPED_KEY_LEN,
};

/// Structure codes (spec 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    UnsupportedFormat,
    UnsupportedAlg,
    UnsupportedFlags,
    MalformedHeader,
    UnknownKey,
    HeaderAuthFailed,
    MalformedFrame,
    FrameAuthFailed,
    TrailingData,
    MalformedTrailer,
    TrailerMismatch,
    ChainMismatch,
    LimitExceeded,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::UnsupportedFormat => "unsupported_format",
            ErrorCode::UnsupportedAlg => "unsupported_alg",
            ErrorCode::UnsupportedFlags => "unsupported_flags",
            ErrorCode::MalformedHeader => "malformed_header",
            ErrorCode::UnknownKey => "unknown_key",
            ErrorCode::HeaderAuthFailed => "header_auth_failed",
            ErrorCode::MalformedFrame => "malformed_frame",
            ErrorCode::FrameAuthFailed => "frame_auth_failed",
            ErrorCode::TrailingData => "trailing_data",
            ErrorCode::MalformedTrailer => "malformed_trailer",
            ErrorCode::TrailerMismatch => "trailer_mismatch",
            ErrorCode::ChainMismatch => "chain_mismatch",
            ErrorCode::LimitExceeded => "limit_exceeded",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncompleteReason {
    MissingFinal,
    PartialFrame,
}

impl IncompleteReason {
    pub fn as_str(self) -> &'static str {
        match self {
            IncompleteReason::MissingFinal => "missing_final",
            IncompleteReason::PartialFrame => "partial_frame",
        }
    }
}

/// The structure verdict (spec 10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Structure {
    Complete,
    Truncated,
    Incomplete(IncompleteReason),
    Invalid {
        code: ErrorCode,
        frame_index: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchField {
    ContainerFormat,
    ByteLen,
    ContentDigest,
    Status,
    HashChainHead,
    Kid,
    RecordingId,
}

impl MismatchField {
    pub fn as_str(self) -> &'static str {
        match self {
            MismatchField::ContainerFormat => "container_format",
            MismatchField::ByteLen => "byte_len",
            MismatchField::ContentDigest => "content_digest",
            MismatchField::Status => "status",
            MismatchField::HashChainHead => "hash_chain_head",
            MismatchField::Kid => "kid",
            MismatchField::RecordingId => "recording_id",
        }
    }
}

/// The authenticity verdict (spec 10.2). Only `Anchored` is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authenticity {
    Anchored,
    Unanchored,
    NoAnchor,
    Mismatch(MismatchField),
}

/// The Control Plane record of a recording (spec 10.1), in the REST string formats.
#[derive(Debug, Clone, Default)]
pub struct CpRecord {
    pub id: String,
    pub status: String,
    pub size_bytes: Option<u64>,
    pub content_digest: String,
    pub hash_chain_head: String,
    pub kid: String,
    pub container_format: Option<String>,
}

/// Customer private keys, indexed by the `kid` of their public half (spec 10.4).
#[derive(Default)]
pub struct Keyring {
    keys: HashMap<[u8; 32], SecretKey>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: SecretKey) -> [u8; 32] {
        let kid = slrec2::kid(&key.public_key());
        self.keys.insert(kid, key);
        kid
    }
}

/// The result of reading one object.
pub struct Outcome {
    pub structure: Structure,
    pub authenticity: Authenticity,
    /// The header `kid`, once the header was long enough to carry one.
    pub kid: Option<[u8; 32]>,
    /// `P` for COMPLETE/TRUNCATED, the decrypted prefix for INCOMPLETE, and the
    /// plaintext of the frames that authenticated before an INVALID verdict.
    pub payload: Zeroizing<Vec<u8>>,
    pub data_frames: u64,
    pub chain_count: u64,
    pub chain_head: [u8; 32],
}

impl Outcome {
    pub fn authenticated(&self) -> bool {
        self.authenticity == Authenticity::Anchored
    }

    /// What a reader may present of an INCOMPLETE object (spec 10.5), for a forensic
    /// view: the plaintext of the DATA frames that authenticated, in order, up to and
    /// including the last LF. A record cut short at the end is left out, and bytes after
    /// the last whole frame are never decrypted. `None` for every other outcome,
    /// including an INCOMPLETE object that contradicts the Control Plane record. The
    /// caller labels it INCOMPLETE and, unless [`Outcome::authenticated`], not
    /// authenticated.
    pub fn incomplete_prefix(&self) -> Option<&[u8]> {
        if !matches!(self.structure, Structure::Incomplete(_))
            || matches!(self.authenticity, Authenticity::Mismatch(_))
        {
            return None;
        }
        let end = self
            .payload
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        Some(&self.payload[..end])
    }
}

struct Frames {
    payload: Zeroizing<Vec<u8>>,
    data_frames: u64,
}

fn invalid(code: ErrorCode, frame_index: Option<u64>) -> Structure {
    Structure::Invalid { code, frame_index }
}

/// `read(object, keyring, record)` of spec 10.3. The order of the checks is normative.
pub fn read(object: &[u8], keyring: &Keyring, record: Option<&CpRecord>) -> Outcome {
    // 0. Anchor, over the exact bytes held, before anything is decrypted.
    let mut authenticity = anchor(object, record);
    let mut out = Outcome {
        structure: Structure::Complete,
        authenticity,
        kid: None,
        payload: Zeroizing::new(Vec::new()),
        data_frames: 0,
        chain_count: 0,
        chain_head: [0u8; 32],
    };
    let structure = structure(object, keyring, &mut out);
    out.structure = structure;
    if matches!(structure, Structure::Incomplete(_)) {
        let (head, count) = chain_of(&out.payload);
        out.chain_head = head;
        out.chain_count = count;
    }

    // 6. Record consistency, only when the digest matched.
    if let (Authenticity::Anchored, Some(rec), Structure::Complete | Structure::Truncated) =
        (authenticity, record, structure)
    {
        let status = if structure == Structure::Complete {
            STATUS_COMPLETE
        } else {
            STATUS_TRUNCATED
        };
        authenticity = record_consistency(rec, status, &out);
    }
    out.authenticity = authenticity;
    out
}

fn anchor(object: &[u8], record: Option<&CpRecord>) -> Authenticity {
    let Some(rec) = record else {
        return Authenticity::Unanchored;
    };
    if rec.content_digest.is_empty() {
        return Authenticity::NoAnchor;
    }
    if rec
        .container_format
        .as_deref()
        .is_some_and(|f| f != "slrec2")
    {
        return Authenticity::Mismatch(MismatchField::ContainerFormat);
    }
    if rec.size_bytes != Some(object.len() as u64) {
        return Authenticity::Mismatch(MismatchField::ByteLen);
    }
    if format_sha256(&Sha256::digest(object)) != rec.content_digest {
        return Authenticity::Mismatch(MismatchField::ContentDigest);
    }
    Authenticity::Anchored
}

fn record_consistency(rec: &CpRecord, status: u8, out: &Outcome) -> Authenticity {
    let status_ok = match rec.status.as_str() {
        "finalized" => status == STATUS_COMPLETE,
        "truncated" => status == STATUS_TRUNCATED,
        "failed" => true,
        _ => false,
    };
    if !status_ok {
        return Authenticity::Mismatch(MismatchField::Status);
    }
    if !rec.hash_chain_head.is_empty() && rec.hash_chain_head != format_sha256(&out.chain_head) {
        return Authenticity::Mismatch(MismatchField::HashChainHead);
    }
    if !rec.kid.is_empty() && out.kid.map(|k| hex_lower(&k)).as_deref() != Some(rec.kid.as_str()) {
        return Authenticity::Mismatch(MismatchField::Kid);
    }
    if let Some(end) = out.payload.iter().position(|&b| b == b'\n') {
        let want: Vec<u16> = rec.id.encode_utf16().collect();
        if header_recording_id(&out.payload[..end]).as_ref() != Some(&want) {
            return Authenticity::Mismatch(MismatchField::RecordingId);
        }
    }
    Authenticity::Anchored
}

/// `sessionlayer.recording_id` of the header record (its bytes before the LF), as
/// UTF-16 code units after unescaping, or `None` when the record does not carry one.
///
/// The record must be one JSON text [RFC 8259] in UTF-8 (spec 12.1 R1): a byte-order
/// mark, bytes that are not UTF-8, `NaN`/`Infinity`, or anything else outside the RFC
/// 8259 grammar means there is no JSON object and so no recording ID. Numbers are
/// checked against the grammar only, so an out-of-range value such as `1e400` is
/// accepted (RFC 8259 Section 9: a parser MUST accept every text the grammar does). A
/// member name that repeats in any object, compared after unescaping as RFC 7493
/// Section 2.3 means it, also yields `None` (R3). The parser keeps an explicit stack,
/// so nesting depth costs memory, never the call stack.
pub fn header_recording_id(header_record: &[u8]) -> Option<Vec<u16>> {
    let text = std::str::from_utf8(header_record).ok()?;
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Container> = Vec::new();
    let mut state = Expect::Value;
    let mut recording_id = None;
    loop {
        while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            i += 1;
        }
        match state {
            Expect::Value => {
                match *b.get(i)? {
                    b'{' => {
                        i += 1;
                        stack.push(Container::object());
                        state = Expect::KeyOrEnd;
                        continue;
                    }
                    b'[' => {
                        i += 1;
                        stack.push(Container::array());
                        state = Expect::ValueOrEnd;
                        continue;
                    }
                    b'"' => {
                        let value = json_string(text, &mut i)?;
                        let is_id = matches!(
                            stack.as_slice(),
                            [top, sl] if top.object && top.key == utf16("sessionlayer")
                                && sl.object && sl.key == utf16("recording_id")
                        );
                        if is_id {
                            recording_id = Some(value);
                        }
                    }
                    b't' => literal(b, &mut i, b"true")?,
                    b'f' => literal(b, &mut i, b"false")?,
                    b'n' => literal(b, &mut i, b"null")?,
                    b'-' | b'0'..=b'9' => json_number(b, &mut i)?,
                    _ => return None,
                }
                state = Expect::AfterValue;
            }
            Expect::KeyOrEnd if b.get(i) == Some(&b'}') => {
                i += 1;
                stack.pop();
                state = Expect::AfterValue;
            }
            Expect::KeyOrEnd | Expect::Key => {
                if b.get(i) != Some(&b'"') {
                    return None;
                }
                let name = json_string(text, &mut i)?;
                let top = stack.last_mut()?;
                if !top.names.insert(name.clone()) {
                    return None;
                }
                top.key = name;
                while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                    i += 1;
                }
                if b.get(i) != Some(&b':') {
                    return None;
                }
                i += 1;
                state = Expect::Value;
            }
            Expect::ValueOrEnd if b.get(i) == Some(&b']') => {
                i += 1;
                stack.pop();
                state = Expect::AfterValue;
            }
            Expect::ValueOrEnd => state = Expect::Value,
            Expect::AfterValue => {
                let Some(top) = stack.last() else {
                    return (i == b.len()).then_some(recording_id?);
                };
                match (top.object, b.get(i)) {
                    (true, Some(b',')) => state = Expect::Key,
                    (false, Some(b',')) => state = Expect::Value,
                    (true, Some(b'}')) | (false, Some(b']')) => {
                        stack.pop();
                    }
                    _ => return None,
                }
                i += 1;
            }
        }
    }
}

enum Expect {
    Value,
    ValueOrEnd,
    Key,
    KeyOrEnd,
    AfterValue,
}

struct Container {
    object: bool,
    names: std::collections::HashSet<Vec<u16>>,
    key: Vec<u16>,
}

impl Container {
    fn object() -> Self {
        Self {
            object: true,
            names: Default::default(),
            key: Vec::new(),
        }
    }

    fn array() -> Self {
        Self {
            object: false,
            ..Self::object()
        }
    }
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn literal(b: &[u8], i: &mut usize, word: &[u8]) -> Option<()> {
    if b.get(*i..*i + word.len())? != word {
        return None;
    }
    *i += word.len();
    Some(())
}

/// `number = [ minus ] int [ frac ] [ exp ]` (RFC 8259 Section 6), grammar only.
fn json_number(b: &[u8], i: &mut usize) -> Option<()> {
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    match b.get(*i)? {
        b'0' => *i += 1,
        b'1'..=b'9' => {
            digits(i);
        }
        _ => return None,
    }
    if b.get(*i) == Some(&b'.') {
        *i += 1;
        if !digits(i) {
            return None;
        }
    }
    if matches!(b.get(*i), Some(b'e' | b'E')) {
        *i += 1;
        if matches!(b.get(*i), Some(b'+' | b'-')) {
            *i += 1;
        }
        if !digits(i) {
            return None;
        }
    }
    Some(())
}

/// A JSON string (RFC 8259 Section 7) starting at `text[*i] == '"'`, unescaped into
/// UTF-16 code units, so `"a"` and `"\u0061"` are the same name and an escaped lone
/// surrogate is kept as it is.
fn json_string(text: &str, i: &mut usize) -> Option<Vec<u16>> {
    let b = text.as_bytes();
    *i += 1;
    let mut out = Vec::new();
    loop {
        let c = *b.get(*i)?;
        match c {
            b'"' => {
                *i += 1;
                return Some(out);
            }
            b'\\' => {
                let e = *b.get(*i + 1)?;
                *i += 2;
                let unit = match e {
                    b'"' => 0x22,
                    b'\\' => 0x5C,
                    b'/' => 0x2F,
                    b'b' => 0x08,
                    b'f' => 0x0C,
                    b'n' => 0x0A,
                    b'r' => 0x0D,
                    b't' => 0x09,
                    b'u' => {
                        let hex = text.get(*i..*i + 4)?;
                        if !hex.bytes().all(|h| h.is_ascii_hexdigit()) {
                            return None;
                        }
                        *i += 4;
                        u16::from_str_radix(hex, 16).ok()?
                    }
                    _ => return None,
                };
                out.push(unit);
            }
            0x00..=0x1F => return None,
            _ => {
                let ch = text.get(*i..)?.chars().next()?;
                let mut buf = [0u16; 2];
                out.extend_from_slice(ch.encode_utf16(&mut buf));
                *i += ch.len_utf8();
            }
        }
    }
}

fn structure(object: &[u8], keyring: &Keyring, out: &mut Outcome) -> Structure {
    // 1. Size and magic.
    if object.len() as u64 > MAX_OBJECT_LEN {
        return invalid(ErrorCode::LimitExceeded, None);
    }
    if object.len() < MAGIC.len() || &object[..MAGIC.len()] != MAGIC {
        return invalid(ErrorCode::UnsupportedFormat, None);
    }
    // 2. Common header.
    if object.len() < 8 {
        return invalid(ErrorCode::MalformedHeader, None);
    }
    if object[6] != ALG_HPKE_P256 {
        return invalid(ErrorCode::UnsupportedAlg, None);
    }
    if object[7] != 0x00 {
        return invalid(ErrorCode::UnsupportedFlags, None);
    }
    if object.len() < HEADER_LEN {
        return invalid(ErrorCode::MalformedHeader, None);
    }
    let fpm = u32::from_be_bytes(object[8..12].try_into().expect("4 bytes"));
    if !(FRAME_PT_MAX_MIN..=FRAME_PT_MAX_MAX).contains(&fpm) {
        return invalid(ErrorCode::MalformedHeader, None);
    }
    let kid: [u8; 32] = object[12..44].try_into().expect("32 bytes");
    out.kid = Some(kid);

    // 3. Key block.
    let enc_len = u16::from_be_bytes([object[44], object[45]]) as usize;
    let wrap_len = u16::from_be_bytes([object[111], object[112]]) as usize;
    if enc_len != ENC_LEN || wrap_len != WRAPPED_KEY_LEN {
        return invalid(ErrorCode::MalformedHeader, None);
    }
    let enc = &object[46..111];
    if enc[0] != 0x04
        || enc[1..33] >= P256_P[..]
        || enc[33..65] >= P256_P[..]
        || !hpke::is_valid_point(enc)
    {
        return invalid(ErrorCode::MalformedHeader, None);
    }

    // 4. Key selection and open. No key is tried but the one `kid` names.
    let Some(sk_r) = keyring.keys.get(&kid) else {
        return invalid(ErrorCode::UnknownKey, None);
    };
    let info = hpke_info(&object[..INFO_END]);
    let data_key = match hpke::open_base(enc, sk_r, &info, b"", &object[INFO_END..HEADER_LEN]) {
        Ok(k) if k.len() == 32 => k,
        _ => return invalid(ErrorCode::HeaderAuthFailed, None),
    };
    let sealer = FrameSealer::new(data_key[..].try_into().expect("32 bytes"));
    drop(data_key);

    // 5. Frames.
    let mut frames = Frames {
        payload: Zeroizing::new(Vec::new()),
        data_frames: 0,
    };
    let s = frames_loop(object, fpm, &sealer, &mut frames, out);
    out.payload = frames.payload;
    out.data_frames = frames.data_frames;
    s
}

fn frames_loop(
    object: &[u8],
    fpm: u32,
    sealer: &FrameSealer,
    f: &mut Frames,
    out: &mut Outcome,
) -> Structure {
    let len = object.len() as u64;
    let mut pos = HEADER_LEN as u64;
    let mut i: u64 = 0;
    loop {
        if pos == len {
            return Structure::Incomplete(IncompleteReason::MissingFinal);
        }
        if len - pos < FRAME_HEADER_LEN as u64 {
            return Structure::Incomplete(IncompleteReason::PartialFrame);
        }
        let p = pos as usize;
        let t = object[p];
        let l = u32::from_be_bytes(object[p + 1..p + 5].try_into().expect("4 bytes")) as u64;
        match t {
            TYPE_DATA => {
                if l < (TAG_LEN + 1) as u64 || l > u64::from(fpm) + TAG_LEN as u64 {
                    return invalid(ErrorCode::MalformedFrame, Some(i));
                }
                let pt_len = f.payload.len() as u64 + l - TAG_LEN as u64;
                if i + 1 > pt_len.div_ceil(MIN_AVG) + slrec2::FLUSH_ALLOWANCE {
                    return invalid(ErrorCode::MalformedFrame, Some(i));
                }
            }
            TYPE_FINAL => {
                if l != FINAL_CT_LEN as u64 {
                    return invalid(ErrorCode::MalformedFrame, Some(i));
                }
            }
            _ => return invalid(ErrorCode::MalformedFrame, Some(i)),
        }
        if len - pos - (FRAME_HEADER_LEN as u64) < l {
            return Structure::Incomplete(IncompleteReason::PartialFrame);
        }
        let ct = &object[p + FRAME_HEADER_LEN..p + FRAME_HEADER_LEN + l as usize];
        let Some(pt) = sealer.open(i, t, ct) else {
            return invalid(ErrorCode::FrameAuthFailed, Some(i));
        };
        pos += FRAME_HEADER_LEN as u64 + l;
        if t == TYPE_DATA {
            f.payload.extend_from_slice(&pt);
            f.data_frames += 1;
            i += 1;
            continue;
        }

        // The FINAL frame at index i.
        if pos != len {
            return invalid(ErrorCode::TrailingData, Some(i));
        }
        let trailer = Trailer::decode(&pt).expect("a FINAL plaintext is 49 bytes");
        if trailer.status != STATUS_COMPLETE && trailer.status != STATUS_TRUNCATED {
            return invalid(ErrorCode::MalformedTrailer, None);
        }
        if trailer.pt_len != f.payload.len() as u64 {
            return invalid(ErrorCode::TrailerMismatch, None);
        }
        if trailer.status == STATUS_COMPLETE && f.payload.last().is_some_and(|&b| b != b'\n') {
            return invalid(ErrorCode::TrailerMismatch, None);
        }
        let (head, count) = chain_of(&f.payload);
        if count != trailer.chain_count || head != trailer.chain_head {
            return invalid(ErrorCode::ChainMismatch, None);
        }
        out.chain_head = head;
        out.chain_count = count;
        return if trailer.status == STATUS_COMPLETE {
            Structure::Complete
        } else {
            Structure::Truncated
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(header: &[u8]) -> Option<String> {
        header_recording_id(header).map(|u| String::from_utf16_lossy(&u))
    }

    #[test]
    fn recording_id_is_read_strictly() {
        let ok = br#"{"version":2,"sessionlayer":{"recording_id":"r1","session_id":"s"}}"#;
        assert_eq!(rid(ok).as_deref(), Some("r1"));
        let spaced = b" \t{ \"sessionlayer\" : { \"recording_id\" : \"r1\" } } \r";
        assert_eq!(rid(spaced).as_deref(), Some("r1"));
        let escaped = br#"{"sessionlayer":{"recording\u005fid":"\u0072\u0031"}}"#;
        assert_eq!(
            rid(escaped).as_deref(),
            Some("r1"),
            "compared after unescaping"
        );
        let dup = br#"{"version":2,"sessionlayer":{"recording_id":"x","recording_id":"r1"}}"#;
        assert_eq!(rid(dup), None);
        let dup_escaped = br#"{"sessionlayer":{"recording_id":"x","recording\u005fid":"r1"}}"#;
        assert_eq!(
            rid(dup_escaped),
            None,
            "names are compared after unescaping"
        );
        let dup_outer = br#"{"version":2,"version":2,"sessionlayer":{"recording_id":"r1"}}"#;
        assert_eq!(rid(dup_outer), None);
        let dup_deep = br#"{"a":[{"k":1,"k":2}],"sessionlayer":{"recording_id":"r1"}}"#;
        assert_eq!(
            rid(dup_deep),
            None,
            "no object in the record may repeat a name"
        );
        assert_eq!(rid(br#"{"version":2}"#), None);
        assert_eq!(rid(br#"{"sessionlayer":{"recording_id":7}}"#), None);
        assert_eq!(rid(br#"{"sessionlayer":[{"recording_id":"r1"}]}"#), None);
        assert_eq!(rid(br#"{"x":{"recording_id":"r1"}}"#), None);
        assert_eq!(rid(b"not json"), None);
        assert_eq!(rid(b""), None);
    }

    #[test]
    fn a_header_record_outside_rfc8259_has_no_recording_id() {
        let good = r#"{"width":80,"sessionlayer":{"recording_id":"r1"}}"#;
        assert_eq!(rid(good.as_bytes()).as_deref(), Some("r1"));
        let bom = [&[0xEF, 0xBB, 0xBF][..], good.as_bytes()].concat();
        assert_eq!(rid(&bom), None, "a byte-order mark");
        for bad in [
            "NaN",
            "Infinity",
            "-Infinity",
            "+1",
            "01",
            "1.",
            ".5",
            "1e",
            "0x10",
        ] {
            let t = good.replace("80", bad);
            assert_eq!(rid(t.as_bytes()), None, "{bad}");
        }
        let not_utf8 = good.replace("80", "\"\u{0}\"").replace('\u{0}', "x");
        let mut bytes = not_utf8.into_bytes();
        let at = bytes.iter().position(|&c| c == b'x').unwrap();
        bytes[at] = 0xFF;
        assert_eq!(rid(&bytes), None, "bytes that are not UTF-8");
        let utf16: Vec<u8> = good.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(rid(&utf16), None, "UTF-16");
        assert_eq!(
            rid(good.replace("80", "\"a\tb\"").as_bytes()),
            None,
            "a raw control character"
        );
        assert_eq!(rid(format!("{good} x").as_bytes()), None, "trailing text");
        assert_eq!(rid(format!("{good}{good}").as_bytes()), None, "two texts");
    }

    #[test]
    fn grammar_valid_oddities_are_accepted() {
        for ok in [
            "1e400",
            "-0",
            "0.5E+3",
            "-1e-400",
            "123456789012345678901234567890",
        ] {
            let t = format!(r#"{{"width":{ok},"sessionlayer":{{"recording_id":"r1"}}}}"#);
            assert_eq!(rid(t.as_bytes()).as_deref(), Some("r1"), "{ok}");
        }
        let lone = r#"{"sessionlayer":{"session_id":"\ud800","recording_id":"r1"}}"#;
        assert_eq!(
            rid(lone.as_bytes()).as_deref(),
            Some("r1"),
            "an escaped lone surrogate"
        );
        let na = r#"{"sessionlayer":{"recording_id":"<n/a>"}}"#;
        assert_eq!(
            rid(na.as_bytes()).as_deref(),
            Some("<n/a>"),
            "no sentinel values"
        );
    }

    #[test]
    fn deep_nesting_costs_no_call_stack() {
        let depth = 100_000;
        let t = format!(
            r#"{{"a":{}{},"sessionlayer":{{"recording_id":"r1"}}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert_eq!(rid(t.as_bytes()).as_deref(), Some("r1"));
    }
}
