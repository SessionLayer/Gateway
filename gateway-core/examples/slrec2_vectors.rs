//! Generates the SLREC2 conformance vectors of Contracts
//! `contracts/recording/slrec-v2.md` Section 16 with the Gateway's own writer, applies
//! the mutations and key-holder re-encryptions, runs the Gateway reader over every
//! vector, and writes `slrec2-vectors.json` plus `objects/<name>.slrec` to the given
//! directory. Everything is derived from fixed seeds, so a rerun reproduces the files
//! byte for byte.
//!
//! Usage: cargo run -p gateway-core --example slrec2_vectors -- <out-dir>

#[path = "../tests/slrec2_common/mod.rs"]
mod slrec2_common;

use std::collections::BTreeMap;
use std::path::Path;

use aes::cipher::BlockCipherEncrypt;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use gateway_core::ssh::recorder::hedge;
use gateway_core::ssh::recorder::hpke;
use gateway_core::ssh::recorder::slrec2::{
    self, aad, canonical_spki, chain_of, header_prefix, hpke_info, nonce, FrameSealer, Trailer,
    FINAL_FRAME_LEN, HEADER_LEN, MIN_OBJECT_LEN, P256_P, STATUS_COMPLETE, STATUS_TRUNCATED,
    TYPE_DATA, TYPE_FINAL,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use slrec2_common::{b64, hex, parse_keys, read_vector, record_for, replay, unhex, KeyEntry};

const RID: &str = "6f1c3a52-9b0e-4d7a-8c11-2f4e5d6a7b8c";
const RID2: &str = "6f1c3a52-9b0e-4d7a-8c11-2f4e5d6a7b8d";
const SID: &str = "0d9e8f7a-6b5c-4d3e-8f21-0a1b2c3d4e5f";
const HEDGE: [u8; 32] = [0x5a; 32];
const INLINE_MAX: usize = 64 * 1024;

fn rng() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("SessionLayer/recording/SLREC2/vectors/{label}")).into()
}

// ---------------------------------------------------------------- payload records

fn header_record(rid: &str) -> Vec<u8> {
    let mut s = serde_json::to_string(&json!({
        "version": 2, "width": 80, "height": 24, "timestamp": 1_700_000_000u64,
        "sessionlayer": {"recording_id": rid, "session_id": SID}
    }))
    .unwrap();
    s.push('\n');
    s.into_bytes()
}

fn event(t: f64, code: &str, data: &str) -> Vec<u8> {
    let mut s = serde_json::to_string(&(t, code, data)).unwrap();
    s.push('\n');
    s.into_bytes()
}

fn marker(t: f64, v: Value) -> Vec<u8> {
    event(t, "m", &serde_json::to_string(&v).unwrap())
}

/// `complete-basic`'s records: a header, `o`/`i`/`r` events and every marker type,
/// then a long output whose multi-byte characters straddle the 4096-byte frame
/// boundaries; one of them is placed exactly across the first.
fn basic_records(rid: &str) -> Vec<Vec<u8>> {
    let mut recs = vec![
        header_record(rid),
        event(0.5, "i", "ls\r"),
        event(0.6, "o", "fichier-\u{e9}.txt\r\n"),
        event(0.7, "r", "132x43"),
        marker(
            1.0,
            json!({"type": "file-transfer", "operation": "write", "path": "/tmp/x",
            "direction": "upload", "size": 3, "sha256": slrec2::format_sha256(&Sha256::digest(b"abc"))}),
        ),
        marker(
            1.1,
            json!({"type": "port_forward.opened", "direction": "local",
            "capability": "port_forward_local", "target": "db:5432"}),
        ),
        marker(
            2.1,
            json!({"type": "port_forward.closed", "direction": "local",
            "capability": "port_forward_local", "target": "db:5432", "bytes_in": 1, "bytes_out": 2,
            "duration_secs": 1.0}),
        ),
        marker(
            2.2,
            json!({"type": "x11_forward.opened", "direction": "x11", "capability": "x11",
            "target": "x11 (from 127.0.0.1:6010)"}),
        ),
        marker(
            2.3,
            json!({"type": "x11_forward.closed", "direction": "x11", "capability": "x11",
            "target": "x11 (from 127.0.0.1:6010)", "bytes_in": 0, "bytes_out": 0,
            "duration_secs": 0.5}),
        ),
    ];
    let before: usize = recs.iter().map(Vec::len).sum();
    let body = "\u{3a9}mega ".repeat(1700);
    for pad in 0..7 {
        let long = event(3.0, "o", &format!("{}{body}", "x".repeat(pad)));
        let at = 4096 - before;
        if at < long.len() && (long[at] & 0xC0) == 0x80 {
            recs.push(long);
            return recs;
        }
    }
    unreachable!("a pad of 0..7 puts a multi-byte character across offset 4096")
}

// ---------------------------------------------------------------- keys

struct Keys {
    a: p256::SecretKey,
    b: p256::SecretKey,
    rfc: p256::SecretKey,
    entries: BTreeMap<String, KeyEntry>,
    json: Value,
}

fn key_json(sk: Option<&p256::SecretKey>, spki: &[u8], kid: &[u8; 32]) -> Value {
    let mut m = serde_json::Map::new();
    if let Some(sk) = sk {
        m.insert(
            "private_pkcs8_der_hex".into(),
            hex(sk.to_pkcs8_der().unwrap().as_bytes()).into(),
        );
    }
    m.insert("public_spki_der_hex".into(), hex(spki).into());
    m.insert("kid_hex".into(), hex(kid).into());
    Value::Object(m)
}

fn keys() -> Keys {
    let a = hpke::derive_key_pair(&seed("key-A")).unwrap();
    let b = hpke::derive_key_pair(&seed("key-B")).unwrap();
    // The `skRm` of the RFC 9180 test-vector entry for this suite.
    let rfc = p256::SecretKey::from_slice(&unhex(
        "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
    ))
    .unwrap();
    let kid_a = slrec2::kid(&a.public_key());
    let mut compressed = unhex("3039301306072a8648ce3d020106082a8648ce3d030107032200");
    compressed.extend_from_slice(a.public_key().to_sec1_point(true).as_bytes());
    let json = json!({
        "A": key_json(Some(&a), &canonical_spki(&a.public_key()), &kid_a),
        "B": key_json(Some(&b), &canonical_spki(&b.public_key()), &slrec2::kid(&b.public_key())),
        "A-compressed": key_json(None, &compressed, &kid_a),
        "hpke-rfc": key_json(Some(&rfc), &canonical_spki(&rfc.public_key()), &slrec2::kid(&rfc.public_key())),
    });
    let entries = parse_keys(&json!({ "keys": json }));
    Keys {
        a,
        b,
        rfc,
        entries,
        json,
    }
}

// ---------------------------------------------------------------- writer runs

#[derive(Clone)]
struct Inputs {
    recipient: &'static str,
    rid: String,
    counter: u64,
    rng: [u8; 32],
    fpm: u32,
    budget: u64,
    records: Vec<Vec<u8>>,
    flush_after: Vec<u64>,
    fail_after: Option<u64>,
    sink_failures: Vec<(usize, &'static str, usize)>,
}

impl Inputs {
    fn basic() -> Self {
        Self {
            recipient: "A",
            rid: RID.into(),
            counter: 0,
            rng: rng(),
            fpm: 4096,
            budget: 1 << 20,
            records: basic_records(RID),
            flush_after: Vec::new(),
            fail_after: None,
            sink_failures: Vec::new(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "recipient": self.recipient,
            "recording_id": self.rid,
            "counter": self.counter,
            "hedge_secret_hex": hex(&HEDGE),
            "rng_hex": hex(&self.rng),
            "frame_pt_max": self.fpm,
            "budget": self.budget,
            "records_b64": self.records.iter().map(|r| b64(r)).collect::<Vec<_>>(),
            "flush_after_records": self.flush_after,
            "capture_failure_after_record": self.fail_after,
            "sink_failures": self.sink_failures.iter()
                .map(|(k, m, c)| json!({"append": k, "mode": m, "count": c}))
                .collect::<Vec<_>>(),
        })
    }
}

struct Built {
    object: Vec<u8>,
    record: Value,
    inputs: Value,
    intermediates: Value,
    data_key: [u8; 32],
    sk_e: [u8; 32],
}

fn build(k: &Keys, i: &Inputs) -> Built {
    let inputs = i.json();
    let r = replay(&inputs, &k.entries);
    let object = r.object.clone().expect("the writer produced an object");
    let kid = k.entries[i.recipient].kid;
    let record = record_for(&object, &r, &i.rid, &kid);
    let mut inter = r.intermediates.clone().expect("intermediates");
    let n = data_frames(&object);
    let m = inter.as_object_mut().unwrap();
    m.insert(
        "first_data_nonce_hex".into(),
        hex(&nonce(0, TYPE_DATA)).into(),
    );
    m.insert("final_nonce_hex".into(), hex(&nonce(n, TYPE_FINAL)).into());
    m.insert("final_aad_hex".into(), hex(&aad(n, TYPE_FINAL)).into());
    let data_key = unhex(inter["data_key_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let sk_e = unhex(inter["sk_e_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    Built {
        object,
        record,
        inputs,
        intermediates: inter,
        data_key,
        sk_e,
    }
}

// ---------------------------------------------------------------- object surgery

/// `(offset, type, ct_len)` of every frame.
fn frames(o: &[u8]) -> Vec<(usize, u8, usize)> {
    let mut out = Vec::new();
    let mut pos = HEADER_LEN;
    while pos + 5 <= o.len() {
        let l = u32::from_be_bytes(o[pos + 1..pos + 5].try_into().unwrap()) as usize;
        out.push((pos, o[pos], l));
        pos += 5 + l;
    }
    out
}

fn data_frames(o: &[u8]) -> u64 {
    frames(o).iter().filter(|f| f.1 == TYPE_DATA).count() as u64
}

fn set(o: &[u8], at: usize, v: u8) -> Vec<u8> {
    let mut b = o.to_vec();
    b[at] = v;
    b
}

fn flip(o: &[u8], at: usize) -> Vec<u8> {
    set(o, at, o[at] ^ 1)
}

fn splice(o: &[u8], at: usize, len: usize, with: &[u8]) -> Vec<u8> {
    [&o[..at], with, &o[at + len..]].concat()
}

fn open_frame(key: &[u8; 32], idx: u64, typ: u8, ct: &[u8]) -> Vec<u8> {
    FrameSealer::new(key)
        .open(idx, typ, ct)
        .expect("frame opens")
        .to_vec()
}

/// Replaces frame `idx` with `typ`/`pt` sealed under `key`, the way a key holder could.
fn reseal(o: &[u8], idx: usize, typ: u8, pt: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let (pos, _, l) = frames(o)[idx];
    splice(
        o,
        pos,
        5 + l,
        &FrameSealer::new(key).seal(idx as u64, typ, pt),
    )
}

fn final_trailer(o: &[u8], key: &[u8; 32]) -> Trailer {
    let f = frames(o);
    let (pos, _, l) = *f.last().unwrap();
    Trailer::decode(&open_frame(
        key,
        (f.len() - 1) as u64,
        TYPE_FINAL,
        &o[pos + 5..pos + 5 + l],
    ))
    .unwrap()
}

/// Frames of 1..n bytes sealed by hand after a writer's header (spec 16.5
/// `frame-count-*`); the last byte of the payload is LF.
fn manual(base: &Built, sizes: &[usize]) -> Vec<u8> {
    let sealer = FrameSealer::new(&base.data_key);
    let mut o = base.object[..HEADER_LEN].to_vec();
    let mut p = Vec::new();
    for (i, &sz) in sizes.iter().enumerate() {
        let mut pt = vec![b'x'; sz];
        if i == sizes.len() - 1 {
            *pt.last_mut().unwrap() = b'\n';
        }
        o.extend_from_slice(&sealer.seal(i as u64, TYPE_DATA, &pt));
        p.extend_from_slice(&pt);
    }
    let (head, count) = chain_of(&p);
    let t = Trailer {
        status: STATUS_COMPLETE,
        pt_len: p.len() as u64,
        chain_count: count,
        chain_head: head,
    };
    o.extend_from_slice(&sealer.seal(sizes.len() as u64, TYPE_FINAL, &t.encode()));
    o
}

// ---------------------------------------------------------------- GCM over two keys

const R: u128 = 0xE1 << 120;

fn gmul(x: u128, y: u128) -> u128 {
    let (mut z, mut v) = (0u128, y);
    for i in (0..128).rev() {
        if (x >> i) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ R } else { v >> 1 };
    }
    z
}

fn gpow(mut x: u128, mut e: u128) -> u128 {
    let mut r = 1u128 << 127;
    while e > 0 {
        if e & 1 == 1 {
            r = gmul(r, x);
        }
        x = gmul(x, x);
        e >>= 1;
    }
    r
}

fn ginv(x: u128) -> u128 {
    gpow(x, u128::MAX - 1)
}

fn ecb(key: &[u8], block: [u8; 16]) -> [u8; 16] {
    let c = aes::Aes256::new_from_slice(key).unwrap();
    let mut b = block.into();
    c.encrypt_block(&mut b);
    b.into()
}

fn blocks(b: &[u8]) -> Vec<[u8; 16]> {
    b.chunks(16)
        .map(|c| {
            let mut x = [0u8; 16];
            x[..c.len()].copy_from_slice(c);
            x
        })
        .collect()
}

fn ghash(h: u128, a: &[u8], c: &[u8]) -> u128 {
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((a.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((c.len() as u64) * 8).to_be_bytes());
    let mut y = 0u128;
    for x in blocks(a).into_iter().chain(blocks(c)).chain([lens]) {
        y = gmul(y ^ u128::from_be_bytes(x), h);
    }
    y
}

fn j0(n: &[u8; 12]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(n);
    b[15] = 1;
    b
}

/// A ciphertext (block `free` chosen) and tag that authenticate under both
/// `(k1, n1)` and `(k2, n2)` with associated data `a`.
fn collide(
    k1: &[u8],
    n1: &[u8; 12],
    k2: &[u8],
    n2: &[u8; 12],
    a: &[u8],
    c: &[u8],
    free: usize,
) -> Vec<u8> {
    let (h1, h2) = (
        u128::from_be_bytes(ecb(k1, [0; 16])),
        u128::from_be_bytes(ecb(k2, [0; 16])),
    );
    let (s1, s2) = (
        u128::from_be_bytes(ecb(k1, j0(n1))),
        u128::from_be_bytes(ecb(k2, j0(n2))),
    );
    let mut c0 = c.to_vec();
    c0[16 * free..16 * free + 16].fill(0);
    let (g1, g2) = (ghash(h1, a, &c0), ghash(h2, a, &c0));
    let e = (blocks(a).len() + blocks(&c0).len() + 1 - (blocks(a).len() + free)) as u128;
    let x = gmul(g1 ^ g2 ^ s1 ^ s2, ginv(gpow(h1, e) ^ gpow(h2, e)));
    c0[16 * free..16 * free + 16].copy_from_slice(&x.to_be_bytes());
    let t1 = ghash(h1, a, &c0) ^ s1;
    assert_eq!(t1, ghash(h2, a, &c0) ^ s2, "the tags collide");
    [c0, t1.to_be_bytes().to_vec()].concat()
}

fn keystream(key: &[u8], n: &[u8; 12], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ctr = 2u32;
    while out.len() < len {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(n);
        b[12..].copy_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(&ecb(key, b));
        ctr += 1;
    }
    out.truncate(len);
    out
}

fn gcm_open(key: &[u8], n: &[u8; 12], aad: &[u8], ct: &[u8]) -> Vec<u8> {
    Aes256Gcm::new_from_slice(key)
        .unwrap()
        .decrypt(&(*n).into(), Payload { msg: ct, aad })
        .expect("opens")
}

/// `kid-dual-wrap` (spec 16.5): from `pkA` and `pkB` only, a header labelled with A's
/// kid whose `wrapped_key` opens under A's HPKE context and under the one a B-holder
/// ignoring `kid` would derive, to different data keys; DATA frame 0 decrypts under
/// both; the FINAL frame is valid under A's data key.
fn dual_wrap(k: &Keys) -> Vec<u8> {
    let e = hpke::derive_key_pair(&seed("dual-wrap-ephemeral")).unwrap();
    let enc = hpke::serialize_public_key(&e.public_key());
    let pre = header_prefix(4096, &slrec2::kid(&k.a.public_key()), &enc);
    let info = hpke_info(&pre);
    let (_, ca) = hpke::setup_base_s(&k.a.public_key(), &e, &info);
    let (_, cb) = hpke::setup_base_s(&k.b.public_key(), &e, &info);
    let c: Vec<u8> = (0u8..32).collect();
    let wrapped = collide(
        &ca.key[..],
        &ca.base_nonce,
        &cb.key[..],
        &cb.base_nonce,
        b"",
        &c,
        1,
    );
    let dka: [u8; 32] = gcm_open(&ca.key[..], &ca.base_nonce, b"", &wrapped)
        .try_into()
        .unwrap();
    let dkb: [u8; 32] = gcm_open(&cb.key[..], &cb.base_nonce, b"", &wrapped)
        .try_into()
        .unwrap();
    assert_ne!(dka, dkb);

    let n0 = nonce(0, TYPE_DATA);
    let a0 = aad(0, TYPE_DATA);
    let head = &b"{\"version\":2}\n[0.5,\"o\",\"ok\"]\n"[..16];
    let tail = [&[b' '; 15][..], b"\n"].concat();
    let ks = keystream(&dka, &n0, 48);
    let mut c = Vec::new();
    c.extend(head.iter().zip(&ks[..16]).map(|(x, y)| x ^ y));
    c.extend_from_slice(&[0u8; 16]);
    c.extend(tail.iter().zip(&ks[32..48]).map(|(x, y)| x ^ y));
    let f0 = collide(&dka, &n0, &dkb, &n0, &a0, &c, 1);
    let pt_a = gcm_open(&dka, &n0, &a0, &f0);
    let pt_b = gcm_open(&dkb, &n0, &a0, &f0);
    assert_ne!(
        pt_a, pt_b,
        "frame 0 decrypts to different content under each key"
    );

    let (h, m) = chain_of(&pt_a);
    let t = Trailer {
        status: STATUS_COMPLETE,
        pt_len: pt_a.len() as u64,
        chain_count: m,
        chain_head: h,
    };
    let mut o = pre.to_vec();
    o.extend_from_slice(&wrapped);
    o.push(TYPE_DATA);
    o.extend_from_slice(&(f0.len() as u32).to_be_bytes());
    o.extend_from_slice(&f0);
    o.extend_from_slice(&FrameSealer::new(&dka).seal(1, TYPE_FINAL, &t.encode()));
    o
}

// ---------------------------------------------------------------- the manifest

struct Gen {
    keys: Keys,
    vectors: Vec<Value>,
    files: Vec<(String, Vec<u8>)>,
}

/// What the spec says a reader reports; the remaining `expected` members come from
/// the reader run and are checked against the writer's own state where it has one.
struct Want {
    structure: &'static str,
    error: Option<(&'static str, Option<u64>)>,
    reason: Option<&'static str>,
    authenticity: &'static str,
    mismatch: Option<&'static str>,
}

fn want(structure: &'static str, authenticity: &'static str) -> Want {
    Want {
        structure,
        error: None,
        reason: None,
        authenticity,
        mismatch: None,
    }
}

fn invalid(code: &'static str, idx: Option<u64>, authenticity: &'static str) -> Want {
    Want {
        structure: "invalid",
        error: Some((code, idx)),
        reason: None,
        authenticity,
        mismatch: None,
    }
}

fn incomplete(reason: &'static str, authenticity: &'static str) -> Want {
    Want {
        structure: "incomplete",
        error: None,
        reason: Some(reason),
        authenticity,
        mismatch: None,
    }
}

fn mismatch(structure: &'static str, field: &'static str) -> Want {
    Want {
        structure,
        error: None,
        reason: None,
        authenticity: "mismatch",
        mismatch: Some(field),
    }
}

impl Gen {
    #[allow(clippy::too_many_arguments)]
    fn object(
        &mut self,
        name: &str,
        group: &str,
        description: &str,
        reader_keys: &[&str],
        object: &[u8],
        cp_record: Value,
        inputs: Option<Value>,
        intermediates: Option<Value>,
        w: Want,
    ) {
        let mut v = json!({
            "name": name,
            "group": group,
            "description": description,
            "reader_keys": reader_keys,
            "object_sha256_hex": hex(&Sha256::digest(object)),
            "cp_record": cp_record,
            "inputs": inputs,
            "intermediates": intermediates,
        });
        if object.len() <= INLINE_MAX {
            v["object_b64"] = b64(object).into();
        } else {
            let file = format!("objects/{name}.slrec");
            v["object_file"] = file.clone().into();
            self.files.push((file, object.to_vec()));
        }
        let got = read_vector(object, &self.keys.entries, &v);
        let check = |k: &str, want: Option<Value>| {
            assert_eq!(got.get(k).cloned(), want, "{name}: expected.{k}");
        };
        check("structure", Some(w.structure.into()));
        check("authenticity", Some(w.authenticity.into()));
        check("mismatch_field", w.mismatch.map(Into::into));
        check("incomplete_reason", w.reason.map(Into::into));
        check("error", w.error.map(|e| e.0.into()));
        check(
            "error_frame_index",
            w.error.and_then(|e| e.1).map(Into::into),
        );
        v["expected"] = got;
        self.vectors.push(v);
    }

    fn other(&mut self, name: &str, group: &str, kind: &str, description: &str, data: Value) {
        self.vectors.push(json!({
            "name": name,
            "group": group,
            "kind": kind,
            "description": description,
            "data": data,
        }));
    }
}

fn nonce_table() -> Value {
    let mut rows = Vec::new();
    for idx in [0u64, 255, 256, 65_536, 1 << 32, (1 << 34) - 1] {
        for t in [TYPE_DATA, TYPE_FINAL] {
            rows.push(json!({"index": idx, "type": t, "nonce_hex": hex(&nonce(idx, t)), "aad_hex": hex(&aad(idx, t))}));
        }
    }
    Value::Array(rows)
}

/// `G` values whose derived ephemeral key (or its ECDH with A) has the property asked.
fn search_rng(label: &str, pick: impl Fn(&p256::SecretKey) -> bool) -> [u8; 32] {
    let hs = slrec2::HedgeSecret::from_bytes(HEDGE);
    for i in 0u32.. {
        let g: [u8; 32] = Sha256::digest(format!("{label}/{i}")).into();
        let (_, ikm_e) = hs.derive(&g, RID, 0).unwrap();
        let sk = hpke::derive_key_pair(&ikm_e[..]).unwrap();
        if pick(&sk) {
            return g;
        }
    }
    unreachable!()
}

fn main() -> anyhow::Result<()> {
    let out = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: slrec2_vectors <out-dir>"))?;
    let k = keys();
    let mut g = Gen {
        keys: keys(),
        vectors: Vec::new(),
        files: Vec::new(),
    };

    // ---- positive
    let basic_in = Inputs::basic();
    let base = build(&k, &basic_in);
    let o = base.object.clone();
    let cp = base.record.clone();
    let f = frames(&o);
    let n = (f.len() - 1) as u64;
    assert!(n >= 3, "complete-basic has at least 3 DATA frames");
    let p = {
        let ring = slrec2_common::keyring(&k.entries, &["A".into()]);
        gateway_core::ssh::recorder::reader::read(&o, &ring, None)
            .payload
            .to_vec()
    };
    assert!(
        p.len() > 4096 && (p[4096] & 0xC0) == 0x80,
        "a UTF-8 character spans frame 0 and 1"
    );
    let rec_offsets: Vec<usize> = basic_in
        .records
        .iter()
        .scan(0, |s, r| {
            *s += r.len();
            Some(*s)
        })
        .collect();
    assert!(
        !rec_offsets.contains(&4096),
        "a record spans the first frame boundary"
    );

    g.object("complete-basic", "positive", "Header with sessionlayer members; o, i, r and m events (file-transfer, port_forward and x11_forward markers); at least 3 DATA frames; a record and a multi-byte UTF-8 character each span a frame boundary.",
        &["A"], &o, cp.clone(), Some(base.inputs.clone()), Some(base.intermediates.clone()), want("complete", "anchored"));
    g.object(
        "complete-unanchored",
        "positive",
        "complete-basic without a cp_record.",
        &["A"],
        &o,
        Value::Null,
        Some(base.inputs.clone()),
        Some(base.intermediates.clone()),
        want("complete", "unanchored"),
    );

    let mut i = Inputs::basic();
    let total: usize = i.records.iter().map(Vec::len).sum();
    let pad = (4096 - total % 4096) % 4096;
    let last = i.records.pop().unwrap();
    i.records
        .push([&last[..last.len() - 1], &vec![b' '; pad][..], b"\n"].concat());
    let b = build(&k, &i);
    assert_eq!(
        b.inputs["records_b64"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| slrec2_common::unb64(r.as_str().unwrap()).len())
            .sum::<usize>()
            % 4096,
        0
    );
    g.object(
        "complete-exact-multiple",
        "positive",
        "|P| is an exact multiple of frame_pt_max, so the last DATA frame is full.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("complete", "anchored"),
    );

    g.object(
        "complete-fpm-min",
        "positive",
        "frame_pt_max = 4096 with a short last frame (the complete-basic inputs).",
        &["A"],
        &o,
        cp.clone(),
        Some(base.inputs.clone()),
        Some(base.intermediates.clone()),
        want("complete", "anchored"),
    );

    let mut i = Inputs::basic();
    i.fpm = 1 << 20;
    i.budget = 1 << 22;
    let hdr = header_record(RID);
    let filler = (1usize << 20) - hdr.len() - br#"[1.0,"o",""]"#.len() - 1;
    i.records = vec![hdr, event(1.0, "o", &"x".repeat(filler))];
    let b = build(&k, &i);
    assert_eq!(data_frames(&b.object), 1);
    assert_eq!(frames(&b.object)[0].2, (1 << 20) + 16);
    g.object(
        "complete-fpm-max",
        "positive",
        "frame_pt_max = 1048576; one DATA frame of exactly 2^20 bytes.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("complete", "anchored"),
    );

    let mut i = Inputs::basic();
    i.budget = 1 << 22;
    let mut recs = vec![header_record(RID)];
    for j in 0..257 {
        let pre = format!("[{j}.0,\"o\",\"");
        recs.push(event(j as f64, "o", &"z".repeat(4096 - pre.len() - 3)));
        assert_eq!(recs.last().unwrap().len(), 4096);
    }
    i.records = recs;
    let b = build(&k, &i);
    assert!(data_frames(&b.object) >= 257);
    g.object(
        "complete-many-frames",
        "positive",
        "At least 257 DATA frames, so the frame index uses more than its low byte.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("complete", "anchored"),
    );

    // Truncation by the budget at a record boundary: P ends exactly after record 9.
    let x = rec_offsets[basic_in.records.len() - 2] as u64;
    assert!(x < 4096);
    let mut i = Inputs::basic();
    i.budget = MIN_OBJECT_LEN + x + 21;
    let b = build(&k, &i);
    assert_eq!(final_trailer(&b.object, &b.data_key).pt_len, x);
    g.object(
        "truncated-at-record-boundary",
        "positive",
        "The budget stops sealing where P ends in LF.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("truncated", "anchored"),
    );

    let mut i = Inputs::basic();
    i.budget = MIN_OBJECT_LEN + (4096 + 21) + 21 + 7;
    let b = build(&k, &i);
    assert_eq!(
        b.object.len() as u64,
        i.budget,
        "the last frame fills the budget"
    );
    let t = final_trailer(&b.object, &b.data_key);
    assert_eq!((t.status, t.pt_len), (STATUS_TRUNCATED, 4103));
    g.object("truncated-mid-record", "positive", "The budget stops inside a record; the last DATA frame is the longest prefix that fits (W3). chain_count excludes the partial record; pt_len includes it.",
        &["A"], &b.object, b.record.clone(), Some(b.inputs), Some(b.intermediates), want("truncated", "anchored"));

    let mut i = Inputs::basic();
    i.budget = MIN_OBJECT_LEN;
    let b = build(&k, &i);
    assert_eq!(b.object.len() as u64, MIN_OBJECT_LEN);
    g.object(
        "truncated-zero-frames",
        "positive",
        "budget = 231: header and FINAL only; pt_len = 0, chain_count = 0, chain_head = 0^32.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("truncated", "anchored"),
    );

    let mut i = Inputs::basic();
    i.fail_after = Some(5);
    let b = build(&k, &i);
    assert_eq!(
        final_trailer(&b.object, &b.data_key).pt_len as usize,
        rec_offsets[4]
    );
    g.object("truncated-capture-failure", "positive", "capture_failure_after_record = 5; records 1 to 5 are shorter than frame_pt_max in total, and the flush keeps all five (9.3).",
        &["A"], &b.object, b.record.clone(), Some(b.inputs), Some(b.intermediates), want("truncated", "anchored"));

    let pk_a = k.a.public_key();
    let mut i = Inputs::basic();
    i.rng = search_rng("ecdh-x-leading-zero", |sk| {
        p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk_a.as_affine()).raw_secret_bytes()[0]
            == 0
    });
    let b = build(&k, &i);
    g.object(
        "ecdh-x-leading-zero",
        "positive",
        "G chosen so that the ECDH x-coordinate between skE and pkA starts with 0x00.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("complete", "anchored"),
    );

    let mut i = Inputs::basic();
    i.rng = search_rng("enc-x-leading-zero", |sk| {
        hpke::serialize_public_key(&sk.public_key())[1] == 0
    });
    let b = build(&k, &i);
    assert_eq!(b.object[47], 0);
    g.object(
        "enc-x-leading-zero",
        "positive",
        "G chosen so that X(pkE) starts with 0x00; enc is still 65 bytes.",
        &["A"],
        &b.object,
        b.record.clone(),
        Some(b.inputs),
        Some(b.intermediates),
        want("complete", "anchored"),
    );

    let mut i = Inputs::basic();
    i.counter = 1;
    let hc = build(&k, &i);
    let mut i = Inputs::basic();
    i.rid = RID2.into();
    i.records[0] = header_record(RID2);
    let hr = build(&k, &i);
    let dk = |b: &Built| b.intermediates["data_key_hex"].clone();
    let enc = |b: &Built| b.intermediates["enc_hex"].clone();
    assert!(dk(&base) != dk(&hc) && dk(&base) != dk(&hr) && dk(&hc) != dk(&hr));
    assert!(enc(&base) != enc(&hc) && enc(&base) != enc(&hr) && enc(&hc) != enc(&hr));
    g.object("writer-hedge-counter", "positive", "writer-hedge: the complete-basic G with counter 1. With complete-basic and writer-hedge-recording-id, three objects with pairwise different data keys and enc.",
        &["A"], &hc.object, hc.record.clone(), Some(hc.inputs), Some(hc.intermediates), want("complete", "anchored"));
    g.object(
        "writer-hedge-recording-id",
        "positive",
        "writer-hedge: the complete-basic G and counter with a different recording_id.",
        &["A"],
        &hr.object,
        hr.record.clone(),
        Some(hr.inputs),
        Some(hr.intermediates),
        want("complete", "anchored"),
    );

    // ---- HPKE
    let ikm_e = unhex("a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c");
    let info = unhex("4f6465206f6e2061204772656369616e2055726e");
    let pt = unhex("4265617574792069732074727574682c20747275746820626561757479");
    let sk_e = hpke::derive_key_pair(&ikm_e).unwrap();
    let (enc_rfc, ctx) = hpke::setup_base_s(&k.rfc.public_key(), &sk_e, &info);
    let ct = ctx.seal(b"", &pt).unwrap();
    assert_eq!(hex(&enc_rfc), "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0");
    assert_eq!(
        hpke::open_base(&enc_rfc, &k.rfc, &info, b"", &ct)
            .unwrap()
            .to_vec(),
        pt
    );
    g.other("hpke-rfc-keys", "hpke", "hpke", "The RFC 9180 base-mode entry for suite (0x0010, 0x0001, 0x0002): its enc, skRm and info, and SealBase of encryptions[0].pt with an EMPTY aad. Opening (enc_hex, ct_hex) with key hpke-rfc and info_hex yields pt_hex; shared_secret, key and base_nonce equal the entry's.",
        json!({"key": "hpke-rfc", "enc_hex": hex(&enc_rfc), "ct_hex": hex(&ct), "info_hex": hex(&info), "pt_hex": hex(&pt),
            "shared_secret_hex": hex(&ctx.shared_secret[..]), "key_hex": hex(&ctx.key[..]), "base_nonce_hex": hex(&ctx.base_nonce)}));

    // ---- header
    let hd = |g: &mut Gen, name: &str, desc: &str, obj: &[u8], code: &'static str| {
        g.object(
            name,
            "header",
            desc,
            &["A"],
            obj,
            Value::Null,
            None,
            None,
            invalid(code, None, "unanchored"),
        );
    };
    hd(
        &mut g,
        "empty-object",
        "Zero bytes.",
        b"",
        "unsupported_format",
    );
    hd(
        &mut g,
        "magic-slrec1",
        "complete-basic with the pre-1.0 magic SLREC1.",
        &[b"SLREC1", &o[6..]].concat(),
        "unsupported_format",
    );
    hd(
        &mut g,
        "magic-other",
        "First six bytes SLREC3.",
        &[b"SLREC3", &o[6..]].concat(),
        "unsupported_format",
    );
    for v in [0x00u8, 0x02, 0xFF] {
        hd(
            &mut g,
            &format!("alg-{v:02x}"),
            &format!("Byte 6 (alg) set to 0x{v:02x}."),
            &set(&o, 6, v),
            "unsupported_alg",
        );
    }
    for v in [0x01u8, 0x80] {
        hd(
            &mut g,
            &format!("flags-{v:02x}"),
            &format!("Byte 7 (flags) set to 0x{v:02x}. The check precedes the open."),
            &set(&o, 7, v),
            "unsupported_flags",
        );
    }
    hd(
        &mut g,
        "fpm-low",
        "frame_pt_max set to 4095.",
        &splice(&o, 8, 4, &4095u32.to_be_bytes()),
        "malformed_header",
    );
    hd(
        &mut g,
        "fpm-over",
        "frame_pt_max set to 1048577.",
        &splice(&o, 8, 4, &((1u32 << 20) + 1).to_be_bytes()),
        "malformed_header",
    );
    hd(
        &mut g,
        "header-short",
        "First 160 bytes only.",
        &o[..HEADER_LEN - 1],
        "malformed_header",
    );
    hd(
        &mut g,
        "enc-len-64",
        "enc_len set to 64.",
        &splice(&o, 44, 2, &64u16.to_be_bytes()),
        "malformed_header",
    );
    hd(
        &mut g,
        "enc-compressed-prefix",
        "enc[0] set to 0x02.",
        &set(&o, 46, 0x02),
        "malformed_header",
    );
    let sk_e = p256::SecretKey::from_slice(&base.sk_e).unwrap();
    let unc = hpke::serialize_public_key(&sk_e.public_key());
    let mut hyb = unc;
    hyb[0] = 0x06 | (unc[64] & 1);
    let prefix = [&o[..46], &hyb[..], &o[111..113]].concat();
    let (_, hctx) = hpke::setup_base_s_with_enc(&pk_a, &sk_e, &hyb, &hpke_info(&prefix));
    let wh = hctx.seal(b"", &base.data_key).unwrap();
    hd(&mut g, "eph-hybrid-prefix", "Generator-sealed over enc = 06 or 07 (by Y's parity) || X || Y: kem_context and info use those exact bytes, so a reader that skips the prefix check opens it.",
        &[&prefix[..], &wh, &o[HEADER_LEN..]].concat(), "malformed_header");
    let y0 = unhex("66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4");
    assert!(
        hpke::is_valid_point(&[&[4u8][..], &[0u8; 32], &y0].concat()),
        "(0, Y0) is on P-256"
    );
    hd(
        &mut g,
        "eph-x-plus-p",
        "enc = 04 || I2OSP(p, 32) || Y0, where (0, Y0) is on P-256: x = 0 written as 0 + p.",
        &splice(&o, 46, 65, &[&[4u8][..], &P256_P, &y0].concat()),
        "malformed_header",
    );
    let mut off = o.clone();
    let mut bit = 0;
    loop {
        off[47 + bit / 8] = o[47 + bit / 8] ^ (1 << (bit % 8));
        if !hpke::is_valid_point(&off[46..111]) {
            break;
        }
        off[47 + bit / 8] = o[47 + bit / 8];
        bit += 1;
    }
    hd(
        &mut g,
        "enc-off-curve",
        "One bit of X(pkE) flipped.",
        &off,
        "malformed_header",
    );
    hd(
        &mut g,
        "enc-zero-point",
        "enc = 04 || 0^64.",
        &splice(&o, 46, 65, &[&[4u8][..], &[0u8; 64]].concat()),
        "malformed_header",
    );
    hd(
        &mut g,
        "wrap-len-47",
        "wrap_len set to 47.",
        &splice(&o, 111, 2, &47u16.to_be_bytes()),
        "malformed_header",
    );

    // ---- key
    let kid_b = slrec2::kid(&k.b.public_key());
    g.object(
        "kid-unknown",
        "key",
        "complete-basic read with key B only. The reader MUST NOT perform an ECDH.",
        &["B"],
        &o,
        Value::Null,
        None,
        None,
        invalid("unknown_key", None, "unanchored"),
    );
    g.object(
        "kid-relabelled",
        "key",
        "kid replaced with B's.",
        &["B"],
        &splice(&o, 12, 32, &kid_b),
        Value::Null,
        None,
        None,
        invalid("header_auth_failed", None, "unanchored"),
    );
    let dual = dual_wrap(&k);
    g.object("kid-dual-wrap", "key", "Built from pkA and pkB only, labelled kid = A: wrapped_key opens under A's HPKE context and under the one a B-holder ignoring kid would derive, to different data keys; DATA frame 0 decrypts under both; the FINAL frame is valid under A's data key. With keys A and B the outcome equals the outcome with A alone.",
        &["A", "B"], &dual, Value::Null, None, None, want("complete", "unanchored"));
    g.object(
        "kid-dual-wrap-only-b",
        "key",
        "kid-dual-wrap read with key B only.",
        &["B"],
        &dual,
        Value::Null,
        None,
        None,
        invalid("unknown_key", None, "unanchored"),
    );
    let kd = |g: &mut Gen, name: &str, desc: &str, obj: &[u8]| {
        g.object(
            name,
            "key",
            desc,
            &["A"],
            obj,
            Value::Null,
            None,
            None,
            invalid("header_auth_failed", None, "unanchored"),
        );
    };
    kd(
        &mut g,
        "fpm-in-range-edited",
        "frame_pt_max changed from 4096 to 4097.",
        &splice(&o, 8, 4, &4097u32.to_be_bytes()),
    );
    kd(
        &mut g,
        "wrapped-key-flipped",
        "One bit of wrapped_key flipped.",
        &flip(&o, 120),
    );
    let other = hpke::serialize_public_key(
        &hpke::derive_key_pair(&seed("eph-substituted"))
            .unwrap()
            .public_key(),
    );
    kd(
        &mut g,
        "eph-substituted",
        "enc replaced by a different valid point.",
        &splice(&o, 46, 65, &other),
    );
    let y = &unc[33..65];
    let mut neg_y = [0u8; 32];
    let mut borrow = 0i16;
    for idx in (0..32).rev() {
        let d = P256_P[idx] as i16 - y[idx] as i16 - borrow;
        neg_y[idx] = d.rem_euclid(256) as u8;
        borrow = if d < 0 { 1 } else { 0 };
    }
    kd(
        &mut g,
        "eph-negated",
        "enc replaced by 04 || X || (p - Y), which gives the same ECDH x-coordinate.",
        &splice(&o, 46, 65, &[&unc[..33], &neg_y[..]].concat()),
    );

    // ---- frame
    let (p0, _, l0) = f[0];
    let (p1, _, l1) = f[1];
    let (pf, _, _) = f[f.len() - 1];
    let fr =
        |g: &mut Gen, name: &str, desc: &str, obj: &[u8], code: &'static str, idx: Option<u64>| {
            g.object(
                name,
                "frame",
                desc,
                &["A"],
                obj,
                Value::Null,
                None,
                None,
                invalid(code, idx, "unanchored"),
            );
        };
    fr(
        &mut g,
        "data-ct-flipped",
        "One ciphertext bit of frame 1 flipped.",
        &flip(&o, p1 + 5),
        "frame_auth_failed",
        Some(1),
    );
    fr(
        &mut g,
        "data-tag-flipped",
        "One tag bit of frame 0 flipped.",
        &flip(&o, p0 + 5 + l0 - 1),
        "frame_auth_failed",
        Some(0),
    );
    let f0b = &o[p0..p1];
    let f1b = &o[p1..p1 + 5 + l1];
    fr(
        &mut g,
        "frames-swapped",
        "Frames 0 and 1 exchanged.",
        &[&o[..p0], f1b, f0b, &o[p1 + 5 + l1..]].concat(),
        "frame_auth_failed",
        Some(0),
    );
    fr(
        &mut g,
        "frame-duplicated",
        "Frame 1 repeated after itself.",
        &[&o[..p1 + 5 + l1], f1b, &o[p1 + 5 + l1..]].concat(),
        "frame_auth_failed",
        Some(2),
    );
    fr(
        &mut g,
        "frame-deleted",
        "Frame 1 removed.",
        &[&o[..p1], &o[p1 + 5 + l1..]].concat(),
        "frame_auth_failed",
        Some(1),
    );
    let st = open_frame(&base.data_key, n, TYPE_FINAL, &o[pf + 5..]);
    let skipped = [
        &o[..pf],
        &FrameSealer::new(&base.data_key).seal(n + 1, TYPE_FINAL, &st)[..],
    ]
    .concat();
    fr(
        &mut g,
        "index-skipped",
        "FINAL re-sealed at index n + 1, as the SLREC1 writer's lost-index defect would produce.",
        &skipped,
        "frame_auth_failed",
        Some(n),
    );
    let mut oi = Inputs::basic();
    oi.rng = [0u8; 32];
    let oth = build(&k, &oi).object;
    let (q1, _, ql) = frames(&oth)[1];
    fr(
        &mut g,
        "frame-from-other-object",
        "Frame 1 replaced by frame 1 of another object sealed to A.",
        &[&o[..p1], &oth[q1..q1 + 5 + ql], &o[p1 + 5 + l1..]].concat(),
        "frame_auth_failed",
        Some(1),
    );
    let mut i49 = Inputs::basic();
    i49.records = vec![event(0.5, "o", &"x".repeat(36))];
    assert_eq!(i49.records[0].len(), 49);
    let o49 = build(&k, &i49).object;
    let g49 = frames(&o49);
    fr(
        &mut g,
        "type-data-to-final-same-size",
        "An object whose only DATA frame carries 49 bytes; that frame's type set to 0x01.",
        &set(&o49, g49[0].0, 1),
        "frame_auth_failed",
        Some(0),
    );
    fr(
        &mut g,
        "type-final-to-data-same-size",
        "The same object; the FINAL type set to 0x00.",
        &set(&o49, g49[1].0, 0),
        "frame_auth_failed",
        Some(1),
    );
    fr(
        &mut g,
        "type-data-to-final-size",
        "The type of frame 0 set to 0x01 (ct_len 4112, not 65).",
        &set(&o, p0, 1),
        "malformed_frame",
        Some(0),
    );
    fr(
        &mut g,
        "type-unknown",
        "The type of frame 0 set to 0x02.",
        &set(&o, p0, 2),
        "malformed_frame",
        Some(0),
    );
    fr(
        &mut g,
        "data-empty",
        "DATA frame 0 re-sealed with an empty plaintext (ct_len = 16).",
        &reseal(&o, 0, TYPE_DATA, b"", &base.data_key),
        "malformed_frame",
        Some(0),
    );
    fr(
        &mut g,
        "data-ct-len-over",
        "ct_len of frame 0 set to frame_pt_max + 17.",
        &splice(&o, p0 + 1, 4, &(4096u32 + 17).to_be_bytes()),
        "malformed_frame",
        Some(0),
    );
    fr(
        &mut g,
        "data-ct-len-huge",
        "ct_len of frame 0 set to 0xFFFFFFFF. Bounds are checked before the bytes remaining.",
        &splice(&o, p0 + 1, 4, &u32::MAX.to_be_bytes()),
        "malformed_frame",
        Some(0),
    );
    fr(
        &mut g,
        "final-ct-len-64",
        "The FINAL ct_len set to 64.",
        &splice(&o, pf + 1, 4, &64u32.to_be_bytes()),
        "malformed_frame",
        Some(n),
    );
    fr(
        &mut g,
        "trailing-byte",
        "One 0x00 byte appended.",
        &[&o[..], &[0u8]].concat(),
        "trailing_data",
        Some(n),
    );
    fr(
        &mut g,
        "two-finals",
        "The FINAL frame appended again.",
        &[&o[..], &o[pf..]].concat(),
        "trailing_data",
        Some(n),
    );
    g.other("frame-nonces", "frame", "nonce-table", "nonce(index, type) and aad(index, type) for indexes 0, 255, 256, 65536, 2^32 and 2^34 - 1, both types.", nonce_table());
    let at = 65_536 + 17;
    assert_eq!(slrec2::frame_count_bound(at as u64), at as u64);
    g.object("frame-count-at-bound", "frame", "65553 DATA frames of 1 byte each: ceil(65553 / 4096) + 65536 = 65553, exactly at the bound. The last byte is LF.",
        &["A"], &manual(&base, &vec![1; at]), Value::Null, None, None, want("complete", "unanchored"));
    g.object(
        "frame-count-over-bound",
        "frame",
        "65554 DATA frames of 1 byte each, one over the bound.",
        &["A"],
        &manual(&base, &vec![1; at + 1]),
        Value::Null,
        None,
        None,
        invalid("malformed_frame", Some(at as u64), "unanchored"),
    );
    let mix: Vec<usize> = [vec![4096; 3], vec![1; 65_536], vec![5]].concat();
    g.object(
        "frame-count-full-plus-allowance",
        "frame",
        "Three full 4096-byte frames, then 65536 frames of 1 byte, then a last frame of 5 bytes.",
        &["A"],
        &manual(&base, &mix),
        Value::Null,
        None,
        None,
        want("complete", "unanchored"),
    );

    // ---- incomplete
    g.object(
        "missing-final",
        "incomplete",
        "FINAL frame removed.",
        &["A"],
        &o[..pf],
        Value::Null,
        None,
        None,
        incomplete("missing_final", "unanchored"),
    );
    g.object(
        "missing-final-with-record",
        "incomplete",
        "missing-final with the cp_record of complete-basic.",
        &["A"],
        &o[..pf],
        cp.clone(),
        None,
        None,
        Want {
            structure: "incomplete",
            error: None,
            reason: Some("missing_final"),
            authenticity: "mismatch",
            mismatch: Some("byte_len"),
        },
    );
    g.object(
        "cut-in-final",
        "incomplete",
        "Object cut 3 bytes into the FINAL frame.",
        &["A"],
        &o[..pf + 3],
        Value::Null,
        None,
        None,
        incomplete("partial_frame", "unanchored"),
    );
    g.object(
        "cut-in-data",
        "incomplete",
        "Object cut 7 bytes into frame 1; the prefix is frame 0's plaintext.",
        &["A"],
        &o[..p1 + 7],
        Value::Null,
        None,
        None,
        incomplete("partial_frame", "unanchored"),
    );
    g.object(
        "header-only",
        "incomplete",
        "First 161 bytes only.",
        &["A"],
        &o[..HEADER_LEN],
        Value::Null,
        None,
        None,
        incomplete("missing_final", "unanchored"),
    );
    let mut fi = Inputs::basic();
    fi.rng = [7u8; 32];
    fi.records = vec![
        header_record(RID),
        event(1.0, "i", "sudo cat /etc/shadow\r"),
        event(1.2, "o", &"root:$6$...\r\n".repeat(400)),
    ];
    let forg = build(&k, &fi).object;
    assert!(data_frames(&forg) >= 2);
    let fe = forg.len() - FINAL_FRAME_LEN;
    g.object("incomplete-forged", "incomplete", "An object built from pkA only, with forged content of at least two DATA frames, cut inside its last DATA frame. NOT authenticated.",
        &["A"], &forg[..fe - 3], Value::Null, None, None, incomplete("partial_frame", "unanchored"));

    // ---- trailer (FINAL re-sealed by a key holder)
    let tr = |g: &mut Gen, name: &str, desc: &str, obj: &[u8], code: &'static str| {
        g.object(
            name,
            "trailer",
            desc,
            &["A"],
            obj,
            Value::Null,
            None,
            None,
            invalid(code, None, "unanchored"),
        );
    };
    let fin_idx = f.len() - 1;
    tr(
        &mut g,
        "trailer-status-02",
        "status = 0x02.",
        &reseal(
            &o,
            fin_idx,
            TYPE_FINAL,
            &[&[2u8][..], &st[1..]].concat(),
            &base.data_key,
        ),
        "malformed_trailer",
    );
    tr(
        &mut g,
        "trailer-pt-len",
        "pt_len one more than |P|.",
        &reseal(
            &o,
            fin_idx,
            TYPE_FINAL,
            &[
                &st[..1],
                &((p.len() as u64) + 1).to_be_bytes()[..],
                &st[9..],
            ]
            .concat(),
            &base.data_key,
        ),
        "trailer_mismatch",
    );
    let mut ip = Inputs::basic();
    ip.records = vec![header_record(RID), br#"[1.0,"o","x"]"#.to_vec()];
    let bp = build(&k, &ip);
    let fp = frames(&bp.object);
    let sp = open_frame(
        &bp.data_key,
        (fp.len() - 1) as u64,
        TYPE_FINAL,
        &bp.object[fp[fp.len() - 1].0 + 5..],
    );
    tr(
        &mut g,
        "trailer-complete-partial-record",
        "A payload that ends without LF, sealed with status = COMPLETE.",
        &reseal(
            &bp.object,
            fp.len() - 1,
            TYPE_FINAL,
            &[&[STATUS_COMPLETE][..], &sp[1..]].concat(),
            &bp.data_key,
        ),
        "trailer_mismatch",
    );
    let t0 = Trailer::decode(&st).unwrap();
    tr(
        &mut g,
        "trailer-chain-count",
        "chain_count one more than the true value.",
        &reseal(
            &o,
            fin_idx,
            TYPE_FINAL,
            &Trailer {
                chain_count: t0.chain_count + 1,
                ..t0
            }
            .encode(),
            &base.data_key,
        ),
        "chain_mismatch",
    );
    tr(
        &mut g,
        "trailer-chain-head",
        "chain_head = 0^32.",
        &reseal(
            &o,
            fin_idx,
            TYPE_FINAL,
            &Trailer {
                chain_head: [0; 32],
                ..t0
            }
            .encode(),
            &base.data_key,
        ),
        "chain_mismatch",
    );

    // ---- anchor
    let mut ai = Inputs::basic();
    ai.rng = [9u8; 32];
    ai.records = basic_in
        .records
        .iter()
        .map(|r| {
            String::from_utf8(r.clone())
                .unwrap()
                .replace("ls", "rm")
                .into_bytes()
        })
        .collect();
    let forged = build(&k, &ai).object;
    assert_eq!(forged.len(), o.len());
    g.object("forged-same-length", "anchor", "A new object built from A's public key only, with a different payload of exactly the same length as complete-basic, given complete-basic's cp_record.",
        &["A"], &forged, cp.clone(), None, None, mismatch("complete", "content_digest"));
    g.object(
        "forged-unanchored",
        "anchor",
        "forged-same-length with no cp_record.",
        &["A"],
        &forged,
        Value::Null,
        None,
        None,
        want("complete", "unanchored"),
    );
    let with = |patch: Value| {
        let mut c = cp.clone();
        for (k, v) in patch.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    };
    let an = |g: &mut Gen, name: &str, desc: &str, rec: Value, w: Want| {
        g.object(name, "anchor", desc, &["A"], &o, rec, None, None, w);
    };
    an(&mut g, "record-no-digest", "complete-basic with a record of status recording, and empty contentDigest, sizeBytes and hashChainHead.",
        with(json!({"status": "recording", "contentDigest": "", "sizeBytes": null, "hashChainHead": ""})), want("complete", "no_anchor"));
    an(
        &mut g,
        "record-byte-len",
        "cp_record.sizeBytes one less.",
        with(json!({"sizeBytes": o.len() - 1})),
        mismatch("complete", "byte_len"),
    );
    an(
        &mut g,
        "record-container-format",
        "cp_record.containerFormat = slrec3.",
        with(json!({"containerFormat": "slrec3"})),
        mismatch("complete", "container_format"),
    );
    an(
        &mut g,
        "record-status",
        "cp_record.status = truncated.",
        with(json!({"status": "truncated"})),
        mismatch("complete", "status"),
    );
    an(
        &mut g,
        "record-status-failed",
        "cp_record.status = failed, with its true digest.",
        with(json!({"status": "failed"})),
        want("complete", "anchored"),
    );
    an(
        &mut g,
        "record-chain-head",
        "cp_record.hashChainHead changed.",
        with(json!({"hashChainHead": format!("sha256:{}", "00".repeat(32))})),
        mismatch("complete", "hash_chain_head"),
    );
    an(
        &mut g,
        "record-kid",
        "cp_record.kid = B's kid.",
        with(json!({"kid": hex(&kid_b)})),
        mismatch("complete", "kid"),
    );
    an(
        &mut g,
        "record-recording-id",
        "cp_record.id differs from the payload's sessionlayer.recording_id.",
        with(json!({"id": "00000000-0000-4000-8000-000000000001"})),
        mismatch("complete", "recording_id"),
    );
    let mut ni = Inputs::basic();
    ni.records[0] =
        b"{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1700000000}\n".to_vec();
    let nb = build(&k, &ni);
    g.object("record-payload-without-id", "anchor", "A writer-produced object whose header record lacks sessionlayer, with its own true record.",
        &["A"], &nb.object, nb.record.clone(), Some(nb.inputs), Some(nb.intermediates), mismatch("complete", "recording_id"));
    let mut di = Inputs::basic();
    di.records[0] = format!("{{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1700000000,\"sessionlayer\":{{\"recording_id\":\"r-other\",\"recording_id\":\"{RID}\",\"session_id\":\"{SID}\"}}}}\n").into_bytes();
    let db = build(&k, &di);
    g.object("record-header-duplicate-id", "anchor", "The header record holds recording_id twice, first a foreign ID, then the record's own id, sealed with its own true record. A reader that keeps the last member would wrongly report anchored.",
        &["A"], &db.object, db.record.clone(), Some(db.inputs), Some(db.intermediates), mismatch("complete", "recording_id"));

    // The header record as the step-6 recording-ID check reads it (spec 10.3, 12.1
    // R1/R3): one JSON text [RFC 8259] in UTF-8. Each object is the writer's, filed
    // under its own true record, so only the header parse decides the verdict.
    let header_json = |rid: &str, width: &str, height: &str, ts: &str, sid: &str| {
        format!(
            "{{\"version\":2,\"width\":{width},\"height\":{height},\"timestamp\":{ts},\"sessionlayer\":{{\"recording_id\":\"{rid}\",\"session_id\":\"{sid}\"}}}}"
        )
    };
    let line = |s: String| [s.into_bytes(), b"\n".to_vec()].concat();
    let hdr = |g: &mut Gen, name: &str, desc: &str, header: Vec<u8>, w: Want| {
        let mut i = Inputs::basic();
        i.records[0] = header;
        let b = build(&k, &i);
        g.object(
            name,
            "anchor",
            desc,
            &["A"],
            &b.object,
            b.record.clone(),
            Some(b.inputs),
            Some(b.intermediates),
            w,
        );
    };
    hdr(&mut g, "record-header-bom", "The header record starts with a UTF-8 byte-order mark (EF BB BF). R1 forbids it and it is not JSON whitespace, so the record is not a JSON text and carries no recording_id.",
        [&[0xEF, 0xBB, 0xBF][..], &header_record(RID)].concat(), mismatch("complete", "recording_id"));
    hdr(&mut g, "record-header-nan", "The header record has \"width\":NaN. NaN is not RFC 8259 JSON, so the record carries no recording_id.",
        line(header_json(RID, "NaN", "24", "1700000000", SID)), mismatch("complete", "recording_id"));
    hdr(
        &mut g,
        "record-header-infinity",
        "The header record has \"height\":Infinity, which is not RFC 8259 JSON.",
        line(header_json(RID, "80", "Infinity", "1700000000", SID)),
        mismatch("complete", "recording_id"),
    );
    hdr(
        &mut g,
        "record-header-negative-infinity",
        "The header record has \"timestamp\":-Infinity, which is not RFC 8259 JSON.",
        line(header_json(RID, "80", "24", "-Infinity", SID)),
        mismatch("complete", "recording_id"),
    );
    hdr(&mut g, "record-header-number-overflow", "The header record has \"timestamp\":1e400: valid RFC 8259 grammar beyond a double's range. A parser MUST accept it (RFC 8259 Section 9); the recording ID is unaffected.",
        line(header_json(RID, "80", "24", "1e400", SID)), want("complete", "anchored"));
    let mut bad = line(header_json(RID, "80", "24", "1700000000", "sess-\u{1}"));
    let at = bad.iter().position(|&c| c == 1).unwrap();
    bad[at] = 0xFF;
    hdr(&mut g, "record-header-not-utf8", "The header record holds the byte 0xFF inside session_id: not UTF-8 (R1, RFC 8259 Section 8.1), so not a JSON text.",
        bad, mismatch("complete", "recording_id"));
    let utf16: Vec<u8> = header_json(RID, "80", "24", "1700000000", SID)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .chain(*b"\n")
        .collect();
    hdr(&mut g, "record-header-utf16", "The header record is the JSON text encoded as UTF-16LE, ended by one LF byte. JSON between systems MUST be UTF-8 (RFC 8259 Section 8.1; R1), so the record is not a JSON text.",
        utf16, mismatch("complete", "recording_id"));
    hdr(&mut g, "record-header-sentinel-na", "The header record's recording_id is the string \"<n/a>\". It is a value like any other and differs from the record's id; the check is skipped only when the first record is incomplete.",
        line(header_json("<n/a>", "80", "24", "1700000000", SID)), mismatch("complete", "recording_id"));
    hdr(&mut g, "record-header-lone-surrogate", "session_id holds the escape \\ud800, an unpaired surrogate: valid RFC 8259 grammar, and the recording ID is unaffected.",
        line(header_json(RID, "80", "24", "1700000000", "\\ud800")), want("complete", "anchored"));
    let dup_escaped = format!(
        "{{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1700000000,\"sessionlayer\":{{\"recording_id\":\"r-other\",\"recording\\u005fid\":\"{RID}\",\"session_id\":\"{SID}\"}}}}"
    );
    hdr(&mut g, "record-header-escaped-duplicate-id", "The header record holds recording_id twice, the second name written with an escape (recording\\u005fid). Names are compared after unescaping, so it is a duplicate.",
        line(dup_escaped), mismatch("complete", "recording_id"));
    let escaped_rid = format!("\\u{:04x}{}", RID.as_bytes()[0], &RID[1..]);
    hdr(&mut g, "record-header-escaped-id", "The header record's recording_id starts with a \\u escape of its first character. Values are compared after unescaping, so it equals the record's id.",
        line(header_json(&escaped_rid, "80", "24", "1700000000", SID)), want("complete", "anchored"));
    let mut ii = Inputs::basic();
    ii.budget = MIN_OBJECT_LEN + 21 + 20;
    let bi = build(&k, &ii);
    assert_eq!(final_trailer(&bi.object, &bi.data_key).pt_len, 20);
    g.object("record-header-incomplete", "anchor", "The budget stops inside the header record, so P (20 bytes) holds no complete record and the recording-ID check does not apply.",
        &["A"], &bi.object, bi.record.clone(), Some(bi.inputs), Some(bi.intermediates), want("truncated", "anchored"));

    // ---- writer (sink failures; the append count includes the header)
    let nfinal = f.len() + 1;
    let wr = |g: &mut Gen,
              name: &str,
              desc: &str,
              fails: Vec<(usize, &'static str, usize)>,
              w: Want|
     -> Built {
        let mut i = Inputs::basic();
        i.sink_failures = fails;
        let b = build(&k, &i);
        g.object(
            name,
            "writer",
            desc,
            &["A"],
            &b.object,
            b.record.clone(),
            Some(b.inputs.clone()),
            Some(b.intermediates.clone()),
            w,
        );
        b
    };
    let b = wr(
        &mut g,
        "writer-data-refused",
        "The append of DATA frame 1 refused once: truncated, covering frame 0 only.",
        vec![(3, "refused", 1)],
        want("truncated", "anchored"),
    );
    assert_eq!(data_frames(&b.object), 1);
    let b = wr(&mut g, "writer-data-partial", "The append of DATA frame 2 writes half its bytes and fails; the restore succeeds: truncated, covering every frame before it.", vec![(4, "partial", 1)], want("truncated", "anchored"));
    assert_eq!(data_frames(&b.object), 2);
    let b = wr(&mut g, "writer-final-refused", "The FINAL append refused 3 times in a row: the FINAL frame goes to the upload stream; identical to complete-basic.", vec![(nfinal, "refused", 3)], want("complete", "anchored"));
    assert_eq!(b.object, o);
    let b = wr(&mut g, "writer-unrestorable", "The append of DATA frame 1 writes half its bytes and the restore fails: salvaged as the committed prefix plus a TRUNCATED FINAL frame.", vec![(3, "unrestorable", 1)], want("truncated", "anchored"));
    assert_eq!(data_frames(&b.object), 1);
    let b = wr(&mut g, "writer-final-unrestorable", "The FINAL append writes half its bytes and the restore fails: salvaged with the FINAL frame as sealed; identical to complete-basic.", vec![(nfinal, "unrestorable", 1)], want("complete", "anchored"));
    assert_eq!(b.object, o);
    let mut ui = Inputs::basic();
    ui.sink_failures = vec![(3, "unreadable", 1)];
    let ur = replay(&ui.json(), &k.entries);
    assert!(
        ur.object.is_none(),
        "an unreadable committed prefix leaves no object"
    );
    g.vectors.push(json!({
        "name": "writer-unreadable", "group": "writer", "kind": "writer-only",
        "description": "A DATA append fails, the restore fails, and the read-back fails: no object; the record is failed with empty values.",
        "inputs": ui.json(),
        "expected": {"object": null, "record": {"status": "failed", "contentDigest": "", "sizeBytes": 0, "hashChainHead": ""}},
    }));
    let mut fl = Inputs::basic();
    fl.flush_after = (1..=fl.records.len() as u64).collect();
    let b = build(&k, &fl);
    assert!(data_frames(&b.object) > n);
    g.object("writer-flush", "writer", "complete-basic's records with a timer flush after every record: the same P, more DATA frames.",
        &["A"], &b.object, b.record.clone(), Some(b.inputs), Some(b.intermediates), want("complete", "anchored"));
    let sk_seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&sk_seed);
    let sig = hedge::tag1_signature(&kp, "gw-test")?;
    let hs = hedge::hedge_secret(&kp, "gw-test")?;
    g.other("writer-hedge-tag1", "writer", "hedge-tag1", "tag1 for gateway_id = gw-test, and hedge_secret = SHA-256(Ed25519(sk_hedge, tag1)) with sk_hedge from the given 32-byte seed (RFC 8032).",
        json!({"gateway_id": "gw-test", "sk_hedge_seed_hex": hex(&sk_seed), "tag1_hex": hex(&slrec2::hedge_tag1("gw-test")?),
            "signature_hex": hex(&sig), "hedge_secret_hex": hex(hs.as_bytes())}));

    // ---- encoding
    g.other(
        "kid-compressed-spki",
        "encoding",
        "kid",
        "The A-compressed SPKI decodes to A's point; its kid is A's kid.",
        json!({"key": "A-compressed", "kid_hex": hex(&slrec2::kid(&pk_a))}),
    );
    let mut ci = Inputs::basic();
    ci.recipient = "A-compressed";
    let cb = build(&k, &ci);
    assert_eq!(cb.object, o, "the writer canonicalises the recipient key");
    g.object("writer-from-compressed", "encoding", "The writer given A-compressed; otherwise the complete-basic inputs: the object is identical to complete-basic.",
        &["A"], &cb.object, cp.clone(), Some(cb.inputs), Some(cb.intermediates), want("complete", "anchored"));

    let manifest = json!({
        "schema": "sessionlayer.recording.slrec2.vectors/v1",
        "note": "Generated; do not hand-edit. See contracts/recording/slrec-v2.md Section 16.",
        // No version here: a rerun from any later commit reproduces the file byte for byte.
        "generator": "SessionLayer Gateway, gateway-core examples/slrec2_vectors.rs (the Gateway's SLREC2 writer and reader)",
        "keys": k.json,
        "vectors": g.vectors,
    });
    let dir = Path::new(&out);
    std::fs::create_dir_all(dir.join("objects"))?;
    let mut text = serde_json::to_string_pretty(&manifest)?;
    text.push('\n');
    std::fs::write(dir.join("slrec2-vectors.json"), text)?;
    for (file, bytes) in &g.files {
        std::fs::write(dir.join(file), bytes)?;
    }
    eprintln!(
        "wrote {} vectors ({} object files) to {}",
        manifest["vectors"].as_array().unwrap().len(),
        g.files.len(),
        dir.display()
    );
    Ok(())
}
