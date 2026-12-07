//! SLREC2 conformance (Contracts `contracts/recording/slrec-v2.md` Section 16): the
//! shared vectors, vendored from Contracts into `proto/recording-conformance/`, run
//! against the Gateway's reader and writer.
//!
//! - Reader: every vector with an object reads exactly as its `expected` says.
//! - Writer: every vector with `inputs` is reproduced byte for byte, intermediates
//!   included.
//! - The vectors without an object: the RFC 9180 entry, the nonce table, key
//!   canonicalisation and the hedge tag.

mod slrec2_common;

use gateway_core::ssh::recorder::reader;
use gateway_core::ssh::recorder::slrec2::{self, aad, nonce};
use gateway_core::ssh::recorder::{hedge, hpke};
use serde_json::Value;
use sha2::{Digest, Sha256};
use slrec2_common::{cp_record, hex, keyring, parse_keys, read_vector, replay, unb64, unhex};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proto/recording-conformance"
);

fn manifest() -> Value {
    let text = std::fs::read_to_string(format!("{DIR}/slrec2-vectors.json"))
        .expect("the vendored SLREC2 vectors (scripts/vendor-contracts.sh)");
    let m: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(m["schema"], "sessionlayer.recording.slrec2.vectors/v1");
    m
}

fn object_of(v: &Value) -> Vec<u8> {
    let o = match (v.get("object_b64"), v.get("object_file")) {
        (Some(b), None) => unb64(b.as_str().unwrap()),
        (None, Some(f)) => std::fs::read(format!("{DIR}/{}", f.as_str().unwrap())).unwrap(),
        _ => panic!("{}: exactly one of object_b64 and object_file", v["name"]),
    };
    assert_eq!(
        hex(&Sha256::digest(&o)),
        v["object_sha256_hex"].as_str().unwrap(),
        "{}: object_sha256_hex",
        v["name"]
    );
    o
}

fn vectors(m: &Value) -> impl Iterator<Item = &Value> {
    m["vectors"].as_array().unwrap().iter()
}

fn kind(v: &Value) -> &str {
    v.get("kind").and_then(Value::as_str).unwrap_or("object")
}

/// Every vector is run by exactly the checks below: an unknown kind, or a set that
/// shrank, fails here rather than passing silently.
#[test]
fn every_vector_is_covered() {
    let m = manifest();
    let all: Vec<&Value> = vectors(&m).collect();
    assert_eq!(all.len(), 107, "the v2.0.0-alpha.7 set");
    let mut names = std::collections::HashSet::new();
    for v in &all {
        assert!(names.insert(v["name"].as_str().unwrap()), "unique names");
        assert!(
            matches!(
                kind(v),
                "object" | "hpke" | "nonce-table" | "kid" | "hedge-tag1" | "writer-only"
            ),
            "{}: unknown kind {}",
            v["name"],
            kind(v)
        );
    }
    assert_eq!(all.iter().filter(|v| kind(v) == "object").count(), 102);
    assert_eq!(
        all.iter()
            .filter(|v| v.get("inputs").is_some_and(|i| !i.is_null()))
            .count(),
        36,
        "35 objects and writer-unreadable"
    );
}

#[test]
fn every_vector_reads_as_expected() {
    let m = manifest();
    let keys = parse_keys(&m);
    let mut n = 0;
    for v in vectors(&m).filter(|v| kind(v) == "object") {
        let got = read_vector(&object_of(v), &keys, v);
        assert_eq!(got, v["expected"], "{}", v["name"]);
        n += 1;
    }
    assert_eq!(n, 102);
}

/// The forensic view (spec 10.5): an INCOMPLETE object that does not contradict its
/// record yields the plaintext of its verified frames up to the last complete record;
/// no other outcome yields anything.
#[test]
fn only_an_incomplete_object_yields_a_prefix_of_whole_verified_records() {
    let m = manifest();
    let keys = parse_keys(&m);
    let mut shown = Vec::new();
    for v in vectors(&m).filter(|v| kind(v) == "object") {
        let name = v["name"].as_str().unwrap();
        let names: Vec<String> = v["reader_keys"]
            .as_array()
            .map(|a| a.iter().map(|n| n.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let record = cp_record(&v["cp_record"]);
        let out = reader::read(&object_of(v), &keyring(&keys, &names), record.as_ref());
        let e = &v["expected"];
        if e["structure"] != "incomplete" || e["authenticity"] == "mismatch" {
            assert!(
                out.incomplete_prefix().is_none(),
                "{name}: a prefix for {e}"
            );
            continue;
        }
        let prefix = out
            .incomplete_prefix()
            .unwrap_or_else(|| panic!("{name}: no prefix"));
        assert_eq!(
            hex(&Sha256::digest(&out.payload[..])),
            e["payload_sha256_hex"].as_str().unwrap(),
            "{name}: the verified frames are the vector's payload"
        );
        assert!(out.payload.starts_with(prefix), "{name}");
        assert!(
            prefix.is_empty() || prefix.ends_with(b"\n"),
            "{name}: whole records"
        );
        assert!(
            !out.payload[prefix.len()..].contains(&b'\n'),
            "{name}: up to the last complete record"
        );
        shown.push(name);
    }
    assert_eq!(
        shown,
        [
            "missing-final",
            "cut-in-final",
            "cut-in-data",
            "header-only",
            "incomplete-forged"
        ]
    );
}

#[test]
fn the_writer_reproduces_every_vector_with_inputs() {
    let m = manifest();
    let keys = parse_keys(&m);
    let mut n = 0;
    for v in vectors(&m).filter(|v| v.get("inputs").is_some_and(|i| !i.is_null())) {
        let name = v["name"].as_str().unwrap();
        let r = replay(&v["inputs"], &keys);
        if kind(v) == "writer-only" {
            assert!(r.object.is_none(), "{name}: no object");
            assert_eq!(v["expected"]["object"], Value::Null);
            n += 1;
            continue;
        }
        assert_eq!(
            r.object.as_deref(),
            Some(&object_of(v)[..]),
            "{name}: object"
        );
        if let Some(want) = v.get("intermediates").filter(|i| !i.is_null()) {
            let got = r.intermediates.unwrap();
            for k in got.as_object().unwrap().keys() {
                assert_eq!(got[k], want[k], "{name}: intermediates.{k}");
            }
            assert_eq!(want["first_data_nonce_hex"], hex(&nonce(0, 0)));
        }
        n += 1;
    }
    assert_eq!(n, 36);
}

#[test]
fn hpke_rfc_keys_open_and_reproduce_the_context() {
    let m = manifest();
    let keys = parse_keys(&m);
    let v = vectors(&m).find(|v| v["name"] == "hpke-rfc-keys").unwrap();
    let d = &v["data"];
    let sk = keys[d["key"].as_str().unwrap()].private.clone().unwrap();
    let ctx = hpke::setup_base_r(
        &unhex(d["enc_hex"].as_str().unwrap()),
        &sk,
        &unhex(d["info_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(hex(&ctx.shared_secret[..]), d["shared_secret_hex"]);
    assert_eq!(hex(&ctx.key[..]), d["key_hex"]);
    assert_eq!(hex(&ctx.base_nonce), d["base_nonce_hex"]);
    let pt = ctx
        .open(b"", &unhex(d["ct_hex"].as_str().unwrap()))
        .unwrap();
    assert_eq!(hex(&pt), d["pt_hex"]);
}

#[test]
fn the_nonce_table_matches() {
    let m = manifest();
    let v = vectors(&m).find(|v| v["name"] == "frame-nonces").unwrap();
    for row in v["data"].as_array().unwrap() {
        let (i, t) = (
            row["index"].as_u64().unwrap(),
            row["type"].as_u64().unwrap() as u8,
        );
        assert_eq!(hex(&nonce(i, t)), row["nonce_hex"]);
        assert_eq!(hex(&aad(i, t)), row["aad_hex"]);
    }
}

#[test]
fn every_key_encoding_maps_to_its_kid() {
    let m = manifest();
    for (name, k) in m["keys"].as_object().unwrap() {
        let pk = slrec2::decode_customer_key(&unhex(k["public_spki_der_hex"].as_str().unwrap()))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(hex(&slrec2::kid(&pk)), k["kid_hex"], "{name}");
    }
    for v in vectors(&m).filter(|v| kind(v) == "kid") {
        let k = &m["keys"][v["data"]["key"].as_str().unwrap()];
        let pk = slrec2::decode_customer_key(&unhex(k["public_spki_der_hex"].as_str().unwrap()))
            .unwrap();
        assert_eq!(
            hex(&slrec2::kid(&pk)),
            v["data"]["kid_hex"],
            "{}",
            v["name"]
        );
    }
}

#[test]
fn the_hedge_secret_is_derived_from_the_tag1_signature() {
    let m = manifest();
    let v = vectors(&m)
        .find(|v| v["name"] == "writer-hedge-tag1")
        .unwrap();
    let d = &v["data"];
    let seed: [u8; 32] = unhex(d["sk_hedge_seed_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let gid = d["gateway_id"].as_str().unwrap();
    assert_eq!(hex(&slrec2::hedge_tag1(gid).unwrap()), d["tag1_hex"]);
    assert_eq!(
        hex(&hedge::tag1_signature(&kp, gid).unwrap()),
        d["signature_hex"]
    );
    assert_eq!(
        hex(hedge::hedge_secret(&kp, gid).unwrap().as_bytes()),
        d["hedge_secret_hex"]
    );
}
