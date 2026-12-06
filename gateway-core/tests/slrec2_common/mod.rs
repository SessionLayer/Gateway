//! Shared by the SLREC2 vector generator (`examples/slrec2_vectors.rs`) and the
//! conformance test (`tests/slrec_conformance.rs`): the manifest's keys, replaying a
//! vector's writer `inputs`, the Control Plane record, and checking an outcome against
//! `expected` (spec 16.2, 16.3).

#![allow(dead_code)]

use std::collections::BTreeMap;

use base64::Engine;
use gateway_core::ssh::recorder::reader::{
    self, Authenticity, CpRecord, Keyring, Outcome, Structure,
};
use gateway_core::ssh::recorder::slrec2::{self, HedgeSecret};
use gateway_core::ssh::recorder::writer::{
    FailureMode, Finished, InjectedFailure, Params, Randomness, Unlimited, VecSink, Writer,
};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("base64")
}

/// One `keys` entry of the manifest.
pub struct KeyEntry {
    pub private: Option<p256::SecretKey>,
    pub public_spki_der: Vec<u8>,
    pub kid: [u8; 32],
}

pub fn parse_keys(manifest: &Value) -> BTreeMap<String, KeyEntry> {
    let mut out = BTreeMap::new();
    for (name, k) in manifest["keys"].as_object().expect("keys{}") {
        let private = k
            .get("private_pkcs8_der_hex")
            .and_then(Value::as_str)
            .map(|h| p256::SecretKey::from_pkcs8_der(&unhex(h)).expect("pkcs8"));
        let kid: [u8; 32] = unhex(k["kid_hex"].as_str().expect("kid_hex"))
            .try_into()
            .expect("32-byte kid");
        out.insert(
            name.clone(),
            KeyEntry {
                private,
                public_spki_der: unhex(k["public_spki_der_hex"].as_str().expect("spki")),
                kid,
            },
        );
    }
    out
}

pub fn keyring(keys: &BTreeMap<String, KeyEntry>, names: &[String]) -> Keyring {
    let mut ring = Keyring::new();
    for n in names {
        let k = keys.get(n).unwrap_or_else(|| panic!("unknown key {n}"));
        ring.insert(k.private.clone().expect("reader keys are private"));
    }
    ring
}

pub fn cp_record(v: &Value) -> Option<CpRecord> {
    if v.is_null() {
        return None;
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    Some(CpRecord {
        id: s("id"),
        status: s("status"),
        size_bytes: v.get("sizeBytes").and_then(Value::as_u64),
        content_digest: s("contentDigest"),
        hash_chain_head: s("hashChainHead"),
        kid: s("kid"),
        container_format: v
            .get("containerFormat")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// What replaying a vector's `inputs` through the writer produced.
pub struct Replayed {
    pub object: Option<Vec<u8>>,
    pub status: Option<u8>,
    pub content_digest: [u8; 32],
    pub chain_head: [u8; 32],
    pub intermediates: Option<Value>,
}

fn failure_mode(s: &str) -> FailureMode {
    match s {
        "refused" => FailureMode::Refused,
        "partial" => FailureMode::Partial,
        "unrestorable" => FailureMode::Unrestorable,
        "unreadable" => FailureMode::Unreadable,
        other => panic!("unknown sink failure mode {other}"),
    }
}

/// Runs the writer exactly as `inputs` describes (spec 16.2). The writer packs greedily
/// and takes `G` from `rng_hex`.
pub fn replay(inputs: &Value, keys: &BTreeMap<String, KeyEntry>) -> Replayed {
    let recipient = inputs["recipient"].as_str().expect("recipient");
    let spki = &keys[recipient].public_spki_der;
    let pk = p256::PublicKey::from_public_key_der(spki).expect("recipient spki");
    let rid = inputs["recording_id"].as_str().expect("recording_id");
    let counter = inputs["counter"].as_u64().expect("counter");
    let hedge = HedgeSecret::from_bytes(
        unhex(inputs["hedge_secret_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let g: [u8; 32] = unhex(inputs["rng_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let params = Params {
        frame_pt_max: inputs["frame_pt_max"].as_u64().unwrap() as u32,
        budget: inputs["budget"].as_u64().unwrap(),
    };
    let failures = inputs["sink_failures"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| InjectedFailure {
                    append: f["append"].as_u64().unwrap() as usize,
                    mode: failure_mode(f["mode"].as_str().unwrap()),
                    count: f["count"].as_u64().unwrap() as usize,
                })
                .collect()
        })
        .unwrap_or_default();
    let flush_after: Vec<u64> = inputs["flush_after_records"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_u64().unwrap()).collect())
        .unwrap_or_default();
    let fail_after = inputs["capture_failure_after_record"].as_u64();

    let mut w = Writer::open(
        &pk,
        rid,
        params,
        &hedge,
        Randomness::Injected(g),
        counter,
        VecSink::with_failures(failures),
        Unlimited,
        true,
    )
    .expect("writer opens");
    let records: Vec<Vec<u8>> = inputs["records_b64"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| unb64(r.as_str().unwrap()))
        .collect();
    for (j, r) in records.iter().enumerate() {
        if fail_after == Some(j as u64) {
            w.capture_failed();
        }
        w.push(r);
        if flush_after.contains(&(j as u64 + 1)) {
            w.timer_flush();
        }
    }
    let intermediates = w.intermediates().map(|i| {
        json!({
            "kid_hex": hex(&i.kid),
            "data_key_hex": hex(&i.data_key[..]),
            "ikm_e_hex": hex(&i.ikm_e[..]),
            "sk_e_hex": hex(&i.sk_e[..]),
            "enc_hex": hex(&i.enc),
            "info_hex": hex(&i.info),
            "shared_secret_hex": hex(&i.shared_secret[..]),
            "hpke_key_hex": hex(&i.hpke_key[..]),
            "hpke_base_nonce_hex": hex(&i.hpke_base_nonce),
        })
    });
    let (finished, _, _) = w.finish();
    match finished {
        Finished::Object(o) => {
            let mut object = o.body.clone();
            object.extend_from_slice(&o.fin);
            Replayed {
                object: Some(object),
                status: Some(o.status),
                content_digest: o.content_digest,
                chain_head: o.chain_head,
                intermediates,
            }
        }
        Finished::Failed => Replayed {
            object: None,
            status: None,
            content_digest: [0; 32],
            chain_head: [0; 32],
            intermediates,
        },
    }
}

/// The `cp_record` the Control Plane would hold for an object the writer produced.
pub fn record_for(object: &[u8], replayed: &Replayed, id: &str, kid: &[u8; 32]) -> Value {
    json!({
        "id": id,
        "status": if replayed.status == Some(slrec2::STATUS_COMPLETE) { "finalized" } else { "truncated" },
        "sizeBytes": object.len(),
        "contentDigest": slrec2::format_sha256(&Sha256::digest(object)),
        "hashChainHead": slrec2::format_sha256(&replayed.chain_head),
        "kid": hex(kid),
        "containerFormat": "slrec2",
        "objectVersionId": "",
    })
}

pub fn structure_str(s: Structure) -> &'static str {
    match s {
        Structure::Complete => "complete",
        Structure::Truncated => "truncated",
        Structure::Incomplete(_) => "incomplete",
        Structure::Invalid { .. } => "invalid",
    }
}

/// The `expected` member a reader produces for `outcome` (spec 16.2).
pub fn expected_of(outcome: &Outcome) -> Value {
    let mut e = serde_json::Map::new();
    e.insert("structure".into(), structure_str(outcome.structure).into());
    match outcome.structure {
        Structure::Incomplete(r) => {
            e.insert("incomplete_reason".into(), r.as_str().into());
        }
        Structure::Invalid { code, frame_index } => {
            e.insert("error".into(), code.as_str().into());
            if let Some(i) = frame_index {
                e.insert("error_frame_index".into(), i.into());
            }
        }
        _ => {}
    }
    let (auth, field) = match outcome.authenticity {
        Authenticity::Anchored => ("anchored", None),
        Authenticity::Unanchored => ("unanchored", None),
        Authenticity::NoAnchor => ("no_anchor", None),
        Authenticity::Mismatch(f) => ("mismatch", Some(f.as_str())),
    };
    e.insert("authenticity".into(), auth.into());
    if let Some(f) = field {
        e.insert("mismatch_field".into(), f.into());
    }
    e.insert("authenticated".into(), outcome.authenticated().into());
    if !matches!(outcome.structure, Structure::Invalid { .. }) {
        e.insert("data_frames".into(), outcome.data_frames.into());
        e.insert("pt_len".into(), (outcome.payload.len() as u64).into());
        e.insert("chain_count".into(), outcome.chain_count.into());
        e.insert("chain_head_hex".into(), hex(&outcome.chain_head).into());
        e.insert(
            "payload_sha256_hex".into(),
            hex(&Sha256::digest(&outcome.payload[..])).into(),
        );
    }
    Value::Object(e)
}

/// Reads a vector's object with its keys and record, and returns what a reader must
/// report for it.
pub fn read_vector(object: &[u8], keys: &BTreeMap<String, KeyEntry>, v: &Value) -> Value {
    let names: Vec<String> = v["reader_keys"]
        .as_array()
        .map(|a| a.iter().map(|n| n.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default();
    let ring = keyring(keys, &names);
    let record = cp_record(&v["cp_record"]);
    expected_of(&reader::read(object, &ring, record.as_ref()))
}
