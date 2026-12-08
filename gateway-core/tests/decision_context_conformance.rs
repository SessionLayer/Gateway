//! Runs the vendored signed-DecisionContext golden (`proto/conformance/decision-context.json`,
//! pinned by `contracts.lock`) through the Gateway's own verifier. The Control Plane checks the
//! same file from the signing side, so the two agree on the bytes, the signing input and the
//! signature encoding.

use gateway_core::decisionctx::{self, VerifyError};
use gateway_core::pb::{AccessModel, AuthorizePurpose, Capability, DecisionContext};
use prost::Message;
use serde_json::Value;

const GOLDEN: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proto/conformance/decision-context.json"
));

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn expected_context(c: &Value) -> DecisionContext {
    DecisionContext {
        node_id: c["node_id"].as_str().unwrap().into(),
        node_name: c["node_name"].as_str().unwrap().into(),
        allowed_logins: strings(&c["allowed_logins"]),
        capabilities: c["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| Capability::from_str_name(n.as_str().unwrap()).unwrap() as i32)
            .collect(),
        principal: c["principal"].as_str().unwrap().into(),
        grant_expiry_epoch_seconds: c["grant_expiry_epoch_seconds"].as_i64().unwrap(),
        policy_epoch: c["policy_epoch"].as_u64().unwrap(),
        decision_ttl_seconds: c["decision_ttl_seconds"].as_i64().unwrap(),
        gateway_id: c["gateway_id"].as_str().unwrap().into(),
        session_id: c["session_id"].as_str().unwrap().into(),
        source_address: c["source_address"].as_str().unwrap().into(),
        issued_at_epoch_seconds: c["issued_at_epoch_seconds"].as_i64().unwrap(),
        identity: c["identity"].as_str().unwrap().into(),
        identity_groups: strings(&c["identity_groups"]),
        node_labels: strings(&c["node_labels"]),
        access_model: AccessModel::from_str_name(c["access_model"].as_str().unwrap()).unwrap()
            as i32,
        idle_timeout_seconds: c["idle_timeout_seconds"].as_i64().unwrap(),
        session_deadline_epoch_seconds: c["session_deadline_epoch_seconds"].as_i64().unwrap(),
        purpose: c["purpose"]
            .as_str()
            .map(|p| AuthorizePurpose::from_str_name(p).unwrap() as i32)
            .unwrap_or_default(),
        hop_decision_id: c["hop_decision_id"].as_str().unwrap_or_default().into(),
    }
}

#[test]
fn the_gateway_verifies_the_golden_over_the_transmitted_bytes() {
    let golden: Value = serde_json::from_str(GOLDEN).expect("parse decision-context.json");
    assert_eq!(
        unhex(golden["domain_prefix_hex"].as_str().unwrap()),
        decisionctx::DOMAIN_PREFIX,
        "the domain-separation prefix"
    );
    let public_key = unhex(golden["signer_public_key_spki_der_hex"].as_str().unwrap());
    let vectors = golden["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 3);

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let transmitted = unhex(v["signed_context_hex"].as_str().unwrap());
        let signature = unhex(v["signature_der_hex"].as_str().unwrap());
        let mut signing_input = decisionctx::DOMAIN_PREFIX.to_vec();
        signing_input.extend_from_slice(&transmitted);
        assert_eq!(
            signing_input,
            unhex(v["signing_input_hex"].as_str().unwrap()),
            "{name}: signing input"
        );

        let result = decisionctx::verify_signed_context(&public_key, &transmitted, &signature);
        match v["expect"].as_str().unwrap() {
            "valid" => {
                let decoded = result.unwrap_or_else(|e| panic!("{name}: must verify, got {e:?}"));
                assert_eq!(
                    decoded,
                    expected_context(&v["context"]),
                    "{name}: decoded context"
                );
                let reencoded = decoded.encode_to_vec();
                if v["canonical"].as_bool().unwrap() {
                    assert_eq!(reencoded, transmitted, "{name}: canonical encoding");
                } else {
                    // A field no 1.x schema knows: re-encoding drops it, so a verifier that
                    // re-serialized would have refused this validly signed context.
                    assert_ne!(reencoded, transmitted, "{name}");
                    assert!(
                        decisionctx::verify_signed_context(&public_key, &reencoded, &signature)
                            .is_err(),
                        "{name}: the re-encoded bytes do not carry the signature"
                    );
                }
            }
            "bad_signature" => assert!(
                matches!(result, Err(VerifyError::BadSignature)),
                "{name}: must be refused, got {result:?}"
            ),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
