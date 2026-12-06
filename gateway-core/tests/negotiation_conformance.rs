//! Runs the vendored negotiation vectors through the Gateway's own negotiation code: the CP gRPC
//! plane (`proto/conformance/grpc-negotiation-vectors.json`) and the Agent<->Gateway wire
//! (`proto/wire-conformance/negotiation-vectors.json`). Both files are pinned by
//! `contracts.lock`; their README in the Contracts repo states what each consumer asserts.

use gateway_core::pb::{ComponentInfo, ProtocolVersion};
use gateway_core::{agent, handshake, version};
use serde_json::Value;

const GRPC: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proto/conformance/grpc-negotiation-vectors.json"
));

const WIRE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../proto/wire-conformance/negotiation-vectors.json"
));

type Version = (u32, u32);

fn parse_version(s: &str) -> Version {
    let (major, minor) = s.split_once('.').expect("MAJOR.MINOR");
    (major.parse().unwrap(), minor.parse().unwrap())
}

fn range(v: &Value) -> (Version, Version) {
    (
        parse_version(v["min"].as_str().unwrap()),
        parse_version(v["max"].as_str().unwrap()),
    )
}

/// `"0.0"` in a vector stands for "unset".
fn optional(v: Version) -> Option<ProtocolVersion> {
    (v != (0, 0)).then_some(ProtocolVersion {
        major: v.0,
        minor: v.1,
    })
}

fn info(r: (Version, Version)) -> ComponentInfo {
    ComponentInfo {
        protocol_min: optional(r.0),
        protocol_max: optional(r.1),
        ..ComponentInfo::default()
    }
}

fn expected(v: &Value) -> Option<Version> {
    match v.as_str().unwrap() {
        "reject" => None,
        s => Some(parse_version(s)),
    }
}

fn rows<'a>(doc: &'a Value, key: &str) -> &'a [Value] {
    let rows = doc[key].as_array().unwrap_or_else(|| panic!("{key}[]"));
    assert!(!rows.is_empty(), "{key}[] is empty");
    rows
}

fn find<'a>(rows: &'a [Value], endpoint: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["endpoint"] == endpoint)
        .unwrap_or_else(|| panic!("no advertised row for {endpoint}"))
}

#[test]
fn grpc_advertisement_window_and_resolution_match_the_vectors() {
    let doc: Value = serde_json::from_str(GRPC).expect("parse grpc-negotiation-vectors.json");
    assert_eq!(doc["protocol"], "controlplane-grpc");

    let ours = find(rows(&doc, "advertised"), "gateway");
    assert_eq!(
        version::advertised_range(&version::component_info()),
        range(&ours["expect"]),
        "{}: the Gateway's gRPC advertisement",
        ours["name"]
    );

    let current = version::format_version(&version::protocol_version(version::PROTOCOL_MAX));
    let window = rows(&doc, "window")
        .iter()
        .find(|r| r["current"] == current.as_str())
        .unwrap_or_else(|| panic!("no window row for the Gateway's current {current}"));
    assert_eq!(
        version::PROTOCOL_MIN,
        parse_version(window["expect_min"].as_str().unwrap()),
        "{}: protocol_min at {current}",
        window["name"]
    );

    for r in rows(&doc, "resolve") {
        let (a, b) = (range(&r["a"]), range(&r["b"]));
        let want = expected(&r["expect"]);
        assert_eq!(
            version::resolve_common_version(a.0, a.1, b.0, b.1),
            want,
            "{}",
            r["name"]
        );
        assert_eq!(
            version::resolve_common_version(b.0, b.1, a.0, a.1),
            want,
            "{} (swapped)",
            r["name"]
        );
    }

    for r in rows(&doc, "client_checks") {
        let own = range(&r["own"]);
        let selected = optional(parse_version(r["selected"].as_str().unwrap()));
        let accepted = handshake::selection_is_acceptable(own.0, own.1, selected.as_ref());
        assert_eq!(
            accepted,
            r["expect"] == "accept",
            "{}: selected {}",
            r["name"],
            r["selected"]
        );
    }
}

#[test]
fn wire_advertisement_and_resolution_match_the_vectors() {
    let doc: Value = serde_json::from_str(WIRE).expect("parse negotiation-vectors.json");
    assert_eq!(doc["protocol"], "agent-gateway-wire");

    let ours = find(rows(&doc, "advertised"), "gateway");
    let wire = version::advertised_range(&agent::wire_component_info());
    assert_eq!(
        wire,
        range(&ours["expect"]),
        "{}: the Gateway's wire advertisement",
        ours["name"]
    );

    for r in rows(&doc, "resolve") {
        let (a, b) = (range(&r["a"]), range(&r["b"]));
        let want = expected(&r["expect"]);
        assert_eq!(
            version::resolve_common_version(a.0, a.1, b.0, b.1),
            want,
            "{}",
            r["name"]
        );
        assert_eq!(
            version::resolve_common_version(b.0, b.1, a.0, a.1),
            want,
            "{} (swapped)",
            r["name"]
        );
        // Where one side is our own wire range, the HELLO answer must agree.
        for (agent_side, gateway_side) in [(a, b), (b, a)] {
            if gateway_side == wire {
                assert_eq!(
                    agent::server::negotiate(&info(agent_side)),
                    want,
                    "{}: the HELLO answer",
                    r["name"]
                );
            }
        }
    }
}
