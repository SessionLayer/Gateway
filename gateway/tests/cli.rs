//! Runs the shipped `sessionlayer-gateway` binary and asserts on its version
//! surface: `--version`, `--version-json` and the static `health` self-report.

use std::process::Command;

use gateway_core::{agent, version};

const BIN: &str = env!("CARGO_BIN_EXE_sessionlayer-gateway");

fn stdout_of(args: &[&str]) -> String {
    let out = Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn sessionlayer-gateway");
    assert!(
        out.status.success(),
        "sessionlayer-gateway {args:?} exited {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 stdout")
}

fn range(min: (u32, u32), max: (u32, u32)) -> String {
    format!("{}.{} - {}.{}", min.0, min.1, max.0, max.1)
}

#[test]
fn version_json_prints_the_v1_version_descriptor() {
    let printed: serde_json::Value =
        serde_json::from_str(&stdout_of(&["--version-json"])).expect("JSON on stdout");
    assert_eq!(
        printed,
        serde_json::to_value(version::version_info()).unwrap()
    );
    assert_eq!(printed["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn version_json_wins_over_a_subcommand() {
    let printed: serde_json::Value =
        serde_json::from_str(&stdout_of(&["health", "--version-json"])).expect("JSON on stdout");
    assert_eq!(printed["component"], "SessionLayer Gateway");
    assert!(printed.get("status").is_none(), "printed the health report");
}

#[test]
fn version_names_the_binary_and_both_protocol_ranges() {
    let short = stdout_of(&["-V"]);
    assert_eq!(
        short.trim_end(),
        format!("sessionlayer-gateway {}", env!("CARGO_PKG_VERSION"))
    );

    let long = stdout_of(&["--version"]);
    let mut lines = long.lines();
    assert_eq!(lines.next(), Some(short.trim_end()));
    let grpc = range(version::PROTOCOL_MIN, version::PROTOCOL_MAX);
    let wire = range(agent::WIRE_PROTOCOL_MIN, agent::WIRE_PROTOCOL_MAX);
    assert!(
        long.contains(&format!("grpc-protocol:  {grpc} ")),
        "--version does not state the gRPC range {grpc}: {long}"
    );
    assert!(
        long.contains(&format!("wire-protocol:  {wire} ")),
        "--version does not state the wire range {wire}: {long}"
    );
}

#[test]
fn health_is_a_static_self_report() {
    let printed: serde_json::Value =
        serde_json::from_str(&stdout_of(&["health"])).expect("JSON on stdout");
    assert_eq!(printed["status"], "ok");
    assert_eq!(printed["semver"], env!("CARGO_PKG_VERSION"));
}
