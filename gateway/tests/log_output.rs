//! Runs the shipped `sessionlayer-gateway` daemon with its log going to a pipe,
//! which is what journald, a container runtime and a log shipper all give it, and
//! reads the first event it logs.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_sessionlayer-gateway");
const FIRST_EVENT: &str = "SessionLayer Gateway starting";

/// The daemon's `SessionLayer Gateway starting` line, read off a pipe. The
/// daemon is stopped once it is read.
fn first_event(env: &[(&str, &str)]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gateway.json");
    let body = serde_json::json!({
        "data_dir": dir.path().join("data"),
        "ssh": {
            "listen_addr": "127.0.0.1:0",
            "recorder": { "require_https": false }
        }
    });
    std::fs::write(&config, body.to_string()).unwrap();

    let mut cmd = Command::new(BIN);
    cmd.arg("--config")
        .arg(&config)
        .env("RUST_LOG", "info")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (name, value) in env {
        cmd.env(name, value);
    }
    let mut child = cmd.spawn().expect("spawn sessionlayer-gateway");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains(FIRST_EVENT) {
                let _ = tx.send(line);
                return;
            }
        }
    });
    let line = rx.recv_timeout(Duration::from_secs(30));
    let _ = child.kill();
    let _ = child.wait();
    line.unwrap_or_else(|_| panic!("the daemon never logged {FIRST_EVENT:?}"))
}

#[test]
fn a_log_written_to_a_pipe_carries_no_ansi_escapes() {
    let line = first_event(&[]);
    assert!(!line.contains('\x1b'), "escape sequences in {line:?}");
    assert!(
        line.contains(" semver=") && line.contains(" cp_mtls_endpoint="),
        "field names are not plain in {line:?}"
    );
}

#[test]
fn clicolor_force_turns_colour_on_when_no_terminal_would() {
    let line = first_event(&[("CLICOLOR_FORCE", "1")]);
    assert!(line.contains("\x1b["), "no colour in {line:?}");
}
