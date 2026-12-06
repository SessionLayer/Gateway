use std::sync::Arc;
use std::time::Duration;

use crate::support::docker::start_seaweedfs;
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{
    BreakGlassConfig, DeviceFlowConfig, InnerLegServerConfig, MidSessionExpiryMode, RecorderConfig,
    SshServerConfig,
};
use gateway_core::pb::{KeySealAlgorithm, RecordingStatus};
use gateway_core::ssh;
use gateway_core::ssh::handler::{ConnState, SshHandler};
use gateway_core::ssh::locks::{LockBindings, LockSet};
use getrandom::SysRng;
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use rand_core::UnwrapErr;
use russh::server::{Auth, Handler, SkAssertion};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use testcontainers::core::{ExecCommand, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, ImageExt};

const CLIENT_IMAGE: &str = "sessionlayer-gw-sshclient";
const CLIENT_TAG: &str = "test";
const NODE_IMAGE: &str = "sessionlayer-gw-testnode";
const NODE_TAG: &str = "test";
const NODE_ID: &str = "node-bg";

const RECORDING_UNAVAILABLE: &str = "recording unavailable";

fn make_sk_ecdsa_pubkey() -> russh::keys::PublicKey {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let secret = p256::SecretKey::generate();
    let point = secret.public_key().to_sec1_point(false); // uncompressed SEC1
    let mut blob = Vec::new();
    push_ssh_string(&mut blob, b"sk-ecdsa-sha2-nistp256@openssh.com");
    push_ssh_string(&mut blob, b"nistp256");
    push_ssh_string(&mut blob, point.as_bytes());
    push_ssh_string(&mut blob, b"ssh:"); // FIDO application
    russh::keys::PublicKey::from_bytes(&blob).expect("valid sk-ecdsa public key blob")
}

fn push_ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// OpenSSH's own `sk-ssh-ed25519` test key (`regress/unittests/sshkey/testdata/
/// ed25519_sk1.pub`, openssh-portable 10.0p1).
fn sk_ed25519_pubkey() -> russh::keys::PublicKey {
    russh::keys::PublicKey::from_openssh(
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDo=",
    )
    .expect("valid sk-ssh-ed25519 public key")
}

/// What russh hands the handler for a security-key signature, once verified.
fn assertion(flags: u8) -> Option<SkAssertion> {
    Some(SkAssertion { flags, counter: 1 })
}

/// User presence and user verification: what a break-glass signature must assert.
const UP_UV: u8 = SkAssertion::USER_PRESENT | SkAssertion::USER_VERIFIED;

#[tokio::test]
async fn sk_ecdsa_publickey_resolves_to_break_glass() {
    let cp = MockCp::start().await;
    let config = Arc::new(SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 30,
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;

    let sk = make_sk_ecdsa_pubkey();
    cp.register_break_glass_key(sk.to_bytes().unwrap(), "breakglass-admin", &["deploy"]);

    let conn = Arc::new(ConnState::default());
    let mut handler = SshHandler::new(deps, "10.9.9.9".parse().unwrap(), conn);

    let auth = handler
        .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, assertion(UP_UV))
        .await
        .expect("auth_publickey");
    assert!(
        matches!(auth, Auth::Accept),
        "a registered break-glass sk-ecdsa key must authenticate"
    );
    assert_eq!(
        cp.breakglass_token_count(),
        1,
        "the CP minted exactly one single-use break-glass token"
    );

    let other = make_sk_ecdsa_pubkey();
    let auth2 = handler
        .auth_publickey_with_sk_assertion("deploy%node-bg", &other, assertion(UP_UV))
        .await
        .expect("auth_publickey");
    assert!(
        matches!(auth2, Auth::Reject { .. }),
        "an unregistered sk-ecdsa key must degrade, not authenticate"
    );
    assert_eq!(
        cp.breakglass_token_count(),
        1,
        "no extra token is minted for an unresolved key (fail closed)"
    );
}

/// A registered break-glass key and an unregistered one must cost the SAME number of CP
/// round-trips. Resolving the pin only after a break-glass miss made the registered case
/// answer in one RPC and the unregistered case in two, so anyone holding a security key's
/// private material could learn by latency alone whether it is provisioned for emergency
/// access -- without tripping the alert path that makes break-glass probing visible.
///
/// Asserts the RPC COUNT, not the auth outcome: the outcomes already differ (that is the
/// point of authentication), so a test that only checked accept-vs-reject would pass
/// against the leaking implementation.
#[tokio::test]
async fn break_glass_probe_costs_the_same_rpcs_whether_or_not_the_key_is_registered() {
    async fn rpcs_for(registered: bool) -> (usize, usize) {
        let cp = MockCp::start().await;
        let config = Arc::new(SshServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            login_grace_secs: 30,
            ..Default::default()
        });
        let deps = crate::support::outer_leg_deps(&cp, config).await;
        let sk = make_sk_ecdsa_pubkey();
        if registered {
            cp.register_break_glass_key(sk.to_bytes().unwrap(), "breakglass-admin", &["deploy"]);
        }
        let conn = Arc::new(ConnState::default());
        let mut handler = SshHandler::new(deps, "10.9.9.9".parse().unwrap(), conn);
        let _ = handler
            .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, assertion(UP_UV))
            .await;
        cp.auth_rpc_counts()
    }

    let hit = rpcs_for(true).await;
    let miss = rpcs_for(false).await;
    assert_eq!(
        hit, miss,
        "a registered break-glass key cost {hit:?} (resolve_pin, resolve_breakglass_key) \
         RPCs and an unregistered one cost {miss:?}; the difference is a timing oracle \
         disclosing which security keys are provisioned for break-glass"
    );
}

#[tokio::test]
async fn sk_ecdsa_non_breakglass_key_falls_through_to_pin() {
    let cp = MockCp::start().await;
    let config = Arc::new(SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 30,
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;

    let sk = make_sk_ecdsa_pubkey();
    let fp = sk.fingerprint(russh::keys::HashAlg::Sha256).to_string();
    cp.register_pin(&fp, "alice", &["deploy"]);

    let conn = Arc::new(ConnState::default());
    let mut handler = SshHandler::new(deps, "10.9.9.10".parse().unwrap(), conn);
    let auth = handler
        .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, assertion(UP_UV))
        .await
        .expect("auth_publickey");
    assert!(
        matches!(auth, Auth::Accept),
        "a normal sk-ecdsa pin user must authenticate via the pin path (break-glass falls through)"
    );
    assert_eq!(
        cp.breakglass_token_count(),
        0,
        "a non-break-glass sk key mints NO break-glass token"
    );
}

/// FR-ACC-6 / Q-8=a: a registered break-glass key whose verified signature does not
/// assert both user presence and user verification is no break-glass login, even when
/// the Control Plane answers with a token (MockCp mints for any registered key, as a
/// Control Plane older than the flags rule would). The Control Plane is still asked,
/// once, with the signature's flags, so it can audit and alert on a registered key
/// used without its PIN or touch.
#[tokio::test]
async fn break_glass_without_user_presence_and_verification_is_refused_and_reported() {
    for (case, sk_assertion, pin_calls) in [
        // UP alone: the pin path still runs, alongside the report.
        (
            "touch without PIN (the sk-dummy default)",
            assertion(SkAssertion::USER_PRESENT),
            1,
        ),
        // No UP: refused like any security key without a touch; no pin lookup.
        (
            "PIN without touch",
            assertion(SkAssertion::USER_VERIFIED),
            0,
        ),
        ("no flags", assertion(0), 0),
        ("not a security-key signature", None, 0),
    ] {
        let cp = MockCp::start().await;
        let config = Arc::new(SshServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            login_grace_secs: 30,
            ..Default::default()
        });
        let deps = crate::support::outer_leg_deps(&cp, config).await;
        let sk = make_sk_ecdsa_pubkey();
        cp.register_break_glass_key(sk.to_bytes().unwrap(), "breakglass-admin", &["deploy"]);
        let conn = Arc::new(ConnState::default());
        let mut handler = SshHandler::new(deps, "10.9.9.11".parse().unwrap(), conn);

        let auth = handler
            .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, sk_assertion)
            .await
            .expect("auth_publickey");
        assert!(matches!(auth, Auth::Reject { .. }), "{case}: refused");
        assert_eq!(
            cp.auth_rpc_counts(),
            (pin_calls, 1),
            "{case}: one break-glass report to the CP"
        );
        assert_eq!(
            cp.breakglass_sk_flags_seen(),
            vec![sk_assertion.map(|a| u32::from(a.flags))],
            "{case}: the report carries the signature's flags"
        );
        assert_eq!(
            cp.breakglass_activation_count(),
            0,
            "{case}: nothing activated"
        );
    }
}

/// The report for a key without user verification costs what a verified break-glass
/// attempt costs, whether or not the key is registered.
#[tokio::test]
async fn an_unverified_break_glass_report_costs_the_same_whether_or_not_registered() {
    async fn rpcs_for(registered: bool) -> (usize, usize) {
        let cp = MockCp::start().await;
        let config = Arc::new(SshServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            login_grace_secs: 30,
            ..Default::default()
        });
        let deps = crate::support::outer_leg_deps(&cp, config).await;
        let sk = make_sk_ecdsa_pubkey();
        if registered {
            cp.register_break_glass_key(sk.to_bytes().unwrap(), "breakglass-admin", &["deploy"]);
        }
        let conn = Arc::new(ConnState::default());
        let mut handler = SshHandler::new(deps, "10.9.9.16".parse().unwrap(), conn);
        let _ = handler
            .auth_publickey_with_sk_assertion(
                "deploy%node-bg",
                &sk,
                assertion(SkAssertion::USER_PRESENT),
            )
            .await;
        cp.auth_rpc_counts()
    }
    assert_eq!(rpcs_for(true).await, rpcs_for(false).await);
    assert_eq!(
        rpcs_for(false).await,
        (1, 1),
        "the same two calls a verified attempt makes"
    );
}

#[tokio::test]
async fn sk_ed25519_publickey_resolves_to_break_glass() {
    let cp = MockCp::start().await;
    let config = Arc::new(SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 30,
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;
    let sk = sk_ed25519_pubkey();
    cp.register_break_glass_key(sk.to_bytes().unwrap(), "breakglass-admin", &["deploy"]);
    let conn = Arc::new(ConnState::default());
    let mut handler = SshHandler::new(deps, "10.9.9.12".parse().unwrap(), conn);

    let auth = handler
        .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, assertion(UP_UV))
        .await
        .expect("auth_publickey");
    assert!(
        matches!(auth, Auth::Accept),
        "a registered break-glass sk-ed25519 key with UP and UV must authenticate"
    );
    assert_eq!(cp.breakglass_token_count(), 1);
    assert_eq!(
        cp.breakglass_sk_flags_seen(),
        vec![Some(u32::from(UP_UV))],
        "the Control Plane is told the flags it mints on"
    );
}

/// The user-verification rule is break-glass's. A security key pinned for an ordinary
/// user keeps working on a touch alone, as it does with sshd's defaults.
#[tokio::test]
async fn a_pinned_security_key_needs_no_user_verification() {
    let cp = MockCp::start().await;
    let config = Arc::new(SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 30,
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;
    let sk = make_sk_ecdsa_pubkey();
    let fp = sk.fingerprint(russh::keys::HashAlg::Sha256).to_string();
    cp.register_pin(&fp, "alice", &["deploy"]);
    let conn = Arc::new(ConnState::default());
    let mut handler = SshHandler::new(deps, "10.9.9.13".parse().unwrap(), conn);

    let auth = handler
        .auth_publickey_with_sk_assertion(
            "deploy%node-bg",
            &sk,
            assertion(SkAssertion::USER_PRESENT),
        )
        .await
        .expect("auth_publickey");
    assert!(matches!(auth, Auth::Accept), "the pin path is unchanged");
    assert_eq!(cp.breakglass_token_count(), 0);
}

/// sshd's default for every security key, on every path: the signature must assert
/// user presence. A pinned security key signed with no touch (flags 0x00, what
/// `-O no-touch-required` produces), with only user verification, or with no
/// assertion at all is refused before any Control Plane call.
#[tokio::test]
async fn a_pinned_security_key_without_user_presence_is_refused() {
    for (case, sk_assertion) in [
        ("no flags (no-touch-required)", assertion(0)),
        ("PIN without touch", assertion(SkAssertion::USER_VERIFIED)),
        ("no assertion", None),
    ] {
        let cp = MockCp::start().await;
        let config = Arc::new(SshServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            login_grace_secs: 30,
            ..Default::default()
        });
        let deps = crate::support::outer_leg_deps(&cp, config).await;
        let sk = make_sk_ecdsa_pubkey();
        let fp = sk.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        cp.register_pin(&fp, "alice", &["deploy"]);
        let conn = Arc::new(ConnState::default());
        let mut handler = SshHandler::new(deps, "10.9.9.14".parse().unwrap(), conn);

        let auth = handler
            .auth_publickey_with_sk_assertion("deploy%node-bg", &sk, sk_assertion)
            .await
            .expect("auth_publickey");
        assert!(matches!(auth, Auth::Reject { .. }), "{case}: refused");
        assert_eq!(
            cp.auth_rpc_counts(),
            (0, 1),
            "{case}: the pin is never resolved; one break-glass report"
        );
    }
}

/// The same rule for a user certificate whose certified key is a security key.
#[tokio::test]
async fn an_sk_user_certificate_without_user_presence_is_refused() {
    let cp = MockCp::start().await;
    let config = Arc::new(SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 30,
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;
    let sk = make_sk_ecdsa_pubkey();
    let cert = russh::keys::Certificate::from_openssh(&cp.sign_user_cert(
        &sk.to_openssh().unwrap(),
        "alice",
        &["deploy"],
        600,
    ))
    .expect("an sk-ecdsa user certificate");

    for (case, sk_assertion) in [("no flags", assertion(0)), ("no assertion", None)] {
        let conn = Arc::new(ConnState::default());
        let mut handler = SshHandler::new(deps.clone(), "10.9.9.15".parse().unwrap(), conn);
        let auth = handler
            .auth_openssh_certificate_with_sk_assertion("deploy%node-bg", &cert, sk_assertion)
            .await
            .expect("auth_openssh_certificate");
        assert!(matches!(auth, Auth::Reject { .. }), "{case}: refused");
    }

    // Positive control: the same certificate signed with a touch resolves.
    let conn = Arc::new(ConnState::default());
    let mut handler = SshHandler::new(deps, "10.9.9.15".parse().unwrap(), conn);
    let auth = handler
        .auth_openssh_certificate_with_sk_assertion(
            "deploy%node-bg",
            &cert,
            assertion(SkAssertion::USER_PRESENT),
        )
        .await
        .expect("auth_openssh_certificate");
    assert!(
        matches!(auth, Auth::Accept),
        "a touched sk certificate login resolves"
    );
}

fn ensure_docker_host() {
    if std::env::var_os("DOCKER_HOST").is_some() {
        return;
    }
    if let Ok(out) = std::process::Command::new("docker")
        .args([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])
        .output()
    {
        let host = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !host.is_empty() {
            std::env::set_var("DOCKER_HOST", host);
        }
    }
}

async fn build_image(subdir: &str, tag: &str) -> anyhow::Result<()> {
    ensure_docker_host();
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("tests/fixtures")
        .join(subdir);
    anyhow::ensure!(dir.is_dir(), "fixture missing: {}", dir.display());
    let tag = tag.to_string();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("docker")
            .args(["build", "-t", &tag])
            .arg(&dir)
            .output()
    })
    .await??;
    anyhow::ensure!(
        out.status.success(),
        "docker build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

async fn build_images() -> anyhow::Result<()> {
    build_image("ssh-client", &format!("{CLIENT_IMAGE}:{CLIENT_TAG}")).await?;
    build_image("sshd", &format!("{NODE_IMAGE}:{NODE_TAG}")).await?;
    Ok(())
}

struct KeyMat {
    private_openssh: String,
    public_line: String,
    public_wire: Vec<u8>,
    fingerprint: String,
}

fn gen_key(alg: Algorithm) -> KeyMat {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), alg).unwrap();
    KeyMat {
        private_openssh: key.to_openssh(LineEnding::LF).unwrap().to_string(),
        public_line: key.public_key().to_openssh().unwrap(),
        public_wire: key.public_key().to_bytes().unwrap(),
        fingerprint: key
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string(),
    }
}

fn customer_keypair() -> Vec<u8> {
    let secret = p256::SecretKey::generate();
    secret
        .public_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

async fn start_node(
    cp: &MockCp,
    host_key: &KeyMat,
) -> anyhow::Result<(ContainerAsync<GenericImage>, u16)> {
    let node = GenericImage::new(NODE_IMAGE, NODE_TAG)
        .with_wait_for(WaitFor::message_on_stderr("Server listening on"))
        .with_startup_timeout(Duration::from_secs(120))
        .with_env_var("TRUSTED_USER_CA", cp.session_ca_public_line())
        .with_copy_to(
            CopyTargetOptions::new("/etc/ssh/ssh_host_ed25519_key").with_mode(0o600),
            host_key.private_openssh.clone().into_bytes(),
        )
        .with_copy_to(
            CopyTargetOptions::new("/etc/ssh/ssh_host_ed25519_key.pub").with_mode(0o644),
            host_key.public_line.clone().into_bytes(),
        )
        .start()
        .await?;
    let port = node.get_host_port_ipv4(22).await?;
    Ok((node, port))
}

async fn start_gateway(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let connector = Arc::new(ssh::connector::AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps =
        crate::support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Real)
            .await;
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx)
}

/// A Gateway config carrying the caller's recorder, with `require_https=false`
/// for the plain-http object-store E2E. Callers pass a non-strict recorder to prove
/// break-glass forces strict on top of it.
fn gw_config(recorder: RecorderConfig) -> SshServerConfig {
    let recorder = RecorderConfig {
        require_https: false,
        ..recorder
    };
    SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs: 60,
        device_flow: DeviceFlowConfig {
            heartbeat_interval_secs: 1,
            poll_timeout_secs: 20,
        },
        inner: InnerLegServerConfig {
            connect_timeout_secs: 4,
            handshake_timeout_secs: 8,
            max_session_idle_secs: 120,
            ..Default::default()
        },
        recorder,
        break_glass: BreakGlassConfig {
            enabled: true,
            mid_session_expiry: MidSessionExpiryMode::HardKill,
        },
        ..Default::default()
    }
}

async fn client_container() -> ContainerAsync<GenericImage> {
    GenericImage::new(CLIENT_IMAGE, CLIENT_TAG)
        .with_network("host")
        .with_startup_timeout(Duration::from_secs(60))
        .with_copy_to(
            CopyTargetOptions::new("/askpass.sh").with_mode(0o755),
            b"#!/bin/sh\necho \"$SL_CODE\"\n".to_vec(),
        )
        .start()
        .await
        .expect("start ssh-client container")
}

async fn client_container_with_pin(pin: &KeyMat) -> ContainerAsync<GenericImage> {
    GenericImage::new(CLIENT_IMAGE, CLIENT_TAG)
        .with_network("host")
        .with_startup_timeout(Duration::from_secs(60))
        .with_copy_to(
            CopyTargetOptions::new("/root/pin_key").with_mode(0o600),
            pin.private_openssh.clone().into_bytes(),
        )
        .start()
        .await
        .expect("start ssh-client container")
}

fn pin_ssh(port: u16, target: &str, command: &str) -> Vec<String> {
    pin_ssh_with_key(port, "/root/pin_key", target, command)
}

fn pin_ssh_with_key(port: u16, key_path: &str, target: &str, command: &str) -> Vec<String> {
    let mut a = vec![
        "ssh".into(),
        "-p".into(),
        port.to_string(),
        "-i".into(),
        key_path.into(),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "PreferredAuthentications=publickey".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "UserKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "ConnectTimeout=30".into(),
        format!("{target}@127.0.0.1"),
    ];
    if !command.is_empty() {
        a.push(command.into());
    }
    a
}

async fn ssh_exec(
    container: &ContainerAsync<GenericImage>,
    args: Vec<String>,
    env: Vec<(String, String)>,
) -> (Option<i64>, String, String) {
    let mut cmd = ExecCommand::new(args);
    if !env.is_empty() {
        cmd = cmd.with_env_vars(env);
    }
    let mut res = container.exec(cmd).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

fn ki_ssh(port: u16, target: &str, command: &str) -> Vec<String> {
    let mut a = vec![
        "ssh".into(),
        "-p".into(),
        port.to_string(),
        "-o".into(),
        "PreferredAuthentications=keyboard-interactive".into(),
        "-o".into(),
        "NumberOfPasswordPrompts=1".into(),
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "UserKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "ConnectTimeout=30".into(),
        format!("{target}@127.0.0.1"),
    ];
    if !command.is_empty() {
        a.push(command.into());
    }
    a
}

fn code_env(code: &str) -> Vec<(String, String)> {
    vec![
        ("SSH_ASKPASS".into(), "/askpass.sh".into()),
        ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
        ("SL_CODE".into(), code.into()),
    ]
}

fn wire_node(cp: &MockCp, host_key: &KeyMat, node_port: u16) {
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);
}

async fn await_finalized(cp: &MockCp) -> gateway_core::pb::FinalizeRecordingRequest {
    for _ in 0..80 {
        if let Some(f) = cp.finalized_recordings().into_iter().next() {
            return f;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("the recording was never finalized");
}

//
// The client image bakes OpenSSH's `sk-dummy.so` - a virtual FIDO2 authenticator
// - so a genuine `ecdsa-sk` key is enrolled and the stock `ssh` client produces a
// REAL FIDO possession signature. russh verifies that signature server-side, then
// hands the handler its FIDO flags, and the key resolves as a break-glass
// credential only if they assert user presence AND user verification. sk-dummy
// signs with exactly the flags the key was enrolled with (sk-dummy.c:
// `response->flags = flags`) and never asks for a PIN, so each enrolment option is
// a deterministic flag set. This is the primary break-glass auth path end-to-end.

const SK_PROVIDER: &str = "/usr/local/lib/sk-dummy.so";

#[tokio::test]
async fn sk_ecdsa_fido2_break_glass_session_e2e() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    // NO standing dp_rule grant: break-glass is the always-available override path.
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container().await;

    // Enroll a REAL FIDO2 ecdsa-sk key with the virtual authenticator, as a
    // break-glass key must be: `-O verify-required`, touch-required (no
    // `-O no-touch-required`). Its signatures assert UP and UV (flags 0x05).
    let (code, _out, stderr) = ssh_exec(
        &client,
        vec![
            "ssh-keygen".into(),
            "-t".into(),
            "ecdsa-sk".into(),
            "-O".into(),
            "verify-required".into(),
            "-w".into(),
            SK_PROVIDER.into(),
            "-N".into(),
            String::new(),
            "-f".into(),
            "/root/sk_key".into(),
        ],
        vec![],
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the software SK provider must enroll a verify-required ecdsa-sk key; stderr={stderr}"
    );

    let (code, pub_line, _e) = ssh_exec(
        &client,
        vec!["cat".into(), "/root/sk_key.pub".into()],
        vec![],
    )
    .await;
    assert_eq!(code, Some(0), "read the enrolled sk public key");
    let sk_pub = ssh_key::PublicKey::from_openssh(pub_line.trim())?;
    assert_eq!(
        sk_pub.algorithm(),
        Algorithm::SkEcdsaSha2NistP256,
        "a genuine sk-ecdsa-sha2-nistp256@openssh.com key"
    );
    cp.register_break_glass_key(sk_pub.to_bytes()?, "breakglass-admin", &["deploy"]);

    // NEGATIVE: the registered break-glass PUBLIC key is listable, so possession
    // of the FIDO private key must be REQUIRED. Offer the same key but with a BROKEN
    // provider so the client cannot produce a FIDO assertion → russh never receives a
    // valid signature → auth fails → NO break-glass session, NO activation. (Possession
    // is enforced by russh before auth_publickey; see the handler comment.)
    let (neg_code, neg_out, _neg_err) = ssh_exec(
        &client,
        vec![
            "ssh".into(),
            "-p".into(),
            gw_port.to_string(),
            "-i".into(),
            "/root/sk_key".into(),
            "-o".into(),
            "SecurityKeyProvider=/nonexistent/no-provider.so".into(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-o".into(),
            "PreferredAuthentications=publickey".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "StrictHostKeyChecking=no".into(),
            "-o".into(),
            "UserKnownHostsFile=/dev/null".into(),
            "-o".into(),
            "ConnectTimeout=30".into(),
            "deploy%node-bg@127.0.0.1".into(),
            "echo SHOULD_NOT_RUN".into(),
        ],
        vec![],
    )
    .await;
    assert_ne!(
        neg_code,
        Some(0),
        "a break-glass sk key with no valid FIDO assertion must be rejected"
    );
    assert!(
        !neg_out.contains("SHOULD_NOT_RUN"),
        "no session without possession"
    );
    assert_eq!(
        cp.breakglass_activation_count(),
        0,
        "no FIDO assertion → russh rejects → no Authorize → no activation"
    );

    let (code, stdout, stderr) = ssh_exec(
        &client,
        vec![
            "ssh".into(),
            "-p".into(),
            gw_port.to_string(),
            "-i".into(),
            "/root/sk_key".into(),
            "-o".into(),
            format!("SecurityKeyProvider={SK_PROVIDER}"),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-o".into(),
            "PreferredAuthentications=publickey".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "StrictHostKeyChecking=no".into(),
            "-o".into(),
            "UserKnownHostsFile=/dev/null".into(),
            "-o".into(),
            "ConnectTimeout=30".into(),
            "deploy%node-bg@127.0.0.1".into(),
            "echo FIDO2_BREAK_GLASS_OK".into(),
        ],
        vec![],
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the FIDO2 sk-ecdsa break-glass session must run; stderr={stderr}"
    );
    assert!(
        stdout.contains("FIDO2_BREAK_GLASS_OK"),
        "the break-glass session runs on the node; stdout={stdout}"
    );

    assert_eq!(
        cp.breakglass_activations(),
        vec![("breakglass-admin".to_string(), NODE_ID.to_string())],
        "the FIDO2 break-glass use is recorded as an activation"
    );
    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "break-glass forces strict → the FIDO2 session is recorded"
    );
    assert!(fin.byte_len > 0);

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

/// Enroll a key on sk-dummy with the given `-O` options and return its public key.
async fn enroll_sk(
    client: &ContainerAsync<GenericImage>,
    key_type: &str,
    options: &[&str],
    path: &str,
) -> anyhow::Result<ssh_key::PublicKey> {
    let mut argv: Vec<String> = vec!["ssh-keygen".into(), "-t".into(), key_type.into()];
    for option in options {
        argv.push("-O".into());
        argv.push((*option).into());
    }
    argv.extend(
        ["-w", SK_PROVIDER, "-N", "", "-f", path]
            .iter()
            .map(|a| (*a).to_string()),
    );
    let (code, _out, stderr) = ssh_exec(client, argv, vec![]).await;
    anyhow::ensure!(
        code == Some(0),
        "sk-dummy must enroll {key_type} {options:?}; stderr={stderr}"
    );
    let (code, pub_line, _e) =
        ssh_exec(client, vec!["cat".into(), format!("{path}.pub")], vec![]).await;
    anyhow::ensure!(code == Some(0), "read {path}.pub");
    Ok(ssh_key::PublicKey::from_openssh(pub_line.trim())?)
}

fn sk_ssh(port: u16, key_path: &str, command: &str) -> Vec<String> {
    [
        "ssh",
        "-p",
        &port.to_string(),
        "-i",
        key_path,
        "-o",
        &format!("SecurityKeyProvider={SK_PROVIDER}"),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=30",
        "deploy%node-bg@127.0.0.1",
        command,
    ]
    .iter()
    .map(|a| (*a).to_string())
    .collect()
}

/// FR-ACC-6 / Q-8=a with a real OpenSSH client and sk-dummy: a break-glass
/// signature must assert user presence AND user verification. A touch-only key
/// (sk-dummy's default enrolment, flags 0x01) and a no-touch key enrolled with
/// `verify-required` (0x04) are refused at the Gateway: the Control Plane is never
/// asked to resolve them and nothing is activated. A pinned no-touch key (0x00) is
/// refused too, as sshd refuses every security key without a touch. An
/// `ed25519-sk` key enrolled with `verify-required` (0x05) opens a break-glass
/// session.
/// (`sk_ecdsa_fido2_break_glass_session_e2e` is the `ecdsa-sk` 0x05 case.)
#[tokio::test]
async fn sk_break_glass_requires_user_presence_and_verification_e2e() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container().await;

    for (case, options, flags) in [
        ("touch_only", &[][..], 0x01u32),
        (
            "no_touch",
            &["no-touch-required", "verify-required"][..],
            0x04,
        ),
    ] {
        let path = format!("/root/{case}");
        let key = enroll_sk(&client, "ecdsa-sk", options, &path).await?;
        cp.register_break_glass_key(key.to_bytes()?, "breakglass-admin", &["deploy"]);
        let reports_before = cp.breakglass_sk_flags_seen().len();

        let (code, stdout, _stderr) = ssh_exec(
            &client,
            sk_ssh(gw_port, &path, "echo SHOULD_NOT_RUN"),
            vec![],
        )
        .await;
        assert_ne!(
            code,
            Some(0),
            "{case}: a break-glass key without UP and UV is refused"
        );
        assert!(!stdout.contains("SHOULD_NOT_RUN"), "{case}: no session");
        // Refused at the Gateway even though MockCp would mint for a registered key;
        // the Control Plane is told, with the flags sk-dummy signed with, so that it
        // can audit and alert. The client may offer the key more than once.
        let reports = cp.breakglass_sk_flags_seen();
        assert!(reports.len() > reports_before, "{case}: the CP is told");
        assert!(
            reports[reports_before..].iter().all(|f| *f == Some(flags)),
            "{case}: every report carries flags {flags:#04x}: {reports:?}"
        );
        assert_eq!(cp.breakglass_activation_count(), 0, "{case}: no activation");
    }

    // sshd's default for every security key, not only break-glass: a PINNED key
    // signed without a touch (`no-touch-required`, flags 0x00) is refused before its
    // pin is even resolved.
    let key = enroll_sk(
        &client,
        "ecdsa-sk",
        &["no-touch-required"],
        "/root/pinned_no_touch",
    )
    .await?;
    cp.register_pin(
        &key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
        "alice",
        &["deploy"],
    );
    let pin_resolves_before = cp.auth_rpc_counts().0;
    let (code, stdout, _stderr) = ssh_exec(
        &client,
        sk_ssh(gw_port, "/root/pinned_no_touch", "echo SHOULD_NOT_RUN"),
        vec![],
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a pinned key signed without a touch is refused"
    );
    assert!(!stdout.contains("SHOULD_NOT_RUN"));
    assert_eq!(
        cp.auth_rpc_counts().0,
        pin_resolves_before,
        "refused before the pin is resolved"
    );

    let key = enroll_sk(
        &client,
        "ed25519-sk",
        &["verify-required"],
        "/root/ed25519_uv",
    )
    .await?;
    assert_eq!(key.algorithm(), Algorithm::SkEd25519);
    cp.register_break_glass_key(key.to_bytes()?, "breakglass-admin", &["deploy"]);
    let (code, stdout, stderr) = ssh_exec(
        &client,
        sk_ssh(
            gw_port,
            "/root/ed25519_uv",
            "echo ED25519_SK_BREAK_GLASS_OK",
        ),
        vec![],
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "a verify-required ed25519-sk break-glass key opens a session; stderr={stderr}"
    );
    assert!(
        stdout.contains("ED25519_SK_BREAK_GLASS_OK"),
        "stdout={stdout}"
    );
    assert_eq!(
        cp.breakglass_activations(),
        vec![("breakglass-admin".to_string(), NODE_ID.to_string())],
        "only the UP+UV login is recorded as a break-glass activation"
    );
    let fin = await_finalized(&cp).await;
    assert_eq!(fin.status, RecordingStatus::Finalized as i32);

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn offline_code_break_glass_runs_forces_strict_single_use_idp_down() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    cp.set_device_flow_denied("BG-DOWN", "https://idp.invalid/device");
    cp.register_offline_code("break-glass-code-XYZ", "breakglass-admin", &["deploy"]);
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container().await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo BREAK_GLASS_OK"),
        code_env("break-glass-code-XYZ"),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "break-glass session must run; stderr={stderr}"
    );
    assert!(
        stdout.contains("BREAK_GLASS_OK"),
        "the break-glass session runs on the node; stdout={stdout}"
    );
    assert_eq!(
        cp.breakglass_activation_count(),
        1,
        "exactly one break-glass activation was recorded"
    );
    assert_eq!(
        cp.breakglass_activations(),
        vec![("breakglass-admin".to_string(), NODE_ID.to_string())]
    );

    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "break-glass forces strict → the session is recorded"
    );
    assert!(fin.byte_len > 0);

    let (code2, stdout2, _stderr2) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        code_env("break-glass-code-XYZ"),
    )
    .await;
    assert_ne!(code2, Some(0), "a replayed offline code must be rejected");
    assert!(!stdout2.contains("SHOULD_NOT_RUN"));
    assert_eq!(
        cp.breakglass_activation_count(),
        1,
        "a replayed code mints no token and drives no activation"
    );

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn break_glass_serves_channels_when_decision_ttl_zero() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    // Force per-channel re-validate. A break-glass session is authorized once by its
    // single-use token and must NOT re-authorize on the healthy feed: without that
    // posture the FIRST channel would re-authorize (elapsed >= 0), replay the consumed
    // token, and be refused. With it, the healthy LockFeed serves the channel from the
    // cached context (grant_expiry + pushed lock-set still enforced).
    cp.set_decision_ttl(0);
    cp.register_offline_code("bg-ttl0", "breakglass-admin", &["deploy"]);
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container().await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo BG_TTL0_OK"),
        code_env("bg-ttl0"),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "break-glass with decision_ttl=0 must serve the channel (no token replay); stderr={stderr}"
    );
    assert!(stdout.contains("BG_TTL0_OK"));
    assert_eq!(
        cp.breakglass_activation_count(),
        1,
        "the break-glass session did not re-authorize → one activation"
    );

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn break_glass_forces_strict_refused_when_recording_unavailable() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    // Deliberately NO customer key ⇒ recording setup fails. With config strict=false
    // a STANDING session would run unrecorded; a break-glass session must be REFUSED.
    cp.register_offline_code("bg-nokey", "breakglass-admin", &["deploy"]);
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container().await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        code_env("bg-nokey"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "break-glass with unrecordable session must be torn down"
    );
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the command must not run"
    );
    assert!(
        stderr.contains(RECORDING_UNAVAILABLE),
        "the user sees the strict recording-unavailable outcome; stderr={stderr}"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn gw_enforces_signed_access_model_not_unsigned_context() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    // A STANDING pin auth (the LOCAL break-glass flag is FALSE, isolating the signed-
    // context path), but the CP SIGNS access_model=BREAKGLASS while shipping a
    // DOWNGRADED unsigned context (STANDING). NO customer key + recorder strict=false:
    // reading the SIGNED access_model forces strict → the session is REFUSED; reading
    // the unsigned copy (STANDING) would run it unrecorded. It MUST be refused.
    cp.set_force_signed_breakglass(true);
    let pin = gen_key(Algorithm::Ed25519);
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container_with_pin(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        pin_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        vec![],
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "the GW must enforce the SIGNED access_model=BREAKGLASS (forced strict → refused)"
    );
    assert!(!stdout.contains("SHOULD_NOT_RUN"));
    assert!(
        stderr.contains(RECORDING_UNAVAILABLE),
        "break-glass from the SIGNED context forces strict; a stripped unsigned context cannot downgrade it; stderr={stderr}"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn break_glass_without_grant_expiry_is_refused() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    // The CP signs a break-glass ALLOW with grant_expiry==0 (a contract violation).
    // The GW must fail closed - an always-available override MUST be time-boxed. A REAL
    // node is wired so that WITHOUT the fix the session would run (echo SHOULD_NOT_RUN).
    cp.set_grant_expiry(0);
    cp.register_offline_code("bg-noexp", "breakglass-admin", &["deploy"]);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container().await;

    let (code, stdout, _stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        code_env("bg-noexp"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a break-glass ALLOW without a grant_expiry must be refused (time-boxed)"
    );
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the un-time-boxed break-glass session must not run"
    );
    assert_eq!(cp.breakglass_activation_count(), 1);

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn break_glass_refused_when_lock_feed_unhealthy() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.set_lock_feed_down(true);
    cp.register_offline_code("bg-feeddown", "breakglass-admin", &["deploy"]);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container().await;

    let (code, stdout, _stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        code_env("bg-feeddown"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a break-glass session must be refused under an unhealthy lock feed (fail closed)"
    );
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "no break-glass channel while the deny-feed is unhealthy"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn locked_target_refuses_break_glass() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.register_offline_code("bg-locked", "breakglass-admin", &["deploy"]);
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    cp.add_lock(gateway_core::pb::Lock {
        lock_id: "bg-quarantine".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        expires_at_epoch_seconds: 0,
        created_at_epoch_seconds: 0,
        reason: "incident".into(),
        ..Default::default()
    });

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container().await;

    let (code, stdout, _stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "echo SHOULD_NOT_RUN"),
        code_env("bg-locked"),
    )
    .await;
    assert_ne!(code, Some(0), "a locked target must refuse break-glass");
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the command must never run on a locked target"
    );
    assert_eq!(
        cp.breakglass_activation_count(),
        1,
        "break-glass use is recorded even when a Lock then denies (deny wins)"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn revoke_tears_down_a_live_break_glass_session() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.register_offline_code("bg-live", "breakglass-admin", &["deploy"]);
    cp.register_node(NODE_ID);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container().await;

    cp.push_lock_after_recording_begins(gateway_core::pb::Lock {
        lock_id: "bg-revoke".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        expires_at_epoch_seconds: 0,
        created_at_epoch_seconds: 0,
        reason: "revoked".into(),
        ..Default::default()
    });

    let (code, _stdout, _stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, "deploy%node-bg", "sh -c 'echo BG_LIVE; sleep 60'"),
        code_env("bg-live"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a revoked (locked) live break-glass session must be torn down"
    );

    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "the recording is finalized despite the revoke teardown"
    );
    assert!(fin.byte_len > 0);

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

/// The Gateway with a null recorder, returning its lock set so a test can inspect it directly.
async fn start_gateway_unrecorded(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
) -> (u16, tokio::sync::oneshot::Sender<()>, Arc<LockSet>) {
    let connector = Arc::new(ssh::connector::AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps =
        crate::support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Null)
            .await;
    let lock_set = deps.lock_set.clone();
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx, lock_set)
}

fn bindings_of(identity: &str) -> LockBindings {
    LockBindings::from_context(&gateway_core::pb::DecisionContext {
        identity: identity.to_string(),
        node_id: NODE_ID.to_string(),
        principal: "deploy".to_string(),
        ..Default::default()
    })
}

/// FR-LOCK-2 under CP loss. A lock the Gateway already holds outlives both the feed that
/// delivered it and the datastore behind it: the feed is cut and the CP forgets the lock, so the
/// CP itself now allows the locked identity, yet the Gateway's retained lock refuses that
/// standing session while an unlocked identity on the same node still gets through. Break-glass,
/// which never re-authorizes, refuses new channels outright while the feed cannot confirm that
/// no lock applies. With Authorize down as well, standing access fails closed too.
#[tokio::test]
async fn lock_set_survives_cp_loss_and_new_channels_are_refused() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let alice = gen_key(Algorithm::Ed25519);
    let bob = gen_key(Algorithm::Ed25519);
    cp.register_pin(&alice.fingerprint, "alice", &["deploy"]);
    cp.register_pin(&bob.fingerprint, "bob", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    cp.allow("bob", NODE_ID, "deploy");
    cp.register_offline_code("bg-feed-up", "breakglass-admin", &["deploy"]);
    cp.register_offline_code("bg-feed-down", "breakglass-admin", &["deploy"]);

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd, lock_set) =
        start_gateway_unrecorded(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    assert!(
        lock_set.healthy(),
        "the lock feed must be up before the test"
    );

    cp.add_lock(gateway_core::pb::Lock {
        lock_id: "lock-alice".into(),
        target: Some(gateway_core::pb::LockTarget {
            identities: vec!["alice".to_string()],
            ..Default::default()
        }),
        reason: "incident".into(),
        ..Default::default()
    });
    for _ in 0..100 {
        if lock_set.matching(&bindings_of("alice")).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        lock_set.matching(&bindings_of("alice")).is_some(),
        "the lock must reach the Gateway over the feed"
    );

    let client = GenericImage::new(CLIENT_IMAGE, CLIENT_TAG)
        .with_network("host")
        .with_startup_timeout(Duration::from_secs(60))
        .with_copy_to(
            CopyTargetOptions::new("/root/pin_key").with_mode(0o600),
            alice.private_openssh.clone().into_bytes(),
        )
        .with_copy_to(
            CopyTargetOptions::new("/root/bob_key").with_mode(0o600),
            bob.private_openssh.clone().into_bytes(),
        )
        .with_copy_to(
            CopyTargetOptions::new("/askpass.sh").with_mode(0o755),
            b"#!/bin/sh\necho \"$SL_CODE\"\n".to_vec(),
        )
        .start()
        .await?;
    let target = "deploy%node-bg";
    let as_alice = |cmd: &str| pin_ssh(gw_port, target, cmd);
    let as_bob = |cmd: &str| pin_ssh_with_key(gw_port, "/root/bob_key", target, cmd);

    // The feed is healthy: the lock holds, the other identity and break-glass both run.
    let (_c, stdout, _e) = ssh_exec(&client, as_alice("echo ALICE_RAN"), vec![]).await;
    assert!(!stdout.contains("ALICE_RAN"), "the lock must refuse alice");
    let (code, stdout, stderr) = ssh_exec(&client, as_bob("echo BOB_RAN"), vec![]).await;
    assert_eq!(code, Some(0), "bob is not locked; stderr={stderr}");
    assert!(stdout.contains("BOB_RAN"));
    let (code, stdout, stderr) = ssh_exec(
        &client,
        ki_ssh(gw_port, target, "echo BG_FEED_UP"),
        code_env("bg-feed-up"),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "break-glass runs while the feed is healthy; stderr={stderr}"
    );
    assert!(stdout.contains("BG_FEED_UP"));

    // The CP loses its datastore and the feed goes with it. Authorize still answers, and with
    // the lock gone from the CP it would allow alice.
    cp.lose_locks();
    cp.set_lock_feed_down(true);
    for _ in 0..100 {
        if !lock_set.healthy() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !lock_set.healthy(),
        "the Gateway must notice the feed is gone"
    );
    assert!(
        lock_set.matching(&bindings_of("alice")).is_some(),
        "losing the feed must not clear the locks the Gateway holds"
    );

    let asked = cp.authorize_count();
    let (code, stdout, _e) = ssh_exec(&client, as_alice("echo ALICE_RAN"), vec![]).await;
    assert_ne!(code, Some(0));
    assert!(
        !stdout.contains("ALICE_RAN"),
        "the retained lock must refuse alice even though the CP no longer knows it"
    );
    assert!(
        cp.authorize_count() > asked,
        "the CP was asked, and allowed: the refusal is the Gateway's retained lock"
    );
    let (code, stdout, stderr) = ssh_exec(&client, as_bob("echo BOB_RAN"), vec![]).await;
    assert_eq!(
        code,
        Some(0),
        "an unlocked identity still runs while the CP answers; stderr={stderr}"
    );
    assert!(stdout.contains("BOB_RAN"));

    let activations = cp.breakglass_activation_count();
    let (code, stdout, _e) = ssh_exec(
        &client,
        ki_ssh(gw_port, target, "echo BG_FEED_DOWN"),
        code_env("bg-feed-down"),
    )
    .await;
    assert_ne!(code, Some(0));
    assert!(
        !stdout.contains("BG_FEED_DOWN"),
        "break-glass must refuse new channels while the feed is unhealthy"
    );
    assert_eq!(
        cp.breakglass_activation_count(),
        activations + 1,
        "the CP granted the break-glass session; the Gateway refused its channel"
    );

    // Authorize goes down too: nothing new is admitted, locked or not.
    cp.set_authorize_unavailable(true);
    let (code, stdout, _e) = ssh_exec(&client, as_bob("echo BOB_RAN"), vec![]).await;
    assert_ne!(code, Some(0));
    assert!(
        !stdout.contains("BOB_RAN"),
        "with the CP down a standing session must fail closed"
    );

    drop(client);
    drop(node);
    Ok(())
}

/// `sk_ssh` with keyboard-interactive after the key, answered through SSH_ASKPASS: the
/// way a user whose key authenticates nothing on its own logs in with a passcode.
fn sk_then_ki_ssh(port: u16, key_path: &str, command: &str) -> Vec<String> {
    [
        "ssh",
        "-p",
        &port.to_string(),
        "-i",
        key_path,
        "-o",
        &format!("SecurityKeyProvider={SK_PROVIDER}"),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey,keyboard-interactive",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=30",
        "deploy%node-bg@127.0.0.1",
        command,
    ]
    .iter()
    .map(|a| (*a).to_string())
    .collect()
}

/// FR-AUTH-10 meets FR-ACC-6 (decision b). A touch-only security key (user presence, no
/// user verification: the usual FIDO2 setup) is proven like any other key, so an OTP login
/// on the same connection pins it, and the next connection gets in on the key alone. The
/// Gateway cannot tell from the flags whether such a key is a registered break-glass
/// credential, so it offers that one too: the Control Plane refuses to pin it (here the
/// mock, which mirrors the real CP's `fingerprint_is_breakglass_credential` refusal), and
/// the login stands. A key signed without a touch is never offered.
#[tokio::test]
async fn a_touch_only_security_key_is_auto_pinned_unless_it_is_a_break_glass_credential(
) -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    cp.set_customer_key(
        "ck",
        customer_keypair(),
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.register_node(NODE_ID);
    cp.allow("alice", NODE_ID, "deploy");

    let host_key = gen_key(Algorithm::Ed25519);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let recorder = RecorderConfig {
        strict: false,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container().await;
    let otp_env = |otp: &str| {
        vec![
            ("SSH_ASKPASS".to_string(), "/askpass.sh".to_string()),
            ("SSH_ASKPASS_REQUIRE".to_string(), "force".to_string()),
            ("SL_CODE".to_string(), otp.to_string()),
        ]
    };

    // 1. Touch-only, no break-glass credential: offered, pinned, and the reconnect is silent.
    let touch = enroll_sk(&client, "ecdsa-sk", &[], "/root/touch_only").await?;
    let touch_fp = touch.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    cp.register_otp("otp-touch-only", "alice", &["deploy"]);
    let (code, stdout, stderr) = ssh_exec(
        &client,
        sk_then_ki_ssh(gw_port, "/root/touch_only", "echo OTP_TOUCH_ONLY"),
        otp_env("otp-touch-only"),
    )
    .await;
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert!(stdout.contains("OTP_TOUCH_ONLY"), "stdout={stdout}");
    let req = cp.last_authorize_request().expect("an Authorize");
    assert_eq!(
        req.pin_public_key_fingerprint, touch_fp,
        "a touch-only security key is offered for auto-pin"
    );
    assert!(!req.pin_token.is_empty());
    assert_eq!(cp.pinned_identity(&touch_fp).as_deref(), Some("alice"));
    let (code, stdout, stderr) = ssh_exec(
        &client,
        sk_ssh(gw_port, "/root/touch_only", "echo PINNED_TOUCH_ONLY"),
        vec![],
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the pinned touch-only key gets in on its own; stderr={stderr}"
    );
    assert!(stdout.contains("PINNED_TOUCH_ONLY"), "stdout={stdout}");

    // 2. Touch-only and registered as break-glass: the Gateway offers it (it cannot know),
    //    the CP refuses the pin, and the login stands.
    let bg = enroll_sk(&client, "ecdsa-sk", &[], "/root/touch_only_bg").await?;
    let bg_fp = bg.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    cp.register_break_glass_key(bg.to_bytes()?, "breakglass-admin", &["deploy"]);
    cp.register_otp("otp-touch-only-bg", "alice", &["deploy"]);
    let (code, stdout, stderr) = ssh_exec(
        &client,
        sk_then_ki_ssh(gw_port, "/root/touch_only_bg", "echo OTP_TOUCH_ONLY_BG"),
        otp_env("otp-touch-only-bg"),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "the CP's refusal to pin never changes the decision; stderr={stderr}"
    );
    assert!(stdout.contains("OTP_TOUCH_ONLY_BG"), "stdout={stdout}");
    let req = cp.last_authorize_request().expect("an Authorize");
    assert_eq!(req.pin_public_key_fingerprint, bg_fp);
    assert_eq!(cp.pinned_identity(&bg_fp), None);
    assert!(
        cp.auto_pin_refusals().contains(&(
            bg_fp.clone(),
            "fingerprint_is_breakglass_credential".to_string()
        )),
        "refusals={:?}",
        cp.auto_pin_refusals()
    );
    assert_eq!(
        cp.breakglass_activation_count(),
        0,
        "without user verification it opened no break-glass session"
    );

    // 3. No touch: never offered, so nothing is pinned.
    let no_touch = enroll_sk(
        &client,
        "ecdsa-sk",
        &["no-touch-required"],
        "/root/no_touch",
    )
    .await?;
    let no_touch_fp = no_touch.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    cp.register_otp("otp-no-touch", "alice", &["deploy"]);
    let (code, stdout, stderr) = ssh_exec(
        &client,
        sk_then_ki_ssh(gw_port, "/root/no_touch", "echo OTP_NO_TOUCH"),
        otp_env("otp-no-touch"),
    )
    .await;
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert!(stdout.contains("OTP_NO_TOUCH"), "stdout={stdout}");
    let req = cp.last_authorize_request().expect("an Authorize");
    assert!(
        req.pin_public_key_fingerprint.is_empty() && req.pin_token.is_empty(),
        "a key signed without a touch is never offered for auto-pin: {:?}",
        req.pin_public_key_fingerprint
    );
    assert_eq!(cp.pinned_identity(&no_touch_fp), None);

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}
