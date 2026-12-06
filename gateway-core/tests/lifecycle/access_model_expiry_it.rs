use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::support::docker::build_image;
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{
    DeviceFlowConfig, InnerLegServerConfig, MidSessionExpiryMode, ReevalConfig, SshServerConfig,
};
use gateway_core::ssh;
use gateway_core::ssh::connector::AgentlessDial;
use getrandom::SysRng;
use rand_core::UnwrapErr;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use testcontainers::core::{ExecCommand, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, ImageExt};

const CLIENT_IMAGE: &str = "sessionlayer-gw-sshclient:test";
const NODE_IMAGE: &str = "sessionlayer-gw-testnode:test";
const NODE_ID: &str = "node-acc8";

struct KeyMat {
    private_openssh: String,
    public_line: String,
    public_wire: Vec<u8>,
    fingerprint: String,
}

fn gen_key() -> KeyMat {
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    KeyMat {
        private_openssh: key.to_openssh(LineEnding::LF).unwrap().to_string(),
        public_line: key.public_key().to_openssh().unwrap(),
        public_wire: key.public_key().to_bytes().unwrap(),
        fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn build_images() -> anyhow::Result<()> {
    build_image("ssh-client", CLIENT_IMAGE).await?;
    build_image("sshd", NODE_IMAGE).await
}

async fn start_node(
    cp: &MockCp,
    host_key: &KeyMat,
) -> anyhow::Result<(ContainerAsync<GenericImage>, u16)> {
    let node = GenericImage::new(
        NODE_IMAGE.split(':').next().unwrap(),
        NODE_IMAGE.split(':').nth(1).unwrap(),
    )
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

async fn client_container(pin: &KeyMat) -> ContainerAsync<GenericImage> {
    GenericImage::new(
        CLIENT_IMAGE.split(':').next().unwrap(),
        CLIENT_IMAGE.split(':').nth(1).unwrap(),
    )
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

fn gw_config(mode: MidSessionExpiryMode, grace_secs: u64) -> SshServerConfig {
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
        reeval: ReevalConfig {
            grant_expiry_skew_secs: 1,
            mid_session_expiry: mode,
            mid_session_grace_secs: grace_secs,
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn start_gateway(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
) -> (
    u16,
    tokio::sync::oneshot::Sender<()>,
    Arc<gateway_core::ssh::locks::LiveSessionRegistry>,
) {
    let connector = Arc::new(AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps =
        crate::support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Null)
            .await;
    let live_sessions = deps.live_sessions.clone();
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx, live_sessions)
}

async fn ssh_run(
    client: &ContainerAsync<GenericImage>,
    port: u16,
    command: &str,
) -> (Option<i64>, String, String) {
    let args = vec![
        "ssh".to_string(),
        "-p".to_string(),
        port.to_string(),
        "-i".to_string(),
        "/root/pin_key".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "PreferredAuthentications=publickey".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=no".to_string(),
        "-o".to_string(),
        "UserKnownHostsFile=/dev/null".to_string(),
        "-o".to_string(),
        "ConnectTimeout=30".to_string(),
        "deploy%node-acc8@127.0.0.1".to_string(),
        command.to_string(),
    ];
    let mut res = client.exec(ExecCommand::new(args)).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

#[tokio::test]
async fn mid_session_expiry_modes_and_lock_override() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    let host_key = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    let (node, node_port) = start_node(&cp, &host_key).await?;
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);
    let client = client_container(&pin).await;

    // grant_expiry is set AFTER the gateway is up (enroll + lock-feed sync are slow
    // on the 2-core box), right before the session, so a small skew margin can't
    // race the setup latency and expire the grant before the first channel opens.
    const EXP: i64 = 10;

    let (gw, sd, _live) =
        start_gateway(&cp, Arc::new(gw_config(MidSessionExpiryMode::RunToTtl, 0))).await;
    cp.set_grant_expiry(now_epoch() + EXP);
    let (code, stdout, stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 14; echo DONE_RUNTOTTL'").await;
    assert_eq!(
        code,
        Some(0),
        "run_to_ttl: in-flight channel runs to natural close; stderr={stderr}"
    );
    assert!(
        stdout.contains("DONE_RUNTOTTL"),
        "run_to_ttl must not tear the live session down at grant_expiry; stdout={stdout:?}"
    );
    drop(sd);

    let (gw, sd, _live) =
        start_gateway(&cp, Arc::new(gw_config(MidSessionExpiryMode::HardKill, 0))).await;
    cp.set_grant_expiry(now_epoch() + EXP);
    let started = Instant::now();
    let (code, stdout, _stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 60; echo DONE_HARDKILL'").await;
    let hard_elapsed = started.elapsed();
    assert_ne!(
        code,
        Some(0),
        "hard_kill must tear the live session down, not exit clean"
    );
    assert!(
        stdout.contains("UP"),
        "hard_kill must be a LIVE teardown: the channel opened and the shell ran (UP) BEFORE teardown, not a connect-time open-refusal; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("DONE_HARDKILL"),
        "hard_kill must cut the session short at grant_expiry; stdout={stdout:?}"
    );
    assert!(
        hard_elapsed < Duration::from_secs(18),
        "hard_kill teardown is prompt at grant_expiry (~{EXP}s), well before the grace window and the 60s sleep; elapsed={hard_elapsed:?}"
    );
    drop(sd);

    let (gw, sd, _live) = start_gateway(
        &cp,
        Arc::new(gw_config(MidSessionExpiryMode::GraceThenKill, 10)),
    )
    .await;
    cp.set_grant_expiry(now_epoch() + EXP);
    let started = Instant::now();
    let (code, stdout, _stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 90; echo DONE_GRACE'").await;
    let grace_elapsed = started.elapsed();
    assert_ne!(
        code,
        Some(0),
        "grace_then_kill must tear the live session down"
    );
    assert!(
        !stdout.contains("DONE_GRACE"),
        "grace_then_kill must cut the session short; stdout={stdout:?}"
    );
    assert!(grace_elapsed >= Duration::from_secs(15), "grace_then_kill must survive the grace window (grant_expiry ~{EXP}s + 10s grace) past hard_kill's ~{EXP}s teardown; elapsed={grace_elapsed:?}");
    drop(sd);

    let (gw, sd, live) =
        start_gateway(&cp, Arc::new(gw_config(MidSessionExpiryMode::RunToTtl, 0))).await;
    cp.set_grant_expiry(now_epoch() + 3600);
    // Anchored to real state rather than a fixed delay, so slow container start under load
    // cannot land the lock before the session exists. `live` alone is too early, though:
    // `ensure_registered` fires when the Gateway commits to the SESSION, which precedes the
    // shell channel actually opening -- firing on it produced an open-refusal (empty stdout)
    // instead of the live teardown this test exists to prove. So require the session to have
    // stayed live across several polls, and have the shell emit its marker repeatedly, so the
    // assertion does not depend on hitting one exact instant.
    let mut live_polls = 0;
    cp.push_lock_when(
        gateway_core::pb::Lock {
            lock_id: "lock-acc8".into(),
            target: Some(gateway_core::pb::LockTarget {
                node_ids: vec![NODE_ID.to_string()],
                ..Default::default()
            }),
            reason: "incident".into(),
            ..Default::default()
        },
        move || {
            live_polls = if live.is_empty() { 0 } else { live_polls + 1 };
            live_polls >= 120 // ~3s of continuously-live session at the helper's 25ms poll
        },
    );
    let started = Instant::now();
    let (code, stdout, _stderr) = ssh_run(
        &client,
        gw,
        "sh -c 'for _ in $(seq 60); do echo UP; sleep 1; done; echo DONE_LOCK'",
    )
    .await;
    let lock_elapsed = started.elapsed();
    assert_ne!(
        code,
        Some(0),
        "a Lock must tear the session down even in run_to_ttl mode"
    );
    assert!(
        stdout.contains("UP"),
        "the Lock teardown must be a LIVE teardown: the channel opened and the shell ran (UP) before the lock, not an open-refusal; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("DONE_LOCK"),
        "a Lock overrides run_to_ttl and tears the live session down; stdout={stdout:?}"
    );
    assert!(
        lock_elapsed < Duration::from_secs(20),
        "a Lock teardown is immediate, not run-to-ttl; elapsed={lock_elapsed:?}"
    );
    cp.remove_lock("lock-acc8");
    drop(sd);

    drop(client);
    drop(node);
    Ok(())
}

/// Q-7: under the shipped knobs a JIT session ends with its approved window
/// (`jit.mid_session_expiry` = grace_then_kill) while a standing session on the same Gateway
/// runs past its grant expiry (`reeval.mid_session_expiry` = run_to_ttl). The model comes from
/// the SIGNED decision context: the mock's unsigned copy says STANDING for the JIT session too.
#[tokio::test]
async fn a_jit_session_ends_at_its_approved_window_under_the_default_knobs() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    let host_key = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    let (node, node_port) = start_node(&cp, &host_key).await?;
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);
    let client = client_container(&pin).await;

    let config = SshServerConfig {
        reeval: ReevalConfig {
            grant_expiry_skew_secs: 1,
            mid_session_grace_secs: 2,
            ..Default::default()
        },
        ..gw_config(MidSessionExpiryMode::RunToTtl, 0)
    };
    let defaults = SshServerConfig::default();
    assert_eq!(
        config.reeval.mid_session_expiry,
        defaults.reeval.mid_session_expiry
    );
    assert_eq!(
        config.jit.mid_session_expiry,
        MidSessionExpiryMode::GraceThenKill
    );
    let (gw, sd, _live) = start_gateway(&cp, Arc::new(config)).await;
    const WINDOW: i64 = 10;

    // Standing: the same grant expiry does not end a live session.
    cp.set_grant_expiry(now_epoch() + WINDOW);
    let (code, stdout, stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 16; echo DONE_STANDING'").await;
    assert_eq!(code, Some(0), "standing runs to TTL; stderr={stderr}");
    assert!(stdout.contains("DONE_STANDING"), "stdout={stdout:?}");

    // JIT: the session ends at the window plus the 2 s grace.
    cp.set_signed_access_model(Some(gateway_core::pb::AccessModel::Jit));
    cp.set_grant_expiry(now_epoch() + WINDOW);
    let started = Instant::now();
    let (code, stdout, _stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 60; echo DONE_JIT'").await;
    let elapsed = started.elapsed();
    assert_ne!(
        code,
        Some(0),
        "a JIT session must be torn down at its window"
    );
    assert!(
        stdout.contains("UP"),
        "a LIVE teardown, not an open refusal; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("DONE_JIT"),
        "the JIT session must not outlive its window; stdout={stdout:?}"
    );
    assert!(
        elapsed >= Duration::from_secs(8) && elapsed < Duration::from_secs(30),
        "ends near the window end (~{WINDOW}s + 2s grace), not at the 60s sleep; elapsed={elapsed:?}"
    );

    drop(sd);
    drop(client);
    drop(node);
    Ok(())
}

/// FR-SESS-3: the session deadline is a hard end, whatever the mid-session-expiry mode. A
/// `run_to_ttl` session that outlives its grant on purpose still ends at the deadline, and a
/// `grace_then_kill` session ends there with no grace, even with its grant an hour away.
#[tokio::test]
async fn a_session_ends_at_its_deadline_under_every_expiry_mode() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    let host_key = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    let (node, node_port) = start_node(&cp, &host_key).await?;
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);
    let client = client_container(&pin).await;

    const MAX: i64 = 10;
    for (mode, grace) in [
        (MidSessionExpiryMode::RunToTtl, 0),
        (MidSessionExpiryMode::GraceThenKill, 60),
    ] {
        let (gw, sd, _live) = start_gateway(&cp, Arc::new(gw_config(mode, grace))).await;
        // The grant is far away; only the deadline can end this session.
        cp.set_grant_expiry(now_epoch() + 3600);
        cp.set_max_session_secs(MAX);
        let started = Instant::now();
        let (code, stdout, _stderr) = ssh_run(
            &client,
            gw,
            "sh -c 'for _ in $(seq 60); do echo UP; sleep 1; done; echo DONE_DEADLINE'",
        )
        .await;
        let elapsed = started.elapsed();
        assert_ne!(
            code,
            Some(0),
            "{mode:?}: the deadline tears the session down"
        );
        assert!(
            stdout.contains("UP"),
            "{mode:?}: a LIVE teardown, after the shell ran; stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("DONE_DEADLINE"),
            "{mode:?}: the session must not outlive its deadline; stdout={stdout:?}"
        );
        assert!(
            elapsed < Duration::from_secs(25),
            "{mode:?}: ended at the ~{MAX}s deadline, with no grace and no grant wait; elapsed={elapsed:?}"
        );
        cp.set_max_session_secs(0);
        drop(sd);
    }

    drop(client);
    drop(node);
    Ok(())
}
