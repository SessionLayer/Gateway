use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::support::docker::build_image;
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{
    DeviceFlowConfig, InnerLegServerConfig, MidSessionExpiryMode, ReevalConfig, SshServerConfig,
};
use gateway_core::pb::{NotifySessionEndRequest, SessionEndReason};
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
const NODE_ID: &str = "node-idle";

// The Gateway's idle clock works in whole seconds: activity is stamped with the current second,
// rounded down, and the watchdog sleeps whole seconds. A bound of B therefore ends a session
// between B-1 and B+1 seconds after its last forwarded byte, and every timing below is derived
// from that, not from what a quiet machine happens to do.
//
// The clock also starts at admission, before the inner leg is dialled and the command started,
// so the tightened bound has to cover that window on a loaded runner as well as the gaps
// between output lines.
const TIGHT_IDLE_SECS: u64 = 10;
// One line a second leaves the active session TIGHT_IDLE_SECS - 2 seconds of slack per gap
// against the bound's earliest firing, and it runs 1.5x the bound, so only output keeps it up.
const ACTIVE_LINES: u64 = 15;
// The static bound the loosening scenario must stay at. Far enough above TIGHT_IDLE_SECS that
// "torn down at the static bound" and "torn down by a stale tightened bound" cannot overlap
// even with the second of rounding and a slow start on each.
const STATIC_IDLE_SECS: u64 = 20;
// SSH keepalives every 2 s: protocol traffic that forwards no bytes, so it must not count as
// activity. It also keeps the outer transport busy. That transport has an inactivity timer of
// its own, set to the same static `inner.max_session_idle_secs`; when the static bound is the
// effective one, a silent client lets that timer race the Gateway's idle watchdog and end the
// session as CLOSED. Only the watchdog attributes IDLE_TIMEOUT, which is what this test checks.
const CLIENT_KEEPALIVE_SECS: u64 = 2;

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

fn gw_config(max_idle_secs: u64, login_grace_secs: u64) -> SshServerConfig {
    SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        login_grace_secs,
        device_flow: DeviceFlowConfig {
            heartbeat_interval_secs: 1,
            poll_timeout_secs: login_grace_secs.saturating_sub(1).min(20),
        },
        inner: InnerLegServerConfig {
            connect_timeout_secs: 4,
            handshake_timeout_secs: 8,
            max_session_idle_secs: max_idle_secs,
            ..Default::default()
        },
        reeval: ReevalConfig {
            grant_expiry_skew_secs: 1,
            mid_session_expiry: MidSessionExpiryMode::RunToTtl,
            mid_session_grace_secs: 0,
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn start_gateway(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let connector = Arc::new(AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps =
        crate::support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Null)
            .await;
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx)
}

async fn ssh_run(
    client: &ContainerAsync<GenericImage>,
    port: u16,
    command: &str,
) -> (Option<i64>, String, String) {
    ssh_run_with(client, port, command, true).await
}

async fn ssh_run_with(
    client: &ContainerAsync<GenericImage>,
    port: u16,
    command: &str,
    keepalives: bool,
) -> (Option<i64>, String, String) {
    let mut args = vec![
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
        "-o".to_string(),
        format!("ServerAliveInterval={CLIENT_KEEPALIVE_SECS}"),
        format!("deploy%{NODE_ID}@127.0.0.1"),
        command.to_string(),
    ];
    if !keepalives {
        let at = args
            .iter()
            .position(|a| a.starts_with("ServerAliveInterval="))
            .unwrap();
        args.drain(at - 1..=at);
    }
    let mut res = client.exec(ExecCommand::new(args)).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

async fn wait_for_end(cp: &MockCp, session_id: &str) -> NotifySessionEndRequest {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(n) = cp
            .session_end_notifications()
            .into_iter()
            .find(|n| n.session_id == session_id)
        {
            return n;
        }
        assert!(
            Instant::now() < deadline,
            "no NotifySessionEnd for session {session_id} within the deadline"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn per_identity_idle_timeout_tightens_and_never_loosens() -> anyhow::Result<()> {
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
    cp.set_grant_expiry(now_epoch() + 3600);
    let client = client_container(&pin).await;

    let (gw, sd) = start_gateway(&cp, Arc::new(gw_config(120, 60))).await;
    cp.set_idle_timeout(TIGHT_IDLE_SECS as i64);
    let started = Instant::now();
    let (code, stdout, _stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 40; echo DONE_TIGHT'").await;
    let elapsed = started.elapsed();
    assert_ne!(code, Some(0), "the idle session must be torn down");
    assert!(
        stdout.contains("UP"),
        "a LIVE teardown: the channel bridged and ran before going idle; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("DONE_TIGHT"),
        "the tightened idle bound must cut the idle session short; stdout={stdout:?}"
    );
    assert!(
        elapsed < Duration::from_secs(25),
        "teardown at the TIGHTENED bound (~{TIGHT_IDLE_SECS}s idle, keepalives notwithstanding), nowhere near the 120s static bound or the 40s sleep; elapsed={elapsed:?}"
    );
    let sid = cp.last_authorize_request().unwrap().session_id;
    let n = wait_for_end(&cp, &sid).await;
    assert_eq!(
        n.reason,
        SessionEndReason::IdleTimeout as i32,
        "the idle teardown reports IDLE_TIMEOUT"
    );
    assert_eq!(cp.lease_released(&sid), Some(true));

    let (code, stdout, stderr) = ssh_run(
        &client,
        gw,
        &format!(
            "sh -c 'i=0; while [ $i -lt {ACTIVE_LINES} ]; do echo T$i; i=$((i+1)); sleep 1; done; echo DONE_ACTIVE'"
        ),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "a session with steady output is not idle and must complete; stderr={stderr}"
    );
    assert!(
        stdout.contains("DONE_ACTIVE"),
        "the ~{ACTIVE_LINES}s active session outlives the {TIGHT_IDLE_SECS}s idle bound; stdout={stdout:?}"
    );
    let sid_active = cp.last_authorize_request().unwrap().session_id;
    let n = wait_for_end(&cp, &sid_active).await;
    assert_eq!(n.reason, SessionEndReason::Closed as i32);
    drop(sd);

    let (gw, sd) =
        start_gateway(&cp, Arc::new(gw_config(STATIC_IDLE_SECS, STATIC_IDLE_SECS))).await;
    cp.set_idle_timeout(600);
    let started = Instant::now();
    let (code, stdout, _stderr) =
        ssh_run(&client, gw, "sh -c 'echo UP; sleep 60; echo DONE_LOOSE'").await;
    let elapsed = started.elapsed();
    assert_ne!(
        code,
        Some(0),
        "a loosening context value must NOT extend the static bound"
    );
    assert!(
        !stdout.contains("DONE_LOOSE"),
        "the static {STATIC_IDLE_SECS}s bound still tears the idle session down; stdout={stdout:?}"
    );
    // A lower bound on elapsed time is safe: the watchdog can fire no earlier than
    // STATIC_IDLE_SECS - 1 after the session's first output.
    assert!(
        elapsed >= Duration::from_secs(STATIC_IDLE_SECS - 2),
        "the session lives to the STATIC bound (not the tightened {TIGHT_IDLE_SECS}s of the earlier scenario); elapsed={elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(45),
        "the 600s context value must not extend the {STATIC_IDLE_SECS}s static bound; elapsed={elapsed:?}"
    );
    let sid_loose = cp.last_authorize_request().unwrap().session_id;
    let n = wait_for_end(&cp, &sid_loose).await;
    assert_eq!(n.reason, SessionEndReason::IdleTimeout as i32);
    drop(sd);

    drop(client);
    drop(node);
    Ok(())
}

/// The static bound with a client that sends no SSH keepalives, so nothing but the bound itself
/// ends the session. The outer transport's own inactivity timer must sit past the bound, or it
/// races the idle watchdog and the session is recorded as CLOSED. Which one wins a given race
/// turns on sub-second timing, so several silent sessions run at once: each is an independent
/// draw, and every one must come back IDLE_TIMEOUT.
#[tokio::test]
async fn silent_clients_at_the_static_bound_are_recorded_as_idle_timeout() -> anyhow::Result<()> {
    const SILENT_IDLE_SECS: u64 = 11;
    const SESSIONS: usize = 4;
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
    cp.set_grant_expiry(now_epoch() + 3600);
    let client = client_container(&pin).await;

    let (gw, sd) =
        start_gateway(&cp, Arc::new(gw_config(SILENT_IDLE_SECS, SILENT_IDLE_SECS))).await;
    let started = Instant::now();
    let runs = (0..SESSIONS)
        .map(|_| ssh_run_with(&client, gw, "sh -c 'echo UP; sleep 60; echo LATE'", false));
    let results = futures_util::future::join_all(runs).await;
    let elapsed = started.elapsed();
    for (code, stdout, stderr) in &results {
        assert_ne!(
            *code,
            Some(0),
            "an idle session must be torn down; stderr={stderr}"
        );
        assert!(
            stdout.contains("UP"),
            "a LIVE session went idle; stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("LATE"),
            "the bound cut it short; stdout={stdout:?}"
        );
    }
    assert!(
        elapsed < Duration::from_secs(40),
        "torn down at the {SILENT_IDLE_SECS}s static bound, not the 60s sleep; elapsed={elapsed:?}"
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    let ends = loop {
        let ends = cp.session_end_notifications();
        if ends.len() >= SESSIONS {
            break ends;
        }
        assert!(
            Instant::now() < deadline,
            "only {} of {SESSIONS} sessions reported their end",
            ends.len()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let reasons: Vec<i32> = ends.iter().map(|n| n.reason).collect();
    assert!(
        reasons
            .iter()
            .all(|r| *r == SessionEndReason::IdleTimeout as i32),
        "every silent session must be recorded as IDLE_TIMEOUT ({}), got {reasons:?}",
        SessionEndReason::IdleTimeout as i32
    );

    drop(sd);
    drop(client);
    drop(node);
    Ok(())
}
