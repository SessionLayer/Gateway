use std::sync::Arc;
use std::time::Duration;

use crate::support::docker::build_image;
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{DeviceFlowConfig, InnerLegServerConfig, SshServerConfig};
use gateway_core::pb::Capability;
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
const NODE_ID: &str = "node-cm";
const TARGET: &str = "deploy%node-cm@127.0.0.1";
const SOCK: &str = "/root/cm.sock";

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

async fn build_images() -> anyhow::Result<()> {
    build_image("ssh-client", CLIENT_IMAGE).await?;
    build_image("sshd", NODE_IMAGE).await
}

async fn exec(
    client: &ContainerAsync<GenericImage>,
    args: &[&str],
) -> (Option<i64>, String, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut res = client.exec(ExecCommand::new(args)).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

fn base_opts(port: u16) -> Vec<String> {
    vec![
        "-p".into(),
        port.to_string(),
        "-o".into(),
        "StrictHostKeyChecking=no".into(),
        "-o".into(),
        "UserKnownHostsFile=/dev/null".into(),
    ]
}

#[tokio::test]
async fn controlmaster_multiplex_per_channel_gate_and_lock_teardown() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    let host_key = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::Exec]);
    cp.set_decision_ttl(0);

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
    let node_port = node.get_host_port_ipv4(22).await?;
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);

    let config = Arc::new(SshServerConfig {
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
        ..Default::default()
    });
    let connector = Arc::new(AgentlessDial::new(Duration::from_secs(4)));
    let deps =
        crate::support::outer_leg_deps_with(&cp, config.clone(), connector, RecorderChoice::Null)
            .await;
    let server = ssh::bind(config, deps).await?;
    let port = server.local_addr().port();
    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = sd_rx.await;
    }));

    let client = GenericImage::new(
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
    .await?;

    let opts = base_opts(port);
    let mut master: Vec<&str> = vec!["ssh", "-M", "-N", "-f", "-S", SOCK];
    master.extend(opts.iter().map(String::as_str));
    master.extend([
        "-i",
        "/root/pin_key",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "-o",
        "ControlMaster=yes",
        TARGET,
    ]);
    let (code, _o, stderr) = exec(&client, &master).await;
    assert_eq!(
        code,
        Some(0),
        "the ControlMaster must authenticate once and background; stderr={stderr}"
    );

    let (code, _o, _e) = exec(&client, &["ssh", "-S", SOCK, "-O", "check", TARGET]).await;
    assert_eq!(code, Some(0), "the multiplex master must be running");

    let (code, stdout, stderr) = exec(
        &client,
        &["ssh", "-S", SOCK, TARGET, "echo", "CH_A_EXEC_OK"],
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "exec channel over the master must run; stderr={stderr}"
    );
    assert!(
        stdout.contains("CH_A_EXEC_OK"),
        "exec channel output; stdout={stdout:?}"
    );

    let sftp_cmd = [
        "sftp",
        "-b",
        "/dev/null",
        "-o",
        &format!("ControlPath={SOCK}"),
        TARGET,
    ];
    let (code, _o, sftp_err) = exec(&client, &sftp_cmd).await;
    assert_ne!(
        code,
        Some(0),
        "the sftp channel is not granted and must be refused per-channel"
    );
    assert!(
        !sftp_err.contains("Permission denied") && !sftp_err.to_lowercase().contains("connection refused"),
        "sftp must be refused at the MULTIPLEXED channel gate, not by a fresh connect/auth (no Permission denied / Connection refused); stderr={sftp_err:?}"
    );
    assert!(
        sftp_err.contains("subsystem request failed")
            || sftp_err.contains("Connection closed")
            || sftp_err.to_lowercase().contains("access denied"),
        "sftp stderr must evidence a multiplexed subsystem/channel refusal; stderr={sftp_err:?}"
    );

    cp.set_capabilities(
        NODE_ID,
        &[Capability::Shell, Capability::Exec, Capability::Sftp],
    );
    let (code, _o, sftp_ok_err) = exec(&client, &sftp_cmd).await;
    assert_eq!(
        code,
        Some(0),
        "once Sftp is granted, the SAME-master sftp channel must SUCCEED; stderr={sftp_ok_err:?}"
    );

    cp.add_lock(gateway_core::pb::Lock {
        lock_id: "lock-cm".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        reason: "incident".into(),
        ..Default::default()
    });
    let mut torn_down = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (code, _o, _e) = exec(&client, &["ssh", "-S", SOCK, "-O", "check", TARGET]).await;
        if code != Some(0) {
            torn_down = true;
            break;
        }
    }
    assert!(
        torn_down,
        "a mid-connection Lock must tear the multiplexed master down"
    );

    let (code, stdout, _e) = exec(
        &client,
        &["ssh", "-S", SOCK, TARGET, "echo", "SHOULD_NOT_RUN"],
    )
    .await;
    assert_ne!(code, Some(0), "no channel may run after the lock teardown");
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "no output after teardown; stdout={stdout:?}"
    );

    let _ = sd_tx.send(());
    drop(client);
    drop(node);
    Ok(())
}

/// One node, one Gateway (null recorder) and one client holding `pin`, wired for `NODE_ID`.
/// Returns the Gateway's lock set too, so a test can wait on the feed's health.
struct Rig {
    port: u16,
    lock_set: Arc<gateway_core::ssh::locks::LockSet>,
    client: ContainerAsync<GenericImage>,
    _node: ContainerAsync<GenericImage>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

async fn rig(cp: &MockCp, pin: &KeyMat) -> anyhow::Result<Rig> {
    let host_key = gen_key();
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
    let node_port = node.get_host_port_ipv4(22).await?;
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);

    let config = Arc::new(SshServerConfig {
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
        ..Default::default()
    });
    let connector = Arc::new(AgentlessDial::new(Duration::from_secs(4)));
    let deps =
        crate::support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Null)
            .await;
    let lock_set = deps.lock_set.clone();
    assert!(
        lock_set.healthy(),
        "the lock feed must be up before the test"
    );
    let server = ssh::bind(config, deps).await?;
    let port = server.local_addr().port();
    let (shutdown, sd_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = sd_rx.await;
    }));

    let client = GenericImage::new(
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
    .await?;

    Ok(Rig {
        port,
        lock_set,
        client,
        _node: node,
        _shutdown: shutdown,
    })
}

async fn start_master(rig: &Rig) {
    let opts = base_opts(rig.port);
    let mut master: Vec<&str> = vec!["ssh", "-M", "-N", "-f", "-S", SOCK];
    master.extend(opts.iter().map(String::as_str));
    master.extend([
        "-i",
        "/root/pin_key",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "-o",
        "ControlMaster=yes",
        TARGET,
    ]);
    let (code, _o, stderr) = exec(&rig.client, &master).await;
    assert_eq!(
        code,
        Some(0),
        "the ControlMaster must start; stderr={stderr}"
    );
}

async fn master_alive(rig: &Rig) -> bool {
    let (code, _o, _e) = exec(&rig.client, &["ssh", "-S", SOCK, "-O", "check", TARGET]).await;
    code == Some(0)
}

/// The feed ends at the mock's next heartbeat; the Gateway marks it unhealthy on the error.
async fn await_feed_unhealthy(lock_set: &gateway_core::ssh::locks::LockSet) {
    for _ in 0..100 {
        if !lock_set.healthy() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the Gateway never noticed the lock feed going down");
}

/// FR-CHAN-4: while the lock feed is unhealthy the Gateway cannot confirm that no lock applies,
/// so a standing session re-authorizes every new channel with the CP instead of reusing its
/// cached decision. Counted as Authorize RPCs per channel over one ControlMaster connection:
/// none while the feed is healthy and the decision fresh, exactly one per channel once it is
/// down.
#[tokio::test]
async fn controlmaster_reauthorizes_each_channel_while_the_lock_feed_is_down() -> anyhow::Result<()>
{
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::Exec]);
    // Long enough that a cached decision never lapses during the test on its own.
    cp.set_decision_ttl(60);
    let rig = rig(&cp, &pin).await?;
    start_master(&rig).await;

    let client = &rig.client;
    let run = move |marker: &'static str| async move {
        let (code, stdout, stderr) =
            exec(client, &["ssh", "-S", SOCK, TARGET, "echo", marker]).await;
        assert_eq!(code, Some(0), "channel {marker} must run; stderr={stderr}");
        assert!(
            stdout.contains(marker),
            "channel {marker} output; stdout={stdout:?}"
        );
    };

    run("CH_FIRST").await;
    let decided = cp.authorize_count();
    assert!(decided >= 1, "the first channel is authorized by the CP");
    run("CH_CACHED_1").await;
    run("CH_CACHED_2").await;
    assert_eq!(
        cp.authorize_count(),
        decided,
        "with the feed healthy and the decision fresh, channels reuse the cached decision"
    );

    cp.set_lock_feed_down(true);
    await_feed_unhealthy(&rig.lock_set).await;

    for (n, marker) in ["CH_FEED_DOWN_1", "CH_FEED_DOWN_2", "CH_FEED_DOWN_3"]
        .into_iter()
        .enumerate()
    {
        run(marker).await;
        assert_eq!(
            cp.authorize_count(),
            decided + n + 1,
            "with the lock feed down, channel {marker} must be re-authorized by the CP"
        );
    }
    assert!(
        master_alive(&rig).await,
        "the connection itself is untouched"
    );
    Ok(())
}

/// FR-CHAN-4 with the CP down - lock feed cut, Authorize, lease extension and resolution all
/// failing: a shell already open on a ControlMaster connection runs on to completion, while a
/// new channel over the same connection cannot be re-validated and is refused. The refusal
/// closes that channel only, not the connection.
#[tokio::test]
async fn controlmaster_shell_survives_cp_loss_and_new_channels_are_refused() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::Exec]);
    cp.set_decision_ttl(60);
    let rig = rig(&cp, &pin).await?;
    start_master(&rig).await;

    // A shell channel (no command, no pty) fed a script on stdin, outliving the outage below.
    let shell = format!(
        "printf 'echo CM_SHELL_UP; sleep 20; echo CM_SHELL_SURVIVED; exit\\n' \
         | ssh -T -S {SOCK} {TARGET} > /tmp/cm.out 2>&1"
    );
    let mut long = rig
        .client
        .exec(ExecCommand::new(["sh", "-c", shell.as_str()]))
        .await?;
    let client = &rig.client;
    let read_out = move || async move {
        let (_c, out, _e) = exec(client, &["cat", "/tmp/cm.out"]).await;
        out
    };
    let mut up = false;
    for _ in 0..120 {
        if read_out().await.contains("CM_SHELL_UP") {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(up, "the shell must be running before the CP goes down");

    cp.set_lock_feed_down(true);
    cp.set_authorize_unavailable(true);
    cp.set_extend_unavailable(true);
    cp.set_resolve_unavailable(true);
    await_feed_unhealthy(&rig.lock_set).await;

    let (code, stdout, stderr) = exec(
        &rig.client,
        &["ssh", "-S", SOCK, TARGET, "echo", "SHOULD_NOT_RUN"],
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a new channel must be refused while the CP is down; stderr={stderr}"
    );
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the refused channel must not run; stdout={stdout:?}"
    );
    assert!(
        !read_out().await.contains("CM_SHELL_SURVIVED"),
        "the refusal must land while the first shell is still running"
    );
    assert!(
        master_alive(&rig).await,
        "refusing the new channel must not tear the connection down"
    );

    let _ = long.stdout_to_vec().await;
    let _ = long.stderr_to_vec().await;
    let shell_code = long.exit_code().await?;
    let out = read_out().await;
    assert!(
        out.contains("CM_SHELL_SURVIVED"),
        "the shell open before the outage must run to completion; output={out:?}"
    );
    assert_eq!(
        shell_code,
        Some(0),
        "the surviving shell exits cleanly; output={out:?}"
    );
    Ok(())
}
