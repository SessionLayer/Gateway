//! `ssh.inner.max_channels_per_connection` bounds the channels a connection has open at once,
//! through a real OpenSSH ControlMaster: many short channels in a row all run, and only a
//! channel past the cap while the others are still open is refused.

use std::sync::Arc;
use std::time::Duration;

use crate::support::docker::build_image;
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{InnerLegServerConfig, SshServerConfig};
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
const NODE_ID: &str = "node-cap";
const TARGET: &str = "deploy%node-cap@127.0.0.1";
const SOCK: &str = "/root/cap.sock";
const CAP: usize = 16;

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

async fn sh(client: &ContainerAsync<GenericImage>, script: &str) -> (Option<i64>, String, String) {
    let mut res = client
        .exec(ExecCommand::new(["sh", "-c", script]))
        .await
        .expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

#[tokio::test]
async fn the_channel_cap_counts_open_channels_not_channels_ever_opened() -> anyhow::Result<()> {
    build_image("ssh-client", CLIENT_IMAGE).await?;
    build_image("sshd", NODE_IMAGE).await?;
    let cp = MockCp::start().await;
    let pin = gen_key();
    let host_key = gen_key();
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
    cp.set_capabilities(NODE_ID, &[Capability::Exec]);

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
        inner: InnerLegServerConfig {
            connect_timeout_secs: 4,
            handshake_timeout_secs: 8,
            max_session_idle_secs: 300,
            ..Default::default()
        },
        ..Default::default()
    });
    assert_eq!(config.inner.max_channels_per_connection, CAP);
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

    let master = format!(
        "ssh -M -N -f -S {SOCK} -p {port} -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -i /root/pin_key -o IdentitiesOnly=yes \
         -o PreferredAuthentications=publickey -o BatchMode=yes -o ControlMaster=yes {TARGET}"
    );
    let (code, _o, stderr) = sh(&client, &master).await;
    assert_eq!(
        code,
        Some(0),
        "the master authenticates once; stderr={stderr}"
    );
    let channel = format!("ssh -S {SOCK} {TARGET}");

    // Sequential: more channels in a row than the cap, each closed before the next opens.
    let sequential = format!("for i in $(seq 1 20); do {channel} echo SEQ_$i || exit 1; done");
    let (code, stdout, stderr) = sh(&client, &sequential).await;
    assert_eq!(
        code,
        Some(0),
        "20 sequential channels on one connection must all run; stdout={stdout:?} stderr={stderr:?}"
    );
    for i in 1..=20 {
        assert!(
            stdout.contains(&format!("SEQ_{i}\n")),
            "SEQ_{i} missing: {stdout:?}"
        );
    }

    // Concurrent: CAP channels held open, each having reported in from the node, then one more.
    // Each holder records its pid so one can be closed again without procps in the image.
    let concurrent = format!(
        r#"for i in $(seq 1 {CAP}); do
             (sh -c "echo \$\$ > /tmp/pid_$i; exec {channel} 'echo up; sleep 60'" > /tmp/held_$i 2>&1 &)
           done
           for t in $(seq 1 300); do
             [ "$(cat /tmp/held_* 2>/dev/null | grep -c '^up$')" = {CAP} ] && break
             sleep 0.1
           done
           echo held=$(cat /tmp/held_* | grep -c '^up$')
           {channel} echo OVER_THE_CAP
           echo over_rc=$?"#
    );
    let (_code, stdout, stderr) = sh(&client, &concurrent).await;
    assert!(
        stdout.contains(&format!("held={CAP}\n")),
        "all {CAP} channels must be open before the next is tried; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        !stdout.contains("OVER_THE_CAP"),
        "channel {} must not run while {CAP} are open; stdout={stdout:?}",
        CAP + 1
    );
    assert!(
        stdout.contains("over_rc=") && !stdout.contains("over_rc=0\n"),
        "channel {} must be refused; stdout={stdout:?} stderr={stderr:?}",
        CAP + 1
    );

    // Closing one gives its place back.
    let (code, stdout, stderr) = sh(
        &client,
        &format!("kill $(cat /tmp/pid_1); sleep 1; {channel} echo AFTER_ONE_CLOSED"),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "with one of the {CAP} closed, a new channel runs; stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(stdout.contains("AFTER_ONE_CLOSED"), "{stdout:?}");

    let _ = sd_tx.send(());
    drop(client);
    drop(node);
    Ok(())
}
