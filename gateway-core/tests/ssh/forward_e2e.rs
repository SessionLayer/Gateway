use std::sync::Arc;
use std::time::Duration;

use crate::support::docker::start_seaweedfs;
use crate::support::sigv4::{self, S3Target};
use crate::support::{MockCp, RecorderChoice};
use gateway_core::config::{
    DeviceFlowConfig, InnerLegServerConfig, RecorderConfig, SshServerConfig,
};
use gateway_core::pb::{Capability, KeySealAlgorithm, RecordingStatus};
use gateway_core::ssh;
use gateway_core::ssh::recorder::seal;
use getrandom::SysRng;
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use rand_core::UnwrapErr;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use testcontainers::core::{ExecCommand, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, ImageExt};

const CLIENT_IMAGE: &str = "sessionlayer-gw-sshclient";
const CLIENT_TAG: &str = "test";
const NODE_IMAGE: &str = "sessionlayer-gw-testnode";
const NODE_TAG: &str = "test";
const NODE_ID: &str = "node-e2e";

// The client containers run on the host network, so a `-L` port here is a port on the runner
// itself, shared with every test nextest runs alongside this one: two tests on one port turn
// into "Address already in use" for whichever binds second. Each test owns its ports, kept
// distinct by `host_listener_ports_are_distinct`. (The `-R` ports bind inside the node
// container's own network namespace and cannot collide.)
const GRANTED_FORWARD_PORT: u16 = 15122;
const RECORDED_FORWARD_PORT: u16 = 15322;
const LOCKED_FORWARD_PORT: u16 = 15422;
const NESTED_PROXYJUMP_PORT: u16 = 15622;
const RELABEL_FIRST_PORT: u16 = 15722;
const RELABEL_SECOND_PORT: u16 = 15723;
const HOST_LISTENER_PORTS: [u16; 6] = [
    GRANTED_FORWARD_PORT,
    RECORDED_FORWARD_PORT,
    LOCKED_FORWARD_PORT,
    NESTED_PROXYJUMP_PORT,
    RELABEL_FIRST_PORT,
    RELABEL_SECOND_PORT,
];

#[test]
fn host_listener_ports_are_distinct() {
    let mut ports = HOST_LISTENER_PORTS.to_vec();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(
        ports.len(),
        HOST_LISTENER_PORTS.len(),
        "two tests share a host listener port: {HOST_LISTENER_PORTS:?}"
    );
}

/// `probe <port>` connects to a local forward's listener and prints `PROBE=connected` followed
/// by the first 15 bytes the far end sends - the node's SSH banner when the channel was
/// admitted, nothing (EOF) when it was refused. It retries only while nothing is listening yet,
/// up to 20 s, then prints `PROBE=not-listening`; a read that never ends prints
/// `PROBE=read-failed:<rc>`. Every outcome is printed, so a caller can tell a refused channel
/// from a forward that never came up instead of reading both as "no banner".
const PROBE_FN: &str = r#"probe() {
  local port=$1 end=$((SECONDS + 20)) rc
  while :; do
    ( exec 2>/dev/null 3<>"/dev/tcp/127.0.0.1/$port" || exit 7
      echo PROBE=connected
      timeout 15 head -c 15 <&3 ) && return 0
    rc=$?
    if [ "$rc" -ne 7 ]; then echo "PROBE=read-failed:$rc"; return 0; fi
    if [ "$SECONDS" -ge "$end" ]; then echo PROBE=not-listening; return 0; fi
    sleep 0.2
  done
}
"#;

fn init_tracing() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("gateway_core=debug")
            .with_test_writer()
            .try_init();
    });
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
        fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
    }
}

fn customer_keypair() -> (Vec<u8>, p256::SecretKey) {
    let secret = p256::SecretKey::generate();
    let der = secret.public_key().to_public_key_der().unwrap();
    (der.as_bytes().to_vec(), secret)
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
    recorder: RecorderChoice,
) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let connector = Arc::new(ssh::connector::AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps = crate::support::outer_leg_deps_with(cp, config.clone(), connector, recorder).await;
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx)
}

/// [`start_gateway`], also handing back the Gateway's lock set so a test can wait for the lock
/// feed to deliver what it relies on.
async fn start_gateway_observed(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
    recorder: RecorderChoice,
) -> (
    u16,
    tokio::sync::oneshot::Sender<()>,
    Arc<gateway_core::ssh::locks::LockSet>,
) {
    let connector = Arc::new(ssh::connector::AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps = crate::support::outer_leg_deps_with(cp, config.clone(), connector, recorder).await;
    let lock_set = deps.lock_set.clone();
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx, lock_set)
}

async fn await_gateway_holds_lock(
    lock_set: &gateway_core::ssh::locks::LockSet,
    node_label: &str,
    lock_id: &str,
) {
    let bindings =
        gateway_core::ssh::locks::LockBindings::from_context(&gateway_core::pb::DecisionContext {
            node_labels: vec![node_label.to_string()],
            ..Default::default()
        });
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if lock_set.matching(&bindings).map(|l| l.lock_id).as_deref() == Some(lock_id) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lock feed never delivered {lock_id} to the Gateway"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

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
        ..Default::default()
    }
}

async fn client_container(pin_key: &KeyMat) -> ContainerAsync<GenericImage> {
    GenericImage::new(CLIENT_IMAGE, CLIENT_TAG)
        .with_network("host")
        .with_startup_timeout(Duration::from_secs(60))
        .with_copy_to(
            CopyTargetOptions::new("/root/pin_key").with_mode(0o600),
            pin_key.private_openssh.clone().into_bytes(),
        )
        .start()
        .await
        .expect("start ssh-client container")
}

async fn exec(
    container: &ContainerAsync<GenericImage>,
    args: Vec<String>,
) -> (Option<i64>, String, String) {
    let mut res = container.exec(ExecCommand::new(args)).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

fn ssh_cmd(port: u16, extra: &[&str], command: &str) -> Vec<String> {
    let mut a = vec![
        "ssh".into(),
        "-p".into(),
        port.to_string(),
        "-i".into(),
        "/root/pin_key".into(),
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
    ];
    a.extend(extra.iter().map(|s| s.to_string()));
    a.push("deploy%node-e2e@127.0.0.1".into());
    if !command.is_empty() {
        a.push(command.into());
    }
    a
}

fn ssh_opts(port: u16) -> String {
    format!(
        "-p {port} -i /root/pin_key -o IdentitiesOnly=yes \
         -o PreferredAuthentications=publickey -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30"
    )
}

fn local_forward_script(gw_port: u16, lport: u16, target: &str) -> Vec<String> {
    let opts = ssh_opts(gw_port);
    vec![
        "bash".into(),
        "-c".into(),
        format!(
            "ssh {opts} -v -N -L {lport}:{target} deploy%node-e2e@127.0.0.1 >/tmp/ssh.log 2>&1 & \
             SSHPID=$!; sleep 5; \
             (exec 3<>/dev/tcp/127.0.0.1/{lport}; head -c 15 <&3) 2>/dev/null || true; \
             echo; echo '===SSHLOG==='; tail -20 /tmp/ssh.log; kill $SSHPID 2>/dev/null || true"
        ),
    ]
}

fn grant(cp: &MockCp, pin: &KeyMat) {
    cp.register_pin(&pin.fingerprint, "alice", &["deploy"]);
    cp.allow("alice", NODE_ID, "deploy");
}

fn wire_node(cp: &MockCp, host_key: &KeyMat, node_port: u16) {
    let (_l, cert_wire) = cp.sign_host_cert(&host_key.public_wire, &[NODE_ID], 3600);
    let trust = cp.host_ca_verification(cert_wire, &[NODE_ID]);
    cp.set_node_connection(NODE_ID, &format!("127.0.0.1:{node_port}"), trust);
}

#[tokio::test]
async fn local_forward_reaches_node_only_when_granted() -> anyhow::Result<()> {
    init_tracing();
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;

    cp.set_capabilities(NODE_ID, &[Capability::Shell]);
    let denied = client_container(&pin).await;
    let (_c, out_denied, _e) = exec(
        &denied,
        local_forward_script(gw_port, GRANTED_FORWARD_PORT, "127.0.0.1:22"),
    )
    .await;
    let banner_denied = out_denied.split("===SSHLOG===").next().unwrap_or("");
    assert!(
        !banner_denied.contains("SSH-2.0"),
        "an ungranted local forward must not reach the node (got {out_denied:?})"
    );

    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardLocal]);
    let ok = client_container(&pin).await;
    let (_c, out_ok, _e) = exec(
        &ok,
        local_forward_script(gw_port, GRANTED_FORWARD_PORT, "127.0.0.1:22"),
    )
    .await;
    let banner_ok = out_ok.split("===SSHLOG===").next().unwrap_or("");
    assert!(
        banner_ok.contains("SSH-2.0"),
        "a granted local forward must reach the node's sshd (full output: {out_ok})"
    );

    drop(denied);
    drop(ok);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn remote_forward_binds_on_node_only_when_granted() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;

    cp.set_capabilities(NODE_ID, &[Capability::Shell]);
    let denied = client_container(&pin).await;
    let (code_denied, _o, _e) = exec(
        &denied,
        ssh_cmd(
            gw_port,
            &[
                "-o",
                "ExitOnForwardFailure=yes",
                "-f",
                "-N",
                "-R",
                "15222:127.0.0.1:22",
            ],
            "",
        ),
    )
    .await;
    assert_ne!(
        code_denied,
        Some(0),
        "an ungranted remote forward must be refused"
    );

    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardRemote]);
    let ok = client_container(&pin).await;
    let fwd = format!("15222:127.0.0.1:{node_port}");
    let (code_ok, _o, _e) = exec(
        &ok,
        ssh_cmd(
            gw_port,
            &[
                "-o",
                "ExitOnForwardFailure=yes",
                "-f",
                "-N",
                "-M",
                "-S",
                "/tmp/cm",
                "-R",
                &fwd,
            ],
            "",
        ),
    )
    .await;
    assert_eq!(
        code_ok,
        Some(0),
        "a granted remote forward must bind on the node"
    );
    let (_c, out_ok, _e) = exec(
        &node,
        vec![
            "bash".into(),
            "-c".into(),
            "sleep 2; (exec 3<>/dev/tcp/127.0.0.1/15222; head -c 15 <&3) 2>/dev/null || true"
                .into(),
        ],
    )
    .await;
    assert!(
        out_ok.contains("SSH-2.0"),
        "a connection to the node-bound -R listener must relay back to the client (got {out_ok:?})"
    );

    let (code_cancel, _o, cancel_err) = exec(
        &ok,
        ssh_cmd(gw_port, &["-S", "/tmp/cm", "-O", "cancel", "-R", &fwd], ""),
    )
    .await;
    assert_eq!(
        code_cancel,
        Some(0),
        "cancel-tcpip-forward must be honored: {cancel_err}"
    );
    let (_c, out_after, _e) = exec(
        &node,
        vec![
            "bash".into(),
            "-c".into(),
            "sleep 1; (exec 3<>/dev/tcp/127.0.0.1/15222; head -c 15 <&3) 2>/dev/null || true"
                .into(),
        ],
    )
    .await;
    assert!(
        !out_after.contains("SSH-2.0"),
        "a cancelled remote forward must be unbound on the node (got {out_after:?})"
    );

    drop(denied);
    drop(ok);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn remote_forward_dynamic_port_is_allocated_and_relays_bytes() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardRemote]);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;

    let ok = client_container(&pin).await;
    let fwd = format!("0:127.0.0.1:{node_port}");
    let (code_ok, out_ok, err_ok) = exec(
        &ok,
        ssh_cmd(
            gw_port,
            &[
                "-o",
                "ExitOnForwardFailure=yes",
                "-v",
                "-f",
                "-N",
                "-M",
                "-S",
                "/tmp/cm",
                "-R",
                &fwd,
            ],
            "",
        ),
    )
    .await;
    assert_eq!(
        code_ok,
        Some(0),
        "a granted dynamic remote forward must succeed: {err_ok}"
    );

    let allocated: u16 = out_ok
        .lines()
        .chain(err_ok.lines())
        .find_map(|l| l.strip_prefix("Allocated port "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| {
            panic!("client did not report an allocated port (out={out_ok:?} err={err_ok:?})")
        })
        .parse()
        .expect("allocated port must be numeric");
    assert_ne!(allocated, 0, "the allocated port must be non-zero");

    let (_c, out, _e) = exec(
        &node,
        vec![
            "bash".into(),
            "-c".into(),
            format!(
                "sleep 2; (exec 3<>/dev/tcp/127.0.0.1/{allocated}; head -c 15 <&3) 2>/dev/null || true"
            ),
        ],
    )
    .await;
    assert!(
        out.contains("SSH-2.0"),
        "bytes must flow through the dynamically allocated port (got {out:?})"
    );

    drop(ok);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn x11_request_relayed_to_node_only_when_granted() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;
    let _ = node_port;

    // `ssh -Y` (TRUSTED X11) uses the local xauth cookie directly - unlike `-X`
    // (untrusted), which runs `xauth generate` against a live X server (absent
    // here). We set a dummy DISPLAY + cookie so the client actually SENDS the
    // x11-req; the `x11` capability is identical for -X/-Y.
    let x11_script = |gw_port: u16| -> Vec<String> {
        let opts = ssh_opts(gw_port);
        vec![
            "bash".into(),
            "-c".into(),
            format!(
                "export DISPLAY=:99; touch ~/.Xauthority; \
                 xauth add :99 . 0123456789abcdef0123456789abcdef 2>/dev/null; \
                 ssh {opts} -Y deploy%node-e2e@127.0.0.1 'printf DISPLAY=[%s] \"$DISPLAY\"'"
            ),
        ]
    };

    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::Exec]);
    let denied = client_container(&pin).await;
    let (_c, out_denied, _e) = exec(&denied, x11_script(gw_port)).await;
    assert!(
        out_denied.contains("DISPLAY=[]"),
        "an ungranted x11 session must not set DISPLAY (got {out_denied:?})"
    );

    cp.set_capabilities(
        NODE_ID,
        &[Capability::Shell, Capability::Exec, Capability::X11],
    );
    let ok = client_container(&pin).await;
    let (_c, out_ok, _e) = exec(&ok, x11_script(gw_port)).await;
    assert!(
        out_ok.contains("DISPLAY=[localhost:") || out_ok.contains("DISPLAY=[:"),
        "a granted x11 session must have DISPLAY set on the node (got {out_ok:?})"
    );

    drop(denied);
    drop(ok);
    drop(node);
    Ok(())
}

/// The on-node half of the X11 round trip: a real X11 client connection-setup
/// packet (X Window System Protocol §8) built from the node's OWN fake cookie
/// (the one the node's real sshd installed for the forwarded display, read back
/// via `xauth list`), so the client ssh's cookie-substitution relay accepts and
/// forwards it rather than closing the connection as an unauthenticated peer. A
/// marker appended after the fixed-size packet rides through unmodified -- only
/// the 16-byte auth-data field is ever rewritten in place. No X server or X
/// client library involved on either side.
///
/// The two length fields must be exact, because OpenSSH's `x11_open_helper`
/// rejects on `proto_len != strlen("MIT-MAGIC-COOKIE-1")` and then reads the
/// auth data at `12 + ((proto_len + 3) & ~3)`: 18 (`\x12`), and the name padded
/// to the 4-byte boundary, putting the cookie at offset 32.
const X11_MARKER: &str = "X11_ROUNDTRIP_MARKER_9f2a3";

async fn write_x11_probe_script(node: &ContainerAsync<GenericImage>) {
    let script = format!(
        r#"#!/bin/bash
set -eu
n=$(printf '%s' "$DISPLAY" | sed -E 's/^[^:]*:([0-9]+).*/\1/')
hex=$(xauth list 2>/dev/null | awk '{{print $3}}' | head -1)
port=$((6000 + n))
hdr='\x6c\x00\x0b\x00\x00\x00\x12\x00\x10\x00\x00\x00'
name='MIT-MAGIC-COOKIE-1\x00\x00'
data=''
i=0
while [ "$i" -lt 32 ]; do
  data="${{data}}\x${{hex:$i:2}}"
  i=$((i + 2))
done
exec 3<>/dev/tcp/127.0.0.1/"$port"
printf '%b' "${{hdr}}${{name}}${{data}}{X11_MARKER}\n" >&3
sleep 1
exec 3<&-
echo NODE_SENT_OK
"#
    );
    let (code, _o, e) = exec(
        node,
        vec![
            "bash".into(),
            "-c".into(),
            format!("cat > /tmp/x11send.sh <<'EOF'\n{script}EOF\nchmod +x /tmp/x11send.sh"),
        ],
    )
    .await;
    assert_eq!(code, Some(0), "writing the node-side x11 probe failed: {e}");
}

/// Client side: a raw listener stands in for the local X server the real x11
/// forward would relay to (`DISPLAY=127.0.0.1:99` -- an explicit host, so ssh's
/// local x11 forwarding dials out over TCP to 127.0.0.1:6099 instead of a unix
/// socket). Captures whatever the node-side probe sends through the reverse
/// channel.
fn x11_roundtrip_script(gw_port: u16) -> Vec<String> {
    let opts = ssh_opts(gw_port);
    vec![
        "bash".into(),
        "-c".into(),
        format!(
            "export DISPLAY=127.0.0.1:99; touch ~/.Xauthority; \
             xauth add 127.0.0.1:99 . 0123456789abcdef0123456789abcdef 2>/dev/null; \
             nc -l 6099 > /tmp/x11_capture.bin & NCPID=$!; \
             sleep 1; \
             ssh {opts} -Y deploy%node-e2e@127.0.0.1 'bash /tmp/x11send.sh'; \
             sleep 2; kill $NCPID 2>/dev/null || true; sleep 1; \
             echo '===CAPTURE==='; cat /tmp/x11_capture.bin | tr -c '[:print:]\\n' '.'"
        ),
    ]
}

/// The Gateway's relay here is pure pass-through (no cookie rewriting), so a red run
/// is more likely the probe than the relay: this failed once on the probe's own setup
/// packet, and reproduced identically against the node's sshd with no Gateway in the
/// path. Run it that way before suspecting the relay.
#[tokio::test]
async fn x11_reverse_channel_carries_real_bytes_end_to_end() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(
        NODE_ID,
        &[Capability::Shell, Capability::Exec, Capability::X11],
    );
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;
    write_x11_probe_script(&node).await;

    let client = client_container(&pin).await;
    let (_c, out, _e) = exec(&client, x11_roundtrip_script(gw_port)).await;
    let capture = out.split("===CAPTURE===").nth(1).unwrap_or("");
    assert!(
        capture.contains(X11_MARKER),
        "reverse x11 channel bytes must reach the client's display listener \
         (full output: {out})"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn agent_forwarding_is_always_refused_even_with_full_grant() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;

    cp.set_capabilities(
        NODE_ID,
        &[
            Capability::Shell,
            Capability::Exec,
            Capability::PortForwardLocal,
            Capability::PortForwardRemote,
            Capability::X11,
            Capability::AgentForward,
        ],
    );
    let client = client_container(&pin).await;
    let (_c, out, _e) = exec(
        &client,
        ssh_cmd(gw_port, &["-A"], "printf SOCK=[%s] \"$SSH_AUTH_SOCK\""),
    )
    .await;
    assert!(
        out.contains("SOCK=[]"),
        "agent forwarding must never be established, even with a full grant (got {out:?})"
    );

    drop(client);
    drop(node);
    Ok(())
}

async fn write_client_file(container: &ContainerAsync<GenericImage>, path: &str, content: &str) {
    let (code, _o, e) = exec(
        container,
        vec![
            "sh".into(),
            "-c".into(),
            format!("printf '%s' '{content}' > {path}"),
        ],
    )
    .await;
    assert_eq!(code, Some(0), "write {path} failed: {e}");
}

fn cert_authority_line(cp: &MockCp) -> String {
    let ca = ssh_key::PublicKey::from_bytes(&cp.host_ca_public_wire())
        .unwrap()
        .to_openssh()
        .unwrap();
    format!("@cert-authority * {ca}")
}

fn nested_proxyjump_ssh_config(gw_port: u16) -> String {
    format!(
        "Host jump\n\
         \tHostName 127.0.0.1\n\
         \tPort {gw_port}\n\
         \tUser deploy\n\
         \tIdentityFile /root/pin_key\n\
         \tIdentitiesOnly yes\n\
         \tPreferredAuthentications publickey\n\
         \tStrictHostKeyChecking no\n\
         \tUserKnownHostsFile /dev/null\n\
         \tBatchMode yes\n\
         \n\
         Host node-e2e\n\
         \tProxyJump jump\n\
         \tUser deploy\n\
         \tIdentityFile /root/pin_key\n\
         \tIdentitiesOnly yes\n\
         \tPreferredAuthentications publickey\n\
         \tUserKnownHostsFile /root/known_hosts_ca\n\
         \tStrictHostKeyChecking yes\n\
         \tBatchMode yes\n\
         \tConnectTimeout 30\n"
    )
}

/// One MITM hop only: a nested `direct-tcpip` is refused unconditionally, so no grant --
/// not even one carrying `port_forward_local` -- can open a nested forward chain.
#[tokio::test]
async fn nested_proxyjump_forward_refused_even_with_full_grant() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(
        NODE_ID,
        &[
            Capability::Shell,
            Capability::Exec,
            Capability::PortForwardLocal,
            Capability::PortForwardRemote,
            Capability::X11,
        ],
    );
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let mut cfg = gw_config(RecorderConfig::default());
    cfg.proxy_jump = gateway_core::config::ProxyJumpConfig { enabled: true };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(cfg), RecorderChoice::Null).await;

    let client = client_container(&pin).await;
    write_client_file(&client, "/root/known_hosts_ca", &cert_authority_line(&cp)).await;
    write_client_file(
        &client,
        "/root/ssh_config",
        &nested_proxyjump_ssh_config(gw_port),
    )
    .await;

    let (_c, out, _e) = exec(
        &client,
        vec![
            "bash".into(),
            "-c".into(),
            format!(
                "ssh -F /root/ssh_config -v -L {NESTED_PROXYJUMP_PORT}:127.0.0.1:22 node-e2e 'echo NESTED_OK; sleep 8' >/tmp/ssh.log 2>&1 & \
                 SSHPID=$!; sleep 5; \
                 (exec 3<>/dev/tcp/127.0.0.1/{NESTED_PROXYJUMP_PORT}; head -c 15 <&3) 2>/dev/null || true; \
                 echo; echo '===SSHLOG==='; wait $SSHPID; cat /tmp/ssh.log"
            ),
        ],
    )
    .await;
    let (probe, log) = out.split_once("===SSHLOG===").unwrap_or((out.as_str(), ""));
    assert!(
        log.contains("NESTED_OK"),
        "the ProxyJump session itself still runs (out: {out})"
    );
    assert!(
        !probe.contains("SSH-2.0"),
        "a nested direct-tcpip must be refused despite a full grant (probe: {probe:?})"
    );

    drop(client);
    drop(node);
    Ok(())
}

#[tokio::test]
async fn local_forward_records_metadata_only() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, cust_secret) = customer_keypair();
    cp.set_customer_key(
        "customer-key-1",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardLocal]);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Real,
    )
    .await;

    let client = client_container(&pin).await;
    let (_c, out, _e) = exec(
        &client,
        local_forward_script(gw_port, RECORDED_FORWARD_PORT, "127.0.0.1:22"),
    )
    .await;
    let banner = out.split("===SSHLOG===").next().unwrap_or("");
    assert!(
        banner.contains("SSH-2.0"),
        "forward must carry bytes (full output: {out})"
    );
    drop(client);

    let fin = await_finalized(&cp).await;
    assert_eq!(fin.status, RecordingStatus::Finalized as i32);
    let keys = cp.recorded_object_keys();
    assert_eq!(keys.len(), 1, "one WORM object for the session");
    let (status, object) = get_object(&s3, &keys[0]).await?;
    assert_eq!(status, 200);

    let header = seal::parse_header(&object).unwrap();
    let key = seal::unseal_data_key(&header, &cust_secret).unwrap();
    let plaintext = seal::decrypt_frames(&object, &header, &key).unwrap();
    let text = String::from_utf8_lossy(&plaintext);
    assert!(
        text.contains("port_forward.opened"),
        "opened marker present"
    );
    assert!(
        text.contains("port_forward.closed"),
        "closed marker present"
    );
    assert!(
        text.contains("127.0.0.1:22"),
        "target recorded in the audit"
    );
    assert!(
        !text.contains("SSH-2.0"),
        "forwarded byte content MUST NOT be captured (metadata-only)"
    );

    assert_eq!(
        fin.tunnel_audit.len(),
        1,
        "one tunnel audit for the -L channel"
    );
    let ta = &fin.tunnel_audit[0];
    assert_eq!(ta.capability, "port_forward_local");
    assert_eq!(ta.direction, "local");
    assert_eq!(ta.target, "127.0.0.1:22");
    assert!(ta.bytes_out > 0, "the node's banner bytes were counted");

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn a_lock_tears_down_a_live_forward() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardLocal]);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd) = start_gateway(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;

    cp.push_lock_after_recording_begins(gateway_core::pb::Lock {
        lock_id: "lock-fwd-1".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        reason: "incident".into(),
        ..Default::default()
    });

    let client = client_container(&pin).await;
    let (code, _o, _e) = exec(
        &client,
        ssh_cmd(
            gw_port,
            &["-L", &format!("{LOCKED_FORWARD_PORT}:127.0.0.1:22")],
            "sh -c 'echo READY; sleep 60'",
        ),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a locked session's forward must be torn down"
    );

    drop(client);
    drop(node);
    Ok(())
}

/// A control-master local forward (`-M -S ctl`), left running rather than killed,
/// so a later invocation can reuse the SAME connection.
fn master_local_forward_script(gw_port: u16, lport: u16, target: &str) -> Vec<String> {
    let opts = ssh_opts(gw_port);
    vec![
        "bash".into(),
        "-c".into(),
        format!(
            "{PROBE_FN} \
             ssh {opts} -v -N -f -M -S /tmp/cm -L {lport}:{target} deploy%node-e2e@127.0.0.1 \
             >/tmp/ssh1.log 2>&1; echo \"SSH_EXIT=$?\"; \
             probe {lport}; \
             echo; echo '===SSHLOG==='; cat /tmp/ssh1.log"
        ),
    ]
}

/// A second local forward added to the ALREADY-RUNNING master above (`-O forward`: no new
/// TCP/SSH connection) -- the channel this opens is the one whose admission proves whether
/// the live session, not just a new one, is re-checked.
fn second_local_forward_via_master(gw_port: u16, lport: u16, target: &str) -> Vec<String> {
    let opts = ssh_opts(gw_port);
    vec![
        "bash".into(),
        "-c".into(),
        format!(
            "{PROBE_FN} \
             ssh {opts} -S /tmp/cm -O forward -L {lport}:{target} deploy%node-e2e@127.0.0.1 \
             >/tmp/ssh2.log 2>&1; echo \"SSH_EXIT=$?\"; \
             probe {lport}; \
             echo; echo '===SSHLOG==='; cat /tmp/ssh2.log"
        ),
    ]
}

/// Nothing pushes a lock or a new decision to the Gateway when a node is relabeled --
/// the node's inventory labels just change in the CP. The lock here targets the label
/// the node moves TO, so it cannot match the ORIGINAL `Authorized.bindings` captured at
/// connect; only a fresh per-channel re-authorize (`local_recheck_value`, forced every
/// time here via `decision_ttl=0`) observes the new label. The refusal must land on the
/// LIVE, already-open connection at its next channel-open, not merely on a new session.
#[tokio::test]
async fn relabeling_a_node_mid_session_is_caught_at_the_next_recheck() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(NODE_ID, &[Capability::Shell, Capability::PortForwardLocal]);
    cp.set_node_labels(NODE_ID, &["tier=general"]);
    cp.set_decision_ttl(0);
    cp.add_lock(gateway_core::pb::Lock {
        lock_id: "lock-relabel-1".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_labels: vec!["tier=quarantine".into()],
            ..Default::default()
        }),
        reason: "quarantine".into(),
        ..Default::default()
    });
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);
    let (gw_port, _sd, lock_set) = start_gateway_observed(
        &cp,
        Arc::new(gw_config(RecorderConfig::default())),
        RecorderChoice::Null,
    )
    .await;
    // The mock CP does not deny on locks, so the refusal below rests entirely on the Gateway's
    // own lock set, which only the background lock feed fills. Wait until the Gateway holds the
    // lock rather than assume the feed has caught up.
    await_gateway_holds_lock(&lock_set, "tier=quarantine", "lock-relabel-1").await;

    let client = client_container(&pin).await;
    let (_c, out_first, _e) = exec(
        &client,
        master_local_forward_script(gw_port, RELABEL_FIRST_PORT, "127.0.0.1:22"),
    )
    .await;
    let banner_first = out_first.split("===SSHLOG===").next().unwrap_or("");
    assert!(
        banner_first.contains("PROBE=connected") && banner_first.contains("SSH-2.0"),
        "the first forward, before relabeling, must reach the node (full output: {out_first})"
    );

    cp.set_node_labels(NODE_ID, &["tier=quarantine"]);

    let (_c, out_second, _e) = exec(
        &client,
        second_local_forward_via_master(gw_port, RELABEL_SECOND_PORT, "127.0.0.1:22"),
    )
    .await;
    let banner_second = out_second.split("===SSHLOG===").next().unwrap_or("");
    // The forward has to be listening and the read has to end, or "no banner" proves nothing:
    // a forward that never came up and a refused channel would look the same.
    assert!(
        banner_second.contains("SSH_EXIT=0") && banner_second.contains("PROBE=connected"),
        "the second forward must be added to the live master and accept the probe, so its \
         channel open actually reaches the Gateway (full output: {out_second})"
    );
    assert!(
        !banner_second.contains("PROBE=read-failed"),
        "a refused channel closes the probe; it must not hang (full output: {out_second})"
    );
    assert!(
        !banner_second.contains("SSH-2.0"),
        "a relabel into a locked facet must refuse the NEXT channel on the live \
         session (full output: {out_second})"
    );

    drop(client);
    drop(node);
    Ok(())
}

async fn get_object(s3: &S3Target, object_key: &str) -> anyhow::Result<(u16, Vec<u8>)> {
    let path = format!("/{}/{}", s3.bucket, object_key);
    let (url, _h) = sigv4::presign(s3, "GET", &path, &[], &[], 900);
    sigv4::http_send("GET", &url, &[], Vec::new()).await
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
