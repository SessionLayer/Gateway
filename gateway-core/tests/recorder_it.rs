mod support;

use std::sync::Arc;
use std::time::Duration;

use gateway_core::config::{
    DeviceFlowConfig, InnerLegServerConfig, RecorderConfig, SshServerConfig,
};
use gateway_core::pb::{Capability, KeySealAlgorithm, RecordingStatus};
use gateway_core::ssh;
use gateway_core::ssh::recorder::{chain, seal};
use getrandom::SysRng;
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use rand_core::UnwrapErr;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use support::docker::start_seaweedfs;
use support::sigv4::{self, S3Target};
use support::{MockCp, RecorderChoice};
use testcontainers::core::WaitFor;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, ImageExt};

const CLIENT_IMAGE: &str = "sessionlayer-gw-sshclient";
const CLIENT_TAG: &str = "test";
const NODE_IMAGE: &str = "sessionlayer-gw-testnode";
const NODE_TAG: &str = "test";
const NODE_ID: &str = "node-e2e";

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

/// A customer P-256 keypair: the DER SPKI public key configured on the CP, and the
/// secret kept in the test to prove decryptability (the platform holds the public
/// half and never the secret).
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

async fn get_object(s3: &S3Target, object_key: &str) -> anyhow::Result<(u16, Vec<u8>)> {
    let path = format!("/{}/{}", s3.bucket, object_key);
    let (url, _h) = sigv4::presign(s3, "GET", &path, &[], &[], 900);
    sigv4::http_send("GET", &url, &[], Vec::new()).await
}

async fn start_gateway(
    cp: &MockCp,
    config: Arc<SshServerConfig>,
) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let connector = Arc::new(ssh::connector::AgentlessDial::new(Duration::from_secs(
        config.inner.connect_timeout_secs,
    )));
    let deps =
        support::outer_leg_deps_with(cp, config.clone(), connector, RecorderChoice::Real).await;
    let server = ssh::bind(config, deps).await.unwrap();
    let port = server.local_addr().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (port, tx)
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

async fn ssh_exec(
    container: &ContainerAsync<GenericImage>,
    args: Vec<String>,
) -> (Option<i64>, String, String) {
    use testcontainers::core::ExecCommand;
    let mut res = container.exec(ExecCommand::new(args)).await.expect("exec");
    let stdout = String::from_utf8_lossy(&res.stdout_to_vec().await.unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&res.stderr_to_vec().await.unwrap()).into_owned();
    let code = res.exit_code().await.unwrap();
    (code, stdout, stderr)
}

fn ssh_cmd(port: u16, extra: &[&str], target: &str, command: &str) -> Vec<String> {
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
    a.push(format!("{target}@127.0.0.1"));
    if !command.is_empty() {
        a.push(command.into());
    }
    a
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

async fn await_finalized(cp: &MockCp) -> gateway_core::pb::FinalizeRecordingRequest {
    for _ in 0..80 {
        let fins = cp.finalized_recordings();
        if let Some(f) = fins.into_iter().next() {
            return f;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("the recording was never finalized");
}

#[tokio::test]
async fn terminal_session_is_recorded_encrypted_and_worm_locked() -> anyhow::Result<()> {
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
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo IT_WORKS_RECORDED"),
    )
    .await;
    assert_eq!(code, Some(0), "session must run; stderr={stderr}");
    assert!(stdout.contains("IT_WORKS_RECORDED"));

    let fin = await_finalized(&cp).await;
    assert_eq!(fin.status, RecordingStatus::Finalized as i32);
    assert!(
        fin.hash_chain_head.starts_with("sha256:"),
        "hash-chain head committed"
    );
    assert!(fin.byte_len > 0);
    assert!(
        cp.request_upload_count() >= 1,
        "the WORM credential is issued at upload time via RequestUpload"
    );

    let object_keys = cp.recorded_object_keys();
    assert_eq!(
        object_keys.len(),
        1,
        "one recording, one object (single-object cred)"
    );
    let (status, object) = get_object(&s3, &object_keys[0]).await?;
    assert_eq!(status, 200, "the object is present in the WORM store");
    assert_eq!(
        object.len() as i64,
        fin.byte_len,
        "finalize byte_len matches the object"
    );
    assert_eq!(
        chain::sha256_hex(&object),
        fin.content_digest,
        "finalize content_digest is over the uploaded ciphertext"
    );

    let header = seal::parse_header(&object).unwrap();
    let (_other_pub, other_secret) = customer_keypair();
    assert!(
        seal::unseal_data_key(&header, &other_secret).is_err(),
        "the recording must NOT be decryptable without the customer private key"
    );

    let key = seal::unseal_data_key(&header, &cust_secret).unwrap();
    let plaintext = seal::decrypt_frames(&object, &header, &key).unwrap();
    let text = String::from_utf8_lossy(&plaintext);
    assert!(
        text.contains("\"version\":2"),
        "asciicast v2 header present"
    );
    assert!(
        text.contains("IT_WORKS_RECORDED"),
        "the node output is captured in the recording"
    );

    let ret_path = format!("/{}/{}", s3.bucket, object_keys[0]);
    let (ret_url, _h) = sigv4::presign(&s3, "GET", &ret_path, &[("retention", "")], &[], 900);
    let (ret_status, ret_body) = sigv4::http_send("GET", &ret_url, &[], Vec::new()).await?;
    assert_eq!(ret_status, 200, "the object carries a retention config");
    assert!(
        String::from_utf8_lossy(&ret_body).contains("COMPLIANCE"),
        "the object is COMPLIANCE-locked (WORM); body={}",
        String::from_utf8_lossy(&ret_body)
    );

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn sftp_transfer_is_audited() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    let (cust_pub_der, _secret) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(
        NODE_ID,
        &[Capability::Shell, Capability::Exec, Capability::Sftp],
    );
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    let script = format!(
        "set -e; head -c 4096 /dev/urandom > /tmp/upload.bin; \
         printf 'put /tmp/upload.bin /tmp/remote.bin\\nget /tmp/remote.bin /tmp/back.bin\\nquit\\n' | \
         sftp -i /root/pin_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -o BatchMode=yes -P {gw_port} -b - deploy%node-e2e@127.0.0.1"
    );
    let (code, _o, stderr) = ssh_exec(&client, vec!["sh".into(), "-c".into(), script]).await;
    assert_eq!(code, Some(0), "sftp put+get must succeed; stderr={stderr}");

    let fin = await_finalized(&cp).await;
    let uploads: Vec<_> = fin
        .sftp_audit
        .iter()
        .filter(|a| a.direction == "upload")
        .collect();
    let downloads: Vec<_> = fin
        .sftp_audit
        .iter()
        .filter(|a| a.direction == "download")
        .collect();
    assert!(
        !uploads.is_empty(),
        "an upload was audited; audit={:?}",
        fin.sftp_audit
    );
    assert!(
        !downloads.is_empty(),
        "a download was audited; audit={:?}",
        fin.sftp_audit
    );
    let up = uploads[0];
    assert_eq!(up.size, 4096, "upload size captured");
    assert!(up.sha256.starts_with("sha256:") && up.sha256.len() == "sha256:".len() + 64);
    assert!(
        up.path.contains("remote.bin"),
        "upload path captured: {}",
        up.path
    );
    assert_eq!(up.sha256, downloads[0].sha256, "same content round-trips");

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn a_long_sftp_session_finalizes_with_bounded_audit_lists() -> anyhow::Result<()> {
    use prost::Message;

    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    let (cust_pub_der, _secret) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    cp.set_capabilities(
        NODE_ID,
        &[Capability::Shell, Capability::Exec, Capability::Sftp],
    );
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    // More operations than one audit list may carry, each a separate audited SFTP request.
    const OPS: usize = 4200;
    let script = format!(
        "set -e; for i in $(seq 1 {OPS}); do echo \"mkdir /tmp/d$i\"; done > /tmp/batch; \
         echo quit >> /tmp/batch; \
         sftp -i /root/pin_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -o BatchMode=yes -P {gw_port} -b /tmp/batch deploy%node-e2e@127.0.0.1"
    );
    let (code, _o, stderr) = ssh_exec(&client, vec!["sh".into(), "-c".into(), script]).await;
    assert_eq!(
        code,
        Some(0),
        "the sftp batch must succeed; stderr={stderr}"
    );

    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "the recording is committed, not lost to the finalize's size"
    );
    assert_eq!(fin.sftp_audit.len(), 4096, "the entry bound");
    assert!(
        fin.sftp_audit.len() as u64 + fin.sftp_audit_omitted >= OPS as u64,
        "every operation is either listed or counted: kept {} + omitted {}",
        fin.sftp_audit.len(),
        fin.sftp_audit_omitted
    );
    assert_eq!(fin.tunnel_audit_omitted, 0);
    let mkdirs: Vec<_> = fin
        .sftp_audit
        .iter()
        .filter(|a| a.operation == "mkdir")
        .collect();
    assert!(
        mkdirs.first().is_some_and(|a| a.path.ends_with("/d1")),
        "the first operations are the ones kept"
    );
    let size = fin.encoded_len();
    assert!(
        size > 64 * 1024,
        "large enough to have exceeded the old 64 KiB limit: {size}"
    );
    assert!(
        size <= 4 * 1024 * 1024,
        "within the CP's 4 MiB limit: {size}"
    );

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn strict_mode_refuses_when_no_customer_key() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    // Deliberately DO NOT configure a customer key (keystroke capture is always on).

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo SHOULD_NOT_RUN"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "no customer key ⇒ the session must be refused"
    );
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the command must NOT run on the node (recording is mandatory)"
    );
    assert!(
        stderr.contains("recording unavailable"),
        "the user sees the strict recording-unavailable outcome; stderr={stderr}"
    );

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn strict_mode_refuses_when_spool_is_unwritable() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3);
    let (cust_pub_der, _s) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        strict: true,
        spool_dir: Some(std::path::PathBuf::from("/nonexistent/sessionlayer-spool")),
        spool_memory_threshold_bytes: 0,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo SHOULD_NOT_RUN"),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a broken recording spool must refuse the session"
    );
    assert!(!stdout.contains("SHOULD_NOT_RUN"));
    assert!(
        stderr.contains("recording unavailable"),
        "strict recording failure → refused; stderr={stderr}"
    );

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn long_session_uploads_with_upload_time_credential() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, _s) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    cp.set_upload_ttl_secs(5);

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "sleep 12; echo LONG_DONE"),
    )
    .await;
    assert_eq!(code, Some(0), "long session must run; stderr={stderr}");
    assert!(stdout.contains("LONG_DONE"));

    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "a session longer than the credential TTL still uploads (upload-time cred)"
    );
    assert!(cp.request_upload_count() >= 1);
    let keys = cp.recorded_object_keys();
    let (status, _obj) = get_object(&s3, &keys[0]).await?;
    assert_eq!(status, 200, "the object landed in the WORM bucket");

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn spilled_recording_streams_from_temp_file() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, cust_secret) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let recorder = RecorderConfig {
        spool_memory_threshold_bytes: 0,
        ..RecorderConfig::default()
    };
    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(recorder))).await;
    let client = client_container(&pin).await;

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo SPILLED_OK"),
    )
    .await;
    assert_eq!(code, Some(0), "session must run; stderr={stderr}");
    assert!(stdout.contains("SPILLED_OK"));

    let fin = await_finalized(&cp).await;
    assert_eq!(fin.status, RecordingStatus::Finalized as i32);

    let keys = cp.recorded_object_keys();
    let (status, object) = get_object(&s3, &keys[0]).await?;
    assert_eq!(status, 200);
    assert_eq!(
        object.len() as i64,
        fin.byte_len,
        "streamed len matches finalize"
    );
    assert_eq!(chain::sha256_hex(&object), fin.content_digest);
    let header = seal::parse_header(&object).unwrap();
    let key = seal::unseal_data_key(&header, &cust_secret).unwrap();
    let plaintext = seal::decrypt_frames(&object, &header, &key).unwrap();
    assert!(String::from_utf8_lossy(&plaintext).contains("SPILLED_OK"));

    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn a_lock_tears_down_a_live_recorded_session_and_finalizes_the_recording(
) -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, _cust_secret) = customer_keypair();
    cp.set_customer_key(
        "customer-key-1",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    cp.push_lock_after_recording_begins(gateway_core::pb::Lock {
        lock_id: "lock-incident-1".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        expires_at_epoch_seconds: 0,
        created_at_epoch_seconds: 0,
        reason: "incident response".into(),
        ..Default::default()
    });

    let (code, _stdout, _stderr) = ssh_exec(
        &client,
        ssh_cmd(
            gw_port,
            &[],
            "deploy%node-e2e",
            "sh -c 'echo TEARDOWN_READY; sleep 60'",
        ),
    )
    .await;
    assert_ne!(
        code,
        Some(0),
        "a locked session must be torn down, not exit cleanly"
    );

    let fin = await_finalized(&cp).await;
    assert_eq!(
        fin.status,
        RecordingStatus::Finalized as i32,
        "the recording is finalized despite the lock teardown (not orphaned)"
    );
    assert!(fin.hash_chain_head.starts_with("sha256:"));
    assert!(fin.byte_len > 0);
    let object_keys = cp.recorded_object_keys();
    assert_eq!(
        object_keys.len(),
        1,
        "the recording landed as one WORM object"
    );
    let (status, _object) = get_object(&s3, &object_keys[0]).await?;
    assert_eq!(
        status, 200,
        "the finalized recording is present in the WORM store"
    );

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn a_best_effort_lock_leaves_a_live_session_running_but_denies_new() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, _s) = customer_keypair();
    cp.set_customer_key(
        "ck",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );

    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    cp.push_lock_after_recording_begins(gateway_core::pb::Lock {
        lock_id: "lock-best-effort-1".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        expires_at_epoch_seconds: 0,
        created_at_epoch_seconds: 0,
        reason: "soft quarantine".into(),
        mode: gateway_core::pb::LockMode::BestEffort as i32,
    });

    let (code, stdout, stderr) = ssh_exec(
        &client,
        ssh_cmd(
            gw_port,
            &[],
            "deploy%node-e2e",
            "sh -c 'echo LIVE_UP; sleep 3; echo LIVE_DONE'",
        ),
    )
    .await;
    assert_eq!(
        code,
        Some(0),
        "a best_effort lock must NOT tear the live session down; stderr={stderr}"
    );
    assert!(
        stdout.contains("LIVE_DONE"),
        "the live session ran to completion despite the best_effort lock; stdout={stdout}"
    );

    let fin = await_finalized(&cp).await;
    assert_eq!(fin.status, RecordingStatus::Finalized as i32);

    let (code2, stdout2, _e2) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo SHOULD_NOT_RUN"),
    )
    .await;
    assert_ne!(
        code2,
        Some(0),
        "a best_effort lock must still DENY a new session"
    );
    assert!(
        !stdout2.contains("SHOULD_NOT_RUN"),
        "a new session on a best_effort-locked node must not run"
    );

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

#[tokio::test]
async fn a_pushed_lock_denies_a_new_session() -> anyhow::Result<()> {
    build_images().await?;
    let cp = MockCp::start().await;
    let (store, s3) = start_seaweedfs().await?;
    cp.set_s3_target(s3.clone());
    let (cust_pub_der, _c) = customer_keypair();
    cp.set_customer_key(
        "k",
        cust_pub_der,
        KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm,
    );
    let pin = gen_key(Algorithm::Ed25519);
    let host_key = gen_key(Algorithm::Ed25519);
    grant(&cp, &pin);
    let (node, node_port) = start_node(&cp, &host_key).await?;
    wire_node(&cp, &host_key, node_port);

    cp.add_lock(gateway_core::pb::Lock {
        lock_id: "pre-lock".into(),
        target: Some(gateway_core::pb::LockTarget {
            node_ids: vec![NODE_ID.to_string()],
            ..Default::default()
        }),
        expires_at_epoch_seconds: 0,
        created_at_epoch_seconds: 0,
        reason: "quarantined".into(),
        ..Default::default()
    });

    let (gw_port, _sd) = start_gateway(&cp, Arc::new(gw_config(RecorderConfig::default()))).await;
    let client = client_container(&pin).await;

    let (code, stdout, _stderr) = ssh_exec(
        &client,
        ssh_cmd(gw_port, &[], "deploy%node-e2e", "echo SHOULD_NOT_RUN"),
    )
    .await;
    assert_ne!(code, Some(0), "a locked target must be refused");
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "the command must never run on a locked target"
    );

    drop(client);
    drop(node);
    drop(store);
    Ok(())
}

/// A one-shot https object store: reads a single PUT, answers 200 with a version id, and yields
/// the body it received - or `None` when the TLS handshake never completes.
async fn spawn_https_store(
    leaf: support::IssuedLeaf,
) -> (u16, tokio::task::JoinHandle<Option<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = support::raw_server_config(leaf.cert_der, leaf.key_pkcs8_der, None);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.ok()?;
        let mut tls = acceptor.accept(tcp).await.ok()?;
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let n = tls.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            request.extend_from_slice(&chunk[..n]);
            if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))?
            .trim()
            .parse()
            .ok()?;
        while request.len() < head_end + len {
            let n = tls.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            request.extend_from_slice(&chunk[..n]);
        }
        tls.write_all(
            b"HTTP/1.1 200 OK\r\nx-amz-version-id: v-https-1\r\ncontent-length: 0\r\n\r\n",
        )
        .await
        .ok()?;
        let _ = tls.shutdown().await;
        Some(request[head_end..head_end + len].to_vec())
    });
    (port, store)
}

/// An https store is trusted through `upload_ca_pem_path` and nothing else: with the CA file the
/// PUT lands, with no CA it never leaves the Gateway, and a store whose certificate another CA
/// signed is refused at the handshake.
#[tokio::test]
async fn https_upload_trusts_exactly_the_configured_ca() {
    use gateway_core::ssh::recorder::upload::{
        build_upload_tls, HttpUploader, UploadError, UploadSource,
    };
    use std::collections::BTreeMap;

    gateway_core::tls::install_ring_provider();
    let store_ca = support::TestCa::generate("object store CA");
    let issue = |ca: &support::TestCa| {
        ca.issue_leaf(
            "127.0.0.1",
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
            rcgen::date_time_ymd(2020, 1, 1),
            rcgen::date_time_ymd(2100, 1, 1),
        )
    };
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("store-ca.pem");
    std::fs::write(&ca_path, store_ca.cert_pem()).unwrap();
    let tls = build_upload_tls(&std::fs::read(&ca_path).unwrap()).unwrap();
    let uploader = HttpUploader::new(Duration::from_secs(5), true, Some(tls));
    let body = bytes::Bytes::from_static(b"sealed recording frames");
    let headers = BTreeMap::new();

    let (port, store) = spawn_https_store(issue(&store_ca)).await;
    let url = format!("https://127.0.0.1:{port}/recordings/obj-1?X-Amz-Signature=abc");
    let version = uploader
        .put(&url, &headers, &UploadSource::Mem(body.clone()))
        .await
        .expect("the PUT verifies the store against the configured CA");
    assert_eq!(version.as_deref(), Some("v-https-1"));
    assert_eq!(store.await.unwrap().as_deref(), Some(&body[..]));

    let no_ca = HttpUploader::new(Duration::from_secs(5), true, None);
    let err = no_ca
        .put(&url, &headers, &UploadSource::Mem(body.clone()))
        .await
        .expect_err("an https store with no CA configured is refused");
    assert!(matches!(err, UploadError::NoTls), "{err:?}");

    let (port, store) = spawn_https_store(issue(&support::TestCa::generate("another CA"))).await;
    let err = uploader
        .put(
            &format!("https://127.0.0.1:{port}/recordings/obj-2"),
            &headers,
            &UploadSource::Mem(body),
        )
        .await
        .expect_err("a store certificate from another CA is refused");
    assert!(matches!(err, UploadError::Transport), "{err:?}");
    assert_eq!(store.await.unwrap(), None, "no bytes reached that store");
}
