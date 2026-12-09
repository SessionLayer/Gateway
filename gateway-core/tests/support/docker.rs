#![allow(dead_code)] // shared across several test binaries; not all use every item.

use std::time::Duration;

use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};

use super::sigv4::{self, S3Target};

/// The WORM object store the recorder uploads to: SeaweedFS (weed 4.56,
/// `chrislusf/seaweedfs:4.56`), pinned by digest and pulled from the project's mirror.
/// Its S3 gateway provides what the upload path depends on - buckets created with
/// object lock (and therefore versioning), presigned PUTs whose signed
/// `x-amz-object-lock-*` headers are enforced, and per-object retention.
pub const SEAWEEDFS_IMAGE: &str = "ghcr.io/sessionlayer/mirror";
pub const SEAWEEDFS_TAG: &str =
    "chrislusf-seaweedfs-4.56-01e431db4f26@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d";
pub const S3_ACCESS_KEY: &str = "sessionlayer-test";
pub const S3_SECRET_KEY: &str = "sessionlayer-test-secret";
pub const BUCKET: &str = "recordings";
const S3_PORT: u16 = 8333;

pub fn ensure_docker_host() {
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

pub fn container_reachable_host_ip() -> std::net::IpAddr {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("1.1.1.1:80")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .expect("a routable local address")
}

pub async fn build_image_with_args(
    subdir: &str,
    tag: &str,
    build_args: &[(&str, &str)],
) -> anyhow::Result<()> {
    ensure_docker_host();
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("tests/fixtures")
        .join(subdir);
    anyhow::ensure!(dir.is_dir(), "fixture missing: {}", dir.display());

    let tag = tag.to_string();
    let args: Vec<String> = build_args
        .iter()
        .flat_map(|(k, v)| ["--build-arg".to_string(), format!("{k}={v}")])
        .collect();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("docker")
            .args(["build", "-t", &tag])
            .args(&args)
            .arg(&dir)
            .output()
    })
    .await??;
    anyhow::ensure!(
        out.status.success(),
        "docker build of {subdir} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

pub async fn build_image(subdir: &str, tag: &str) -> anyhow::Result<()> {
    build_image_with_args(subdir, tag, &[]).await
}

/// Start a single-node SeaweedFS (master, volume, filer and S3 gateway in one
/// process) with one S3 identity, and create [`BUCKET`] with object lock enabled.
pub async fn start_seaweedfs() -> anyhow::Result<(ContainerAsync<GenericImage>, S3Target)> {
    ensure_docker_host();
    let identities = format!(
        r#"{{"identities":[{{"name":"admin","credentials":[{{"accessKey":"{S3_ACCESS_KEY}","secretKey":"{S3_SECRET_KEY}"}}],"actions":["Admin","Read","Write","List","Tagging"]}}]}}"#
    );
    let container = GenericImage::new(SEAWEEDFS_IMAGE, SEAWEEDFS_TAG)
        .with_wait_for(WaitFor::message_on_stderr("Start Seaweed S3 API Server"))
        .with_startup_timeout(Duration::from_secs(120))
        // Only the S3 port: the image exposes eight, and each published port is one
        // more ephemeral host port for parallel tests to contend over.
        .with_mapped_port(0, S3_PORT.tcp())
        .with_copy_to("/etc/s3.json", identities.into_bytes())
        .with_cmd([
            "server",
            "-s3",
            "-s3.config=/etc/s3.json",
            "-master.volumeSizeLimitMB=64",
            "-volume.max=20",
        ])
        .start()
        .await?;
    let port = container.get_host_port_ipv4(S3_PORT).await?;
    let s3 = S3Target {
        endpoint: format!("127.0.0.1:{port}"),
        access_key: S3_ACCESS_KEY.to_string(),
        secret_key: S3_SECRET_KEY.to_string(),
        region: "us-east-1".to_string(),
        bucket: BUCKET.to_string(),
    };
    wait_s3_ready(&s3).await?;
    create_bucket_with_lock(&s3).await?;
    Ok((container, s3))
}

/// SeaweedFS has no unauthenticated health endpoint on the S3 port. An anonymous
/// `GET /` is answered 403 once the gateway is serving with its identities loaded,
/// which is the state the bucket creation below needs.
async fn wait_s3_ready(s3: &S3Target) -> anyhow::Result<()> {
    let url = format!("http://{}/", s3.endpoint);
    for _ in 0..120 {
        if let Ok((403, _)) = sigv4::http_send("GET", &url, &[], Vec::new()).await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    anyhow::bail!("the SeaweedFS S3 gateway did not become ready");
}

async fn create_bucket_with_lock(s3: &S3Target) -> anyhow::Result<()> {
    let path = format!("/{}", s3.bucket);
    let (url, headers) = sigv4::presign(
        s3,
        "PUT",
        &path,
        &[],
        &[("x-amz-bucket-object-lock-enabled", "true")],
        900,
    );
    let hdrs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (status, body) = sigv4::http_send("PUT", &url, &hdrs, Vec::new()).await?;
    anyhow::ensure!(
        status == 200,
        "create bucket failed ({status}): {}",
        String::from_utf8_lossy(&body)
    );
    Ok(())
}

pub async fn get_object(s3: &S3Target, object_key: &str) -> anyhow::Result<(u16, Vec<u8>)> {
    let path = format!("/{}/{}", s3.bucket, object_key);
    let (url, _h) = sigv4::presign(s3, "GET", &path, &[], &[], 900);
    sigv4::http_send("GET", &url, &[], Vec::new()).await
}
