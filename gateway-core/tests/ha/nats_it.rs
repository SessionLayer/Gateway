use std::time::Duration;

use gateway_core::ha::coordination::CoordinationBackend;
use gateway_core::ha::nats::NatsBackend;
use gateway_core::pbgw::DialBackSignal;
use testcontainers::core::WaitFor;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};

use futures_util::stream::BoxStream;
use futures_util::StreamExt;

/// The coordination bus the HA tests run against: NATS 2.10 (`nats:2.10-alpine`),
/// pinned by the digest of the multi-platform index so every run pulls the same image,
/// and pulled from the project's mirror.
const NATS_IMAGE: &str = "ghcr.io/sessionlayer/mirror";
const NATS_TAG: &str =
    "nats-2.10-alpine-b83efabe3e7d@sha256:b83efabe3e7def1e0a4a31ec6e078999bb17c80363f881df35edc70fcb6bb927";
const NATS_PORT: u16 = 4222;

async fn start_nats() -> anyhow::Result<(ContainerAsync<GenericImage>, String)> {
    crate::support::docker::ensure_docker_host();
    let container = GenericImage::new(NATS_IMAGE, NATS_TAG)
        .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
        .with_startup_timeout(Duration::from_secs(90))
        .start()
        .await?;
    let port = container.get_host_port_ipv4(NATS_PORT).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

async fn wait_connected(backend: &NatsBackend) {
    for _ in 0..300 {
        if backend.is_connected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("NATS backend did not connect within the bound");
}

async fn publish_until_received(
    ingress: &NatsBackend,
    sub: &mut BoxStream<'static, DialBackSignal>,
    signal: &DialBackSignal,
) -> DialBackSignal {
    for _ in 0..40 {
        ingress
            .publish_dial_back(&signal.owner_gateway_id, signal)
            .await
            .expect("publish to a live broker succeeds");
        if let Ok(Some(got)) = tokio::time::timeout(Duration::from_millis(400), sub.next()).await {
            return got;
        }
    }
    panic!("the published signal never arrived over NATS");
}

#[tokio::test]
async fn a_signal_reaches_the_owner_via_a_real_nats_server() -> anyhow::Result<()> {
    let (_container, url) = start_nats().await?;

    let owner = NatsBackend::connect(&url, "sl")?;
    let ingress = NatsBackend::connect(&url, "sl")?;
    wait_connected(&owner).await;
    wait_connected(&ingress).await;

    let mut sub = owner.subscribe("gw-B");
    let signal = DialBackSignal {
        node_id: "node-uuid".into(),
        node_name: "web-01".into(),
        session_id: "sess-x".into(),
        ingress_gateway_id: "gw-A".into(),
        ingress_relay_addr: "gw-a.internal:9444".into(),
        owner_gateway_id: "gw-B".into(),
        owner_nonce: 9,
        principal: "deploy".into(),
        relay_token: "SLGW1.aa.bb".into(),
        exp_epoch_ms: 1,
    };

    let got = publish_until_received(&ingress, &mut sub, &signal).await;
    assert_eq!(got.node_name, "web-01");
    assert_eq!(got.owner_gateway_id, "gw-B");
    assert_eq!(got.owner_nonce, 9);
    assert_eq!(got.relay_token, "SLGW1.aa.bb");

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        ingress.is_connected() && owner.is_connected(),
        "connections stay live across an idle gap"
    );
    let got2 = publish_until_received(&ingress, &mut sub, &signal).await;
    assert_eq!(got2.node_name, "web-01");

    Ok(())
}
