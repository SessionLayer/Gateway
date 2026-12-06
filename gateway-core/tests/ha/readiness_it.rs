//! `/readyz` against a real lock feed from the mock Control Plane: unready until the first
//! lock snapshot, ready while the feed is live, unready again once the CP's feed goes away,
//! and `draining` once the drain starts.

use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_core::config::{ReevalConfig, SshServerConfig};
use gateway_core::ha::readiness::{self, ReadinessState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::support::MockCp;

async fn probe(addr: std::net::SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: gw\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

async fn until(addr: std::net::SocketAddr, want: &str, limit: Duration) -> String {
    let started = Instant::now();
    loop {
        let response = probe(addr).await;
        if response.starts_with(want) {
            return response;
        }
        assert!(
            started.elapsed() < limit,
            "/readyz never answered {want:?} within {limit:?}; last: {response:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn readyz_follows_the_lock_feed_and_the_drain() {
    let cp = MockCp::start().await;
    cp.set_lock_feed_down(true);
    let config = Arc::new(SshServerConfig {
        reeval: ReevalConfig {
            lock_feed_unhealthy_after_secs: 3,
            ..Default::default()
        },
        ..Default::default()
    });
    let deps = crate::support::outer_leg_deps(&cp, config).await;
    assert!(
        !deps.lock_set.healthy(),
        "the feed is refused, so no snapshot"
    );

    let (accepting_tx, accepting) = tokio::sync::watch::channel(true);
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let listener = readiness::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(readiness::serve(
        listener,
        ReadinessState::new(accepting, Some(deps.lock_set.clone())),
        stop,
    ));

    let before = probe(addr).await;
    assert!(
        before.starts_with("HTTP/1.1 503") && before.ends_with("control plane unavailable\n"),
        "before the first lock snapshot: {before:?}"
    );

    cp.set_lock_feed_down(false);
    let ready = until(addr, "HTTP/1.1 200", Duration::from_secs(20)).await;
    assert!(ready.ends_with("ready\n"), "{ready:?}");

    // The CP's feed goes away mid-stream, as when the CP is down or partitioned.
    cp.set_lock_feed_down(true);
    let down = until(addr, "HTTP/1.1 503", Duration::from_secs(10)).await;
    assert!(down.ends_with("control plane unavailable\n"), "{down:?}");

    cp.set_lock_feed_down(false);
    until(addr, "HTTP/1.1 200", Duration::from_secs(20)).await;
    accepting_tx.send(false).unwrap();
    let draining = probe(addr).await;
    assert!(
        draining.starts_with("HTTP/1.1 503") && draining.ends_with("draining\n"),
        "{draining:?}"
    );
}
