//! `/readyz`: whether this Gateway should be sent new connections.
//!
//! Ready means three things: it is not draining, it holds a lock snapshot from the Control
//! Plane, and that lock feed is live. The feed is the Gateway's standing channel to the CP: it
//! carries a heartbeat, so a CP that is down, partitioned away or not yet reached shows up here
//! within `ssh.reeval.lock_feed_unhealthy_after_secs`. A Gateway in that state can admit no new
//! session (every authorization needs the CP), so a load balancer does better sending new
//! connections to one that can. Connections already open are not affected.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::ssh::locks::LockSet;

const READY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nready\n";
const DRAINING: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndraining\n";
const CP_UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\ncontrol plane unavailable\n";

const PROBE_READ_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    Draining,
    ControlPlaneUnavailable,
}

#[derive(Clone)]
pub struct ReadinessState {
    accepting: watch::Receiver<bool>,
    lock_feed: Option<Arc<LockSet>>,
}

impl ReadinessState {
    /// `accepting` turns false when the drain starts. `lock_feed` is the outer leg's lock set,
    /// absent when this Gateway serves no SSH (then only the drain counts).
    pub fn new(accepting: watch::Receiver<bool>, lock_feed: Option<Arc<LockSet>>) -> Self {
        Self {
            accepting,
            lock_feed,
        }
    }

    pub fn current(&self) -> Readiness {
        if !*self.accepting.borrow() {
            return Readiness::Draining;
        }
        match &self.lock_feed {
            Some(locks) if !locks.healthy() => Readiness::ControlPlaneUnavailable,
            _ => Readiness::Ready,
        }
    }
}

pub async fn bind(addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

pub async fn serve(
    listener: TcpListener,
    state: ReadinessState,
    mut shutdown: watch::Receiver<bool>,
) {
    if let Ok(addr) = listener.local_addr() {
        tracing::info!(addr = %addr, "readiness surface listening on /readyz");
    }
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            let _ = respond(stream, state).await;
                        });
                    }
                    Err(e) => tracing::debug!(error = %e, "readiness accept failed"),
                }
            }
        }
    }
}

pub fn spawn(
    addr: String,
    state: ReadinessState,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        match bind(&addr).await {
            Ok(listener) => serve(listener, state, shutdown).await,
            Err(e) => {
                tracing::warn!(addr = %addr, error = %e, "readiness surface could not bind; continuing without it")
            }
        }
    })
}

async fn respond(mut stream: TcpStream, state: ReadinessState) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let _ = tokio::time::timeout(PROBE_READ_TIMEOUT, stream.read(&mut buf)).await;
    let body = match state.current() {
        Readiness::Ready => READY,
        Readiness::Draining => DRAINING,
        Readiness::ControlPlaneUnavailable => CP_UNAVAILABLE,
    };
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_needs_a_live_lock_feed_and_no_drain() {
        let (accepting_tx, accepting) = watch::channel(true);
        let locks = Arc::new(LockSet::new(30, 30));
        let state = ReadinessState::new(accepting, Some(locks.clone()));

        assert_eq!(
            state.current(),
            Readiness::ControlPlaneUnavailable,
            "no lock snapshot yet"
        );
        locks.replace_snapshot(Vec::new(), 1);
        assert_eq!(state.current(), Readiness::Ready);
        locks.mark_disconnected();
        assert_eq!(
            state.current(),
            Readiness::ControlPlaneUnavailable,
            "the feed to the CP went down"
        );
        locks.replace_snapshot(Vec::new(), 2);
        assert_eq!(state.current(), Readiness::Ready, "and came back");

        accepting_tx.send(false).unwrap();
        assert_eq!(state.current(), Readiness::Draining, "a drain wins");
        locks.mark_disconnected();
        assert_eq!(state.current(), Readiness::Draining);
    }

    #[test]
    fn a_silent_feed_goes_unready_after_the_unhealthy_window() {
        let (_accepting_tx, accepting) = watch::channel(true);
        let locks = Arc::new(LockSet::new(0, 30));
        let state = ReadinessState::new(accepting, Some(locks.clone()));
        locks.replace_snapshot(Vec::new(), 1);
        std::thread::sleep(Duration::from_millis(2100));
        assert_eq!(state.current(), Readiness::ControlPlaneUnavailable);
    }

    #[test]
    fn without_an_outer_leg_only_the_drain_counts() {
        let (accepting_tx, accepting) = watch::channel(true);
        let state = ReadinessState::new(accepting, None);
        assert_eq!(state.current(), Readiness::Ready);
        accepting_tx.send(false).unwrap();
        assert_eq!(state.current(), Readiness::Draining);
    }

    #[test]
    fn the_unavailable_body_matches_its_length() {
        for raw in [READY, DRAINING, CP_UNAVAILABLE] {
            let text = std::str::from_utf8(raw).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let declared: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(declared, body.len(), "{head}");
        }
    }
}
