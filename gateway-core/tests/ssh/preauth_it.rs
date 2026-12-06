//! The outer leg's pre-auth envelope, attacked the way a slowloris attacker would: a peer that
//! never sends its version, one that trickles it, one that stalls key exchange, one that stalls
//! authentication and ignores the disconnect, and many idle connections from one source or
//! from many. Each test watches the Gateway close the socket itself, from the client side of a
//! real TCP connection.
//!
//! Sources other than 127.0.0.1 are other loopback addresses: Linux routes all of 127.0.0.0/8
//! to `lo`, so one test can play several clients.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use gateway_core::config::{DeviceFlowConfig, MaxStartupsConfig, SshServerConfig};
use gateway_core::ssh;
use russh::client;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};

use crate::support::MockCp;

async fn serve(
    cp: &MockCp,
    config: SshServerConfig,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let config = Arc::new(config);
    let deps = crate::support::outer_leg_deps(cp, config.clone()).await;
    let server = ssh::bind(config, deps).await.unwrap();
    let addr = server.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addr, tx)
}

fn listening() -> SshServerConfig {
    SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..Default::default()
    }
}

/// Short deadlines, valid together: handshake 2 s, login grace 4 s, device-flow grace 8 s.
fn fast_deadlines() -> SshServerConfig {
    SshServerConfig {
        handshake_timeout_secs: 2,
        login_grace_secs: 4,
        device_flow_login_grace_secs: 8,
        device_flow: DeviceFlowConfig {
            heartbeat_interval_secs: 1,
            poll_timeout_secs: 7,
        },
        ..listening()
    }
}

async fn connect_from(src: [u8; 4], addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((src, 0))).unwrap();
    socket.connect(addr).await.unwrap()
}

/// The server's version line, or `None` if it closed the connection without sending one.
async fn banner(stream: &mut TcpStream) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\n") {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await {
            Ok(Ok(1)) => line.push(byte[0]),
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

async fn admitted(src: [u8; 4], addr: SocketAddr) -> Option<TcpStream> {
    let mut stream = connect_from(src, addr).await;
    let line = banner(&mut stream).await?;
    assert!(line.starts_with("SSH-2.0-"), "unexpected banner {line:?}");
    Some(stream)
}

/// Retry while the Gateway notices a closed connection and gives its slot back.
async fn admitted_soon(src: [u8; 4], addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(stream) = admitted(src, addr).await {
            return stream;
        }
        assert!(
            Instant::now() < deadline,
            "the freed slot was never given back"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Read and discard until the server closes the socket; how long that took from `since`.
async fn closed_by_server(stream: &mut TcpStream, since: Instant, limit: Duration) -> Duration {
    let mut buf = [0u8; 4096];
    loop {
        let read = tokio::time::timeout_at((since + limit).into(), stream.read(&mut buf)).await;
        match read {
            Ok(Ok(0)) | Ok(Err(_)) => return since.elapsed(),
            Ok(Ok(_)) => continue,
            Err(_) => panic!("the Gateway still held the connection after {limit:?}"),
        }
    }
}

fn assert_closed_between(elapsed: Duration, low: Duration, high: Duration, what: &str) {
    assert!(
        elapsed >= low && elapsed < high,
        "{what}: closed after {elapsed:?}, expected between {low:?} and {high:?}"
    );
}

#[tokio::test]
async fn a_peer_that_never_sends_a_version_is_dropped_within_the_ten_second_default() {
    let cp = MockCp::start().await;
    let (addr, _sd) = serve(&cp, listening()).await;

    let started = Instant::now();
    let mut stream = admitted([127, 0, 0, 1], addr).await.expect("banner");
    let elapsed = closed_by_server(&mut stream, started, Duration::from_secs(14)).await;
    assert_closed_between(
        elapsed,
        Duration::from_secs(9),
        Duration::from_secs(11),
        "silent peer under the default 10 s handshake timeout",
    );
}

#[tokio::test]
async fn a_trickled_version_string_is_dropped_at_the_handshake_deadline() {
    let cp = MockCp::start().await;
    let (addr, _sd) = serve(&cp, fast_deadlines()).await;

    let started = Instant::now();
    let mut stream = admitted([127, 0, 0, 1], addr).await.expect("banner");
    let (mut read, mut write) = stream.split();
    let trickle = async {
        // One byte every 250 ms, never a line end: always active, never done.
        for byte in b"SSH-2.0-slowloris-".iter().cycle() {
            let _ = write.write_all(&[*byte]).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let watch = async {
        let mut buf = [0u8; 256];
        loop {
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => return started.elapsed(),
                Ok(_) => {}
            }
        }
    };
    let elapsed = tokio::select! {
        elapsed = watch => elapsed,
        _ = trickle => unreachable!("the trickle never ends"),
        _ = tokio::time::sleep(Duration::from_secs(6)) => panic!("a trickling peer was never dropped"),
    };
    assert_closed_between(
        elapsed,
        Duration::from_millis(1500),
        Duration::from_secs(4),
        "trickled version string under a 2 s handshake timeout",
    );
}

#[tokio::test]
async fn a_key_exchange_that_never_completes_is_dropped_at_the_handshake_deadline() {
    let cp = MockCp::start().await;
    let (addr, _sd) = serve(&cp, fast_deadlines()).await;

    let started = Instant::now();
    let mut stream = admitted([127, 0, 0, 1], addr).await.expect("banner");
    // A valid version, so russh moves on to key exchange - and then nothing. russh holds a
    // disconnect request until key exchange ends, so only cutting the socket removes this peer.
    stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    let elapsed = closed_by_server(&mut stream, started, Duration::from_secs(6)).await;
    assert_closed_between(
        elapsed,
        Duration::from_millis(1500),
        Duration::from_secs(4),
        "stalled key exchange under a 2 s handshake timeout",
    );
}

struct AnyHostKey;

impl client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A client stream whose reads can be frozen: once frozen, nothing the server sends - the
/// "authentication timed out" disconnect included - is ever read, and the socket is never
/// closed from this side.
struct Freezable {
    inner: TcpStream,
    frozen: Arc<AtomicBool>,
}

impl AsyncRead for Freezable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.frozen.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Freezable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A client through key exchange and into user-auth, so the login grace is what bounds it.
async fn into_user_auth(
    src: [u8; 4],
    addr: SocketAddr,
) -> (client::Handle<AnyHostKey>, Arc<AtomicBool>) {
    let frozen = Arc::new(AtomicBool::new(false));
    let stream = Freezable {
        inner: connect_from(src, addr).await,
        frozen: frozen.clone(),
    };
    let mut handle =
        client::connect_stream(Arc::new(client::Config::default()), stream, AnyHostKey)
            .await
            .expect("key exchange");
    let none = handle.authenticate_none("deploy%web-1").await.unwrap();
    assert!(
        matches!(none, client::AuthResult::Failure { .. }),
        "the none method must not authenticate"
    );
    (handle, frozen)
}

#[tokio::test]
async fn the_login_grace_frees_the_slot_of_a_client_that_ignores_the_disconnect() {
    let cp = MockCp::start().await;
    // One unauthenticated connection in total, so the slot is observable: while it is held,
    // a second source is refused at the door.
    let config = SshServerConfig {
        max_connections: 2,
        max_startups: MaxStartupsConfig {
            begin: 1,
            rate: 30,
            full: 1,
        },
        per_source_max_startups: 1,
        ..fast_deadlines()
    };
    let (addr, _sd) = serve(&cp, config).await;

    let started = Instant::now();
    let (hostile, frozen) = into_user_auth([127, 0, 0, 1], addr).await;
    frozen.store(true, Ordering::SeqCst);

    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        admitted([127, 0, 0, 2], addr).await.is_none(),
        "past the handshake timeout but inside the login grace, the hostile client still holds the only slot"
    );

    // Login grace 4 s, then a 1 s window to read the disconnect, then the socket is cut.
    let freed = loop {
        if admitted([127, 0, 0, 2], addr).await.is_some() {
            break started.elapsed();
        }
        assert!(
            started.elapsed() < Duration::from_secs(9),
            "the slot of a client that never closed was never freed"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_closed_between(
        freed,
        Duration::from_secs(4),
        Duration::from_secs(8),
        "slot of a client that never closed",
    );
    drop(hostile);
}

/// When a connection from `src` is next admitted, measured from `since`; panics at `limit`.
/// With a per-source cap of 1, that is when the Gateway let go of the one it held.
async fn freed_after(src: [u8; 4], addr: SocketAddr, since: Instant, limit: Duration) -> Duration {
    loop {
        if admitted(src, addr).await.is_some() {
            return since.elapsed();
        }
        assert!(
            since.elapsed() < limit,
            "the Gateway still held the connection from {src:?} after {limit:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn a_started_device_flow_extends_the_login_grace_and_nothing_else_does() {
    let cp = MockCp::start().await;
    cp.set_device_flow("NEVR-APRV", "https://cp.example/verify", "nobody", u32::MAX);
    // One unauthenticated connection per source, so each source's slot shows whether the
    // Gateway still holds that source's connection.
    let config = SshServerConfig {
        per_source_max_startups: 1,
        ..fast_deadlines()
    };
    let (addr, _sd) = serve(&cp, config).await;

    let (_idle, _) = into_user_auth([127, 0, 0, 1], addr).await;
    let browser_accepted = Instant::now();
    let (mut browser, _) = into_user_auth([127, 0, 0, 2], addr).await;

    // Keyboard-interactive: an empty one-time passcode starts the device flow. The client
    // then never answers again, as a user who walked away from the prompt.
    let otp_prompt = browser
        .authenticate_keyboard_interactive_start("deploy%web-1", None::<String>)
        .await
        .unwrap();
    assert!(matches!(
        otp_prompt,
        client::KeyboardInteractiveAuthResponse::InfoRequest { ref prompts, .. } if prompts.len() == 1
    ));
    let verification = browser
        .authenticate_keyboard_interactive_respond(vec![String::new()])
        .await
        .unwrap();
    assert!(
        matches!(
            verification,
            client::KeyboardInteractiveAuthResponse::InfoRequest { ref instructions, .. }
                if instructions.contains("NEVR-APRV")
        ),
        "the device flow must have started: {verification:?}"
    );

    // Login grace 4 s plus the 1 s disconnect window: the idle client is gone by 6.5 s...
    tokio::time::sleep_until((browser_accepted + Duration::from_millis(6500)).into()).await;
    assert!(
        admitted([127, 0, 0, 1], addr).await.is_some(),
        "without a device flow the 4 s login grace applies"
    );
    // ...while the device flow is still held, under its 8 s grace.
    assert!(
        admitted([127, 0, 0, 2], addr).await.is_none(),
        "a started device flow moves the grace to 8 s"
    );

    let browser_freed = freed_after(
        [127, 0, 0, 2],
        addr,
        browser_accepted,
        Duration::from_secs(12),
    )
    .await;
    assert!(
        browser_freed >= Duration::from_secs(8),
        "the device flow went before its grace: {browser_freed:?}"
    );
}

#[tokio::test]
async fn the_per_source_cap_is_on_by_default_and_spares_other_sources() {
    let cp = MockCp::start().await;
    let config = listening();
    assert_eq!(config.per_source_max_startups, 10);
    let (addr, _sd) = serve(&cp, config).await;

    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(
            admitted([127, 0, 0, 1], addr)
                .await
                .expect("within the cap"),
        );
    }
    assert!(
        admitted([127, 0, 0, 1], addr).await.is_none(),
        "an eleventh unauthenticated connection from one source is dropped before the banner"
    );
    let other = admitted([127, 0, 0, 2], addr).await;
    assert!(other.is_some(), "another source is not charged for it");

    drop(held.pop());
    let _again = admitted_soon([127, 0, 0, 1], addr).await;
}

#[tokio::test]
async fn max_startups_caps_unauthenticated_connections_across_sources() {
    let cp = MockCp::start().await;
    let config = SshServerConfig {
        max_startups: MaxStartupsConfig {
            begin: 3,
            rate: 30,
            full: 3,
        },
        per_source_max_startups: 3,
        ..listening()
    };
    let (addr, _sd) = serve(&cp, config).await;

    let mut held = Vec::new();
    for last in 2..5 {
        held.push(admitted([127, 0, 0, last], addr).await.expect("below full"));
    }
    assert!(
        admitted([127, 0, 0, 5], addr).await.is_none(),
        "at full every new unauthenticated connection is dropped, whatever its source"
    );
    drop(held.remove(0));
    let _again = admitted_soon([127, 0, 0, 5], addr).await;
}

#[tokio::test]
async fn an_authenticated_connection_gives_its_pre_auth_slot_back() {
    let cp = MockCp::start().await;
    let config = SshServerConfig {
        per_source_max_startups: 1,
        ..listening()
    };
    let (addr, _sd) = serve(&cp, config).await;

    let key = {
        use rand_core::RngCore;
        let mut seed = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut seed);
        PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &seed,
        ))
    };
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    cp.register_pin(&fingerprint, "alice", &["deploy"]);

    let stream = connect_from([127, 0, 0, 1], addr).await;
    let mut session =
        client::connect_stream(Arc::new(client::Config::default()), stream, AnyHostKey)
            .await
            .expect("key exchange");
    assert!(
        admitted([127, 0, 0, 1], addr).await.is_none(),
        "unauthenticated, it fills its source's single slot"
    );
    let auth = session
        .authenticate_publickey(
            "deploy%web-1",
            PrivateKeyWithHashAlg::new(Arc::new(key), None),
        )
        .await
        .unwrap();
    assert!(matches!(auth, client::AuthResult::Success), "{auth:?}");

    let _next = admitted_soon([127, 0, 0, 1], addr).await;
    assert!(!session.is_closed(), "the authenticated session lives on");
}
