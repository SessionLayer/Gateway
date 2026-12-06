use crate::support::{MockCp, TestCa};
use gateway_core::config::{BootstrapConfig, GatewayConfig};
use gateway_core::cpauth::{CpAuthClient, CpChannelFactory, CpError};
use gateway_core::{handshake, identity, mtls};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CT: Duration = Duration::from_secs(5);
const RT: Duration = Duration::from_secs(10);

fn short_params(endpoint: String, server_name: &str) -> mtls::ChannelParams {
    mtls::ChannelParams {
        endpoint,
        server_name: server_name.to_string(),
        connect_timeout: Duration::from_millis(500),
        rpc_timeout: Duration::from_millis(500),
    }
}

#[tokio::test]
async fn valid_bootstrap_channel_negotiates_1_1() {
    let cp = MockCp::start().await;
    let channel = mtls::connect_bootstrap(&cp.channel_params(CT, RT), &cp.bootstrap_anchors())
        .await
        .expect("valid mTLS bootstrap channel connects");
    let negotiated = handshake::negotiate_over_channel(channel)
        .await
        .expect("negotiation over the secured channel succeeds");
    assert_eq!(negotiated.version_string(), "1.1");
}

#[tokio::test]
async fn valid_mtls_channel_after_enroll_negotiates() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = identity::IdentityStore::open(dir.path()).unwrap();
    let params = cp.channel_params(CT, RT);
    let cred = identity::enroll(
        &store,
        &params,
        &cp.bootstrap_anchors(),
        &cp.mint_enrollment_token(),
        "gw-a",
    )
    .await
    .expect("enroll");

    let channel = mtls::connect_mtls(&params, &cred.ca_chain_der, &cred.identity)
        .await
        .expect("mTLS channel connects with the issued client identity");
    let negotiated = handshake::negotiate_over_channel(channel).await.unwrap();
    assert_eq!(negotiated.version_string(), "1.1");
}

#[tokio::test]
async fn a_control_plane_that_only_speaks_the_retired_1_0_is_refused() {
    let cp = MockCp::builder().server_range((1, 0), (1, 0)).start().await;
    let channel = mtls::connect_bootstrap(&cp.channel_params(CT, RT), &cp.bootstrap_anchors())
        .await
        .unwrap();
    let err = handshake::negotiate_over_channel(channel)
        .await
        .expect_err("1.0 shares no version with the 1.1 baseline");
    assert!(
        matches!(err, handshake::HandshakeError::Rpc(ref s) if s.code() == tonic::Code::FailedPrecondition),
        "expected FAILED_PRECONDITION, got {err:?}"
    );
}

/// A session-path client for `cp`, on a freshly enrolled identity.
async fn session_client(cp: &MockCp, name: &str) -> CpAuthClient {
    let dir = tempfile::tempdir().unwrap();
    let store = identity::IdentityStore::open(dir.path()).unwrap();
    let params = cp.channel_params(CT, RT);
    let cred = identity::enroll(
        &store,
        &params,
        &cp.bootstrap_anchors(),
        &cp.mint_enrollment_token(),
        name,
    )
    .await
    .expect("enroll");
    let factory = Arc::new(CpChannelFactory::fixed(
        params,
        cred.identity.clone(),
        cred.ca_chain_der.clone(),
    ));
    CpAuthClient::new(factory, RT)
}

#[tokio::test]
async fn a_new_session_channel_negotiates_before_its_first_rpc() {
    let cp = MockCp::start().await;
    cp.register_pin("SHA256:negotiated-pin", "alice", &["deploy"]);
    let client = session_client(&cp, "gw-negotiates").await;
    assert_eq!(
        cp.negotiation_count(),
        1,
        "enrolment negotiates on its own channel"
    );

    for _ in 0..2 {
        let resolved = client
            .resolve_pin("SHA256:negotiated-pin", "198.51.100.7")
            .await
            .expect("a compatible CP answers");
        assert!(resolved.resolved);
    }
    assert_eq!(
        cp.negotiation_count(),
        2,
        "the session channel negotiated once, before its first RPC, and was then reused"
    );
}

#[tokio::test]
async fn an_incompatible_control_plane_gets_no_session_rpc() {
    // The CP came back as one with no version in common: the new channel's negotiation fails,
    // and the RPC the Gateway wanted to make is never sent.
    let cp = MockCp::start().await;
    cp.register_pin("SHA256:never-asked", "alice", &["deploy"]);
    let client = session_client(&cp, "gw-incompatible").await;
    cp.set_server_range((2, 0), (2, 0));
    let before = cp.negotiation_count();

    let err = client
        .resolve_pin("SHA256:never-asked", "198.51.100.7")
        .await
        .expect_err("no common version must fail closed");
    assert!(
        matches!(
            err,
            CpError::Unreachable(gateway_core::cpauth::ChannelError::Negotiation(_))
        ),
        "expected a negotiation failure, got {err:?}"
    );
    assert!(
        err.is_cp_down(),
        "an incompatible CP is as unusable as a down one"
    );
    assert_eq!(cp.negotiation_count(), before + 1);
    assert_eq!(
        cp.auth_rpc_counts().0,
        0,
        "ResolvePin must never reach the CP"
    );
}

#[tokio::test]
async fn enrolment_and_renewal_negotiate_before_they_change_anything() {
    let cp = MockCp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = identity::IdentityStore::open(dir.path()).unwrap();
    let params = cp.channel_params(CT, RT);
    let cred = identity::enroll(
        &store,
        &params,
        &cp.bootstrap_anchors(),
        &cp.mint_enrollment_token(),
        "gw-renews",
    )
    .await
    .expect("enroll");

    cp.set_server_range((2, 0), (2, 0));
    let err = identity::renew(&store, &params, &cred)
        .await
        .expect_err("no common version: the renewal is never sent");
    assert!(
        matches!(err, identity::IdentityError::Negotiation(_)),
        "expected a negotiation failure, got {err:?}"
    );
    assert_eq!(
        store.load().unwrap().unwrap().generation,
        cred.generation,
        "nothing was renewed"
    );

    let token = cp.mint_enrollment_token();
    let err = identity::enroll(
        &identity::IdentityStore::open(tempfile::tempdir().unwrap().path()).unwrap(),
        &params,
        &cp.bootstrap_anchors(),
        &token,
        "gw-late",
    )
    .await
    .expect_err("no common version: the enrolment is never sent");
    assert!(matches!(err, identity::IdentityError::Negotiation(_)));

    cp.set_server_range((1, 1), (1, 1));
    identity::enroll(
        &identity::IdentityStore::open(tempfile::tempdir().unwrap().path()).unwrap(),
        &params,
        &cp.bootstrap_anchors(),
        &token,
        "gw-late",
    )
    .await
    .expect("the single-use token was not consumed by the refused attempt");
}

#[tokio::test]
async fn wrong_ca_server_cert_is_refused() {
    let cp = MockCp::start().await;
    let bogus = TestCa::generate("bogus-ca");
    let err = mtls::connect_bootstrap(&cp.channel_params(CT, RT), &[bogus.cert_der().to_vec()])
        .await
        .expect_err("wrong-CA server cert must fail closed");
    assert_connect_or_timeout(err);
}

#[tokio::test]
async fn hostname_mismatch_is_refused() {
    let cp = MockCp::start().await;
    let mut params = cp.channel_params(CT, RT);
    params.server_name = "not.cp.internal".to_string();
    let err = mtls::connect_bootstrap(&params, &cp.bootstrap_anchors())
        .await
        .expect_err("SAN/hostname mismatch must fail closed");
    assert_connect_or_timeout(err);
}

#[tokio::test]
async fn plaintext_peer_is_refused() {
    let (endpoint, _guard) = crate::support::spawn_plaintext_server().await;
    let anchor = TestCa::generate("cp").cert_der().to_vec();
    let err = mtls::connect_bootstrap(&short_params(endpoint, "cp.internal"), &[anchor])
        .await
        .expect_err("plaintext peer must be refused");
    assert_connect_or_timeout(err);
}

#[tokio::test]
async fn expired_server_cert_is_refused() {
    let cp = MockCp::start().await;
    let leaf = cp.issue_server_material(
        "cp.internal",
        rcgen::date_time_ymd(2000, 1, 1),
        rcgen::date_time_ymd(2001, 1, 1),
    );
    let cfg = crate::support::raw_server_config(leaf.cert_der, leaf.key_pkcs8_der, None);
    let (endpoint, _guard) = crate::support::spawn_raw_tls_server(cfg).await;
    let err = mtls::connect_bootstrap(
        &short_params(endpoint, "cp.internal"),
        &cp.bootstrap_anchors(),
    )
    .await
    .expect_err("expired server cert must fail closed");
    assert_connect_or_timeout(err);
}

#[tokio::test]
async fn tls12_only_server_is_refused() {
    let cp = MockCp::start().await;
    let leaf = cp.issue_server_material(
        "cp.internal",
        rcgen::date_time_ymd(2020, 1, 1),
        rcgen::date_time_ymd(2100, 1, 1),
    );
    let cfg = crate::support::raw_server_config(
        leaf.cert_der,
        leaf.key_pkcs8_der,
        Some(&[&rustls::version::TLS12]),
    );
    let (endpoint, _guard) = crate::support::spawn_raw_tls_server(cfg).await;
    let err = mtls::connect_bootstrap(
        &short_params(endpoint, "cp.internal"),
        &cp.bootstrap_anchors(),
    )
    .await
    .expect_err("TLS 1.2-only peer must be refused");
    assert_connect_or_timeout(err);
}

#[tokio::test]
async fn hung_peer_is_bounded_by_timeout() {
    let (endpoint, _guard) = crate::support::spawn_silent_server().await;
    let anchor = TestCa::generate("cp").cert_der().to_vec();
    let params = mtls::ChannelParams {
        endpoint,
        server_name: "cp.internal".to_string(),
        connect_timeout: Duration::from_millis(300),
        rpc_timeout: Duration::from_millis(300),
    };
    let start = Instant::now();
    let err = mtls::connect_bootstrap(&params, &[anchor])
        .await
        .expect_err("a hung peer must yield a bounded error, not hang");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "connect must be bounded by its timeout, took {:?}",
        start.elapsed()
    );
    assert_connect_or_timeout(err);
}

/// The mock CP listens on `https://127.0.0.1:<port>` with a certificate that names only
/// `cp.internal`: the shape of a CP reached by address or through a load balancer. Enrolment and
/// the runtime channel the session RPCs ride both take their parameters from
/// [`GatewayConfig::cp_channel_params`], as the daemon does, so `bootstrap.server_name` must
/// reach both. Verifying the runtime channel against the endpoint host instead fails every SSH
/// session while enrolment still looks healthy.
#[tokio::test]
async fn bootstrap_server_name_reaches_enrolment_and_session_rpcs() {
    let cp = MockCp::start().await;
    assert!(
        cp.endpoint.starts_with("https://127.0.0.1:"),
        "the CP must be dialled by address for this test to mean anything: {}",
        cp.endpoint
    );
    let mut cfg = GatewayConfig {
        cp_mtls_endpoint: cp.endpoint.clone(),
        bootstrap: Some(BootstrapConfig {
            server_name: cp.server_name.clone(),
            ..BootstrapConfig::default()
        }),
        ..GatewayConfig::default()
    };

    let dir = tempfile::tempdir().unwrap();
    let store = identity::IdentityStore::open(dir.path()).unwrap();
    let cred = identity::enroll(
        &store,
        &cfg.cp_channel_params(CT, RT).unwrap(),
        &cp.bootstrap_anchors(),
        &cp.mint_enrollment_token(),
        "gw-named-cp",
    )
    .await
    .expect("enrolment verifies the CP against bootstrap.server_name");

    cp.register_pin("SHA256:server-name-pin", "alice", &["deploy"]);
    let session_rpcs = |cfg: &GatewayConfig| {
        let factory = Arc::new(CpChannelFactory::fixed(
            cfg.cp_channel_params(CT, RT).unwrap(),
            cred.identity.clone(),
            cred.ca_chain_der.clone(),
        ));
        CpAuthClient::new(factory, RT)
    };

    let resolved = session_rpcs(&cfg)
        .resolve_pin("SHA256:server-name-pin", "198.51.100.7")
        .await
        .expect("the runtime channel verifies the CP against bootstrap.server_name");
    assert!(resolved.resolved);
    assert_eq!(resolved.identity, "alice");

    // The control: the same CP verified against the endpoint host is refused, so the success
    // above is the configured name at work and not a certificate that carries the address.
    cfg.bootstrap.as_mut().unwrap().server_name.clear();
    assert_eq!(cfg.cp_server_name().unwrap(), "127.0.0.1");
    let err = session_rpcs(&cfg)
        .resolve_pin("SHA256:server-name-pin", "198.51.100.7")
        .await
        .expect_err("the CP certificate does not name 127.0.0.1");
    assert!(
        matches!(err, CpError::Unreachable(_)),
        "expected a TLS name failure, got {err:?}"
    );
}

fn assert_connect_or_timeout(err: mtls::MtlsError) {
    assert!(
        matches!(
            err,
            mtls::MtlsError::Connect { .. } | mtls::MtlsError::Timeout { .. }
        ),
        "expected a fail-closed connect/timeout error, got {err:?}"
    );
}
