//! ProxyJump is EXPERIMENTAL in 1.0: off by default, and the Gateway says so, with the gaps,
//! every time it starts with it on.

use std::io::Write;
use std::sync::{Arc, Mutex};

use gateway_core::config::{ProxyJumpConfig, SshServerConfig};
use gateway_core::ssh;
use gateway_core::ssh::proxyjump::EXPERIMENTAL_WARNING;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log lines `ssh::bind` writes for `config`.
async fn startup_log(cp: &crate::support::MockCp, config: SshServerConfig) -> String {
    let config = Arc::new(config);
    let deps = crate::support::outer_leg_deps(cp, config.clone()).await;
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _bound = {
        let _guard = tracing::subscriber::set_default(subscriber);
        ssh::bind(config, deps).await.unwrap()
    };
    let bytes = captured.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn enabling_proxy_jump_logs_the_experimental_gaps_at_startup() {
    let cp = crate::support::MockCp::start().await;
    let listening = SshServerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..Default::default()
    };
    assert!(!listening.proxy_jump.enabled, "off by default");

    let off = startup_log(&cp, listening.clone()).await;
    assert!(
        !off.contains("proxy_jump_experimental"),
        "no warning while it is off: {off}"
    );

    let on = startup_log(
        &cp,
        SshServerConfig {
            proxy_jump: ProxyJumpConfig { enabled: true },
            ..listening
        },
    )
    .await;
    let line = on
        .lines()
        .find(|l| l.contains("proxy_jump_experimental"))
        .unwrap_or_else(|| panic!("no ProxyJump warning at startup: {on}"));
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains(EXPERIMENTAL_WARNING), "{line}");
    for gap in [
        "ssh -L is unavailable",
        "skip per-channel admission",
        "only access is break-glass",
        "outside the connection caps",
        "@cert-authority",
    ] {
        assert!(EXPERIMENTAL_WARNING.contains(gap), "missing gap: {gap}");
    }
    // Closed: a host certificate is signed only against an allowed hop decision, for the
    // node's registered name, so the warning no longer lists it.
    assert!(
        !EXPERIMENTAL_WARNING.contains("any principal"),
        "the host-certificate gap is closed"
    );
    // Closed: the full-stack ProxyJump leg proves a deny rule and a lock refuse a hop
    // through a real Control Plane.
    assert!(
        !EXPERIMENTAL_WARNING.contains("no test through a real Control Plane"),
        "the hop-enforcement test gap is closed"
    );
}
