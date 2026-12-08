//! ProxyJump host-cert MITM: client verifies no-TOFU, inner hop runs full seam (the inner
//! private key is generated on the Gateway and never leaves it).
//!
//! EXPERIMENTAL in 1.0, off by default and outside the compatibility promise: see
//! [`EXPERIMENTAL_WARNING`] for the gaps while it is on.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::{Certificate, PrivateKey};
use russh::server::Config as RusshConfig;
use russh::{MethodKind, MethodSet, SshId};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;

use crate::cpauth::CpAuthClient;
use crate::ssh::handler::{ConnState, HandlerDeps, SshHandler};
use crate::telemetry::metrics::{self, UnreachableReason};

/// Logged at startup whenever `ssh.proxy_jump.enabled` is on. Each gap is one an operator
/// accepts by turning it on; the full fix is tracked for after 1.0.
pub const EXPERIMENTAL_WARNING: &str = "ssh.proxy_jump.enabled is EXPERIMENTAL and outside the 1.0 compatibility promise. While it is on: \
(1) ssh -L is unavailable, because every direct-tcpip request is taken as a jump hop; \
(2) jump hops skip per-channel admission; \
(3) an identity whose only access is break-glass cannot use ProxyJump and connects without -J; \
(4) hops are outside the connection caps and each gets a fresh authentication-attempt budget. \
Clients must trust the host CA with an @cert-authority line in known_hosts.";

const CERT_REFRESH_SKEW_SECS: u64 = 60;

const MAX_CACHED_HOST_CERTS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum ProxyJumpError {
    #[error("outer host certificate unavailable")]
    HostCertUnavailable,
    #[error("outer host key generation failed")]
    KeyGen,
}

/// A ProxyJump hop the Control Plane allowed, read from its verified signed context. A host
/// certificate is requested only against such a decision, and certifies only the node it
/// names: the Control Plane chooses the principals from the node's registered name.
#[derive(Debug, Clone)]
pub struct AuthorizedHop {
    pub hop_decision_id: String,
    pub node_id: String,
    /// The node's registered name: the certificate's principal, the cache key, and the
    /// node the inner hop's own session decision is asked for.
    pub node_name: String,
}

struct CachedCert {
    cert: Certificate,
    valid_before: u64,
}

pub struct ProxyJumpState {
    host_key: PrivateKey,
    host_public_key_wire: Vec<u8>,
    certs: Mutex<HashMap<String, CachedCert>>,
}

impl std::fmt::Debug for ProxyJumpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyJumpState").finish_non_exhaustive()
    }
}

impl ProxyJumpState {
    pub fn new() -> Result<Self, ProxyJumpError> {
        let generated = ssh_key::PrivateKey::random(
            &mut rand_core::UnwrapErr(getrandom::SysRng),
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .map_err(|_| ProxyJumpError::KeyGen)?;
        let host_public_key_wire = generated
            .public_key()
            .to_bytes()
            .map_err(|_| ProxyJumpError::KeyGen)?;
        let pem = generated
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|_| ProxyJumpError::KeyGen)?;
        let host_key = PrivateKey::from_openssh(&pem).map_err(|_| ProxyJumpError::KeyGen)?;
        Ok(Self {
            host_key,
            host_public_key_wire,
            certs: Mutex::new(HashMap::new()),
        })
    }

    /// The host certificate for an allowed hop's node: cached per registered node name, and
    /// otherwise signed against this hop's decision, which the signature consumes. Every
    /// hop is authorized before this is reached, cache hit or not.
    async fn cert_for(
        &self,
        cpauth: &CpAuthClient,
        hop: &AuthorizedHop,
    ) -> Result<Certificate, ProxyJumpError> {
        let principal = hop.node_name.as_str();
        let now = now_epoch_secs();
        {
            let cache = self.certs.lock().await;
            if let Some(cached) = cache.get(principal) {
                if cached.valid_before > now.saturating_add(CERT_REFRESH_SKEW_SECS) {
                    return Ok(cached.cert.clone());
                }
            }
        }
        let resp = cpauth
            .sign_gateway_host_certificate(
                self.host_public_key_wire.clone(),
                hop.hop_decision_id.clone(),
                hop.node_id.clone(),
            )
            .await
            .map_err(|_| ProxyJumpError::HostCertUnavailable)?;
        let cert = Certificate::from_bytes(&resp.certificate_blob)
            .map_err(|_| ProxyJumpError::HostCertUnavailable)?;
        let mut cache = self.certs.lock().await;
        // Bound the cache: drop expired entries, then if still at the cap, evict the
        // soonest-to-expire before inserting. Keys are registered node names a hop was
        // allowed to, so the bound is defence in depth.
        if cache.len() >= MAX_CACHED_HOST_CERTS && !cache.contains_key(principal) {
            cache.retain(|_, c| c.valid_before > now);
            if cache.len() >= MAX_CACHED_HOST_CERTS {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, c)| c.valid_before)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(
            principal.to_string(),
            CachedCert {
                cert: cert.clone(),
                valid_before: resp.valid_before_epoch_seconds.max(0) as u64,
            },
        );
        Ok(cert)
    }
}

pub async fn serve_inner_hop<S>(
    deps: HandlerDeps,
    pj: Arc<ProxyJumpState>,
    source_ip: IpAddr,
    hop: AuthorizedHop,
    stream: S,
    login_grace: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cert = match pj.cert_for(&deps.cpauth, &hop).await {
        Ok(cert) => cert,
        Err(_) => {
            let m = metrics::node_unreachable(UnreachableReason::HostCertUnavailable);
            tracing::warn!(source_ip = %source_ip, outcome = m.outcome(), reason = m.reason(), "ProxyJump: outer host cert unavailable; dropping inner hop (no TOFU)");
            return;
        }
    };

    let mut methods = MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    methods.push(MethodKind::KeyboardInteractive);
    let config = Arc::new(RusshConfig {
        server_id: SshId::Standard("SSH-2.0-SessionLayer_Gateway".into()),
        methods,
        keys: vec![pj.host_key.clone()],
        host_certificates: vec![cert],
        inactivity_timeout: super::static_idle_timeout(deps.config.inner.max_session_idle_secs),
        auth_rejection_time: Duration::from_secs(1),
        ..Default::default()
    });

    let conn = Arc::new(ConnState::default());
    let handler = SshHandler::new_proxyjump(deps, source_ip, conn.clone(), hop.node_name);

    match russh::server::run_stream(config, stream, handler).await {
        Ok(running) => {
            let handle = running.handle();
            let wd = conn.clone();
            let watchdog = tokio::spawn(async move {
                tokio::time::sleep(login_grace).await;
                if !wd.authenticated.load(Ordering::SeqCst) {
                    let _ = handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "authentication timed out".to_string(),
                            String::new(),
                        )
                        .await;
                }
            });
            if let Err(e) = running.await {
                tracing::debug!(error = ?e, source_ip = %source_ip, "ProxyJump inner session ended");
            }
            watchdog.abort();
        }
        Err(e) => {
            tracing::debug!(error = ?e, source_ip = %source_ip, "ProxyJump inner handshake failed");
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
