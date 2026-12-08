use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use russh::server::{Auth, Handler, Response, Session, SkAssertion};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use zeroize::Zeroizing;

use crate::config::MidSessionExpiryMode;
use crate::config::SshServerConfig;
use crate::cpauth::{CpAuthClient, CpError};
use crate::decisionctx;
use crate::pb::{
    AccessModel, AuthorizePurpose, AuthorizeRequest, BreakglassResolution, Capability,
    ConnectorKind, Decision, DecisionContext, DeviceFlowStatus, ResolvedIdentity, SessionEndReason,
    SignContext,
};
use crate::signing::InnerKeyPair;
use crate::ssh::bridge::{
    self, RecChannelKind, RecorderFactory, RecorderTap, RecordingParams, SessionRecorder,
    TapDirection, TunnelCounters, TunnelDirection,
};
use crate::ssh::connector::{NodeConnector, NodeDial, NodeTarget, SessionGrant};
use crate::ssh::forward::{self, ReverseDispatcher};
use crate::ssh::hostverify::{HostTrust, HostVerifier};
use crate::ssh::innerleg::{
    ChannelKind, InnerClient, InnerLegConfig, InnerLegError, InnerWriteHalf, PtyParams,
    ReverseOpen, X11Params,
};
use crate::ssh::locks::{LiveSessionRegistry, LockBindings, LockSet, SessionControl, SessionGuard};
use crate::ssh::outcome::{SshOutcome, DEVICE_FLOW_TIMEOUT, SERVICE_UNAVAILABLE};
use crate::ssh::preauth::PreAuthSlot;
use crate::ssh::target::{
    display_target, parse_username, strip_dns_suffix, Target, TargetResolver,
};
use crate::telemetry::metrics::{self, UnreachableReason};
use crate::version;

#[derive(Default)]
pub struct ConnState {
    pub authenticated: AtomicBool,
    pub cp_unavailable: AtomicBool,
    pub methods_tried: Mutex<Vec<&'static str>>,
    /// The client asked for the user-auth service, which it can only do once key exchange is
    /// complete: from here the login grace applies instead of the handshake timeout.
    pub key_exchanged: AtomicBool,
    pub device_flow_started: AtomicBool,
    pre_auth: Mutex<Option<PreAuthSlot>>,
}

impl ConnState {
    pub fn with_pre_auth_slot(slot: PreAuthSlot) -> Self {
        Self {
            pre_auth: Mutex::new(Some(slot)),
            ..Self::default()
        }
    }

    /// Authenticated: the connection stops counting against the pre-auth caps.
    fn mark_authenticated(&self) {
        self.authenticated.store(true, Ordering::SeqCst);
        drop(self.pre_auth.lock().unwrap().take());
    }

    pub fn holds_pre_auth_slot(&self) -> bool {
        self.pre_auth.lock().unwrap().is_some()
    }

    fn record_method(&self, m: &'static str) {
        let mut v = self.methods_tried.lock().unwrap();
        if !v.contains(&m) {
            v.push(m);
        }
    }
}

/// Auto-pin after an OTP or device-flow login (FR-AUTH-10, `AuthorizeRequest` fields 11-12).
///
/// `proven_key_fingerprint` is set only in `auth_publickey`, which russh calls after it has
/// verified the client's signature over the session identifier (RFC 4252 §7). A key that was
/// only offered (`auth_publickey_offered`, the query without a signature) never reaches it, so
/// a key the client did not prove it holds is never sent: a public key is public. The first
/// proven key is kept, because that is the one a reconnecting client tries first.
///
/// `pin_token` comes only from a successful OTP or device-flow resolution, so a connection
/// that authenticated any other way has none and never asks for a pin. Both are taken by the
/// connection's first Authorize, so a re-authorization never sends them again.
#[derive(Default)]
struct PinRequest {
    proven_key_fingerprint: Option<String>,
    pin_token: Option<Zeroizing<String>>,
}

impl PinRequest {
    fn note_proven_key(&mut self, fingerprint: &str) {
        if self.proven_key_fingerprint.is_none() {
            self.proven_key_fingerprint = Some(fingerprint.to_string());
        }
    }

    fn set_token(&mut self, token: String) {
        if !token.is_empty() {
            self.pin_token = Some(Zeroizing::new(token));
        }
    }

    /// The `(pin_public_key_fingerprint, pin_token)` pair for the next Authorize: both, or
    /// neither. Taking it empties the request.
    fn take(&mut self) -> Option<(String, String)> {
        let fingerprint = self.proven_key_fingerprint.take();
        let token = self.pin_token.take();
        match (fingerprint, token) {
            (Some(fingerprint), Some(token)) => Some((fingerprint, token.as_str().to_string())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum AuthMethod {
    UserCert,
    Pin,
    Otp,
    DeviceFlow,
    BreakGlass,
}

struct Authenticated {
    identity: String,
    principals: Vec<String>,
    groups: Vec<String>,
    method: AuthMethod,
}

enum KiState {
    Start,
    AwaitingOtp,
    Device {
        device_code: String,
        deadline: Instant,
    },
    TimedOut,
}

#[derive(Clone)]
pub struct HandlerDeps {
    pub cpauth: Arc<CpAuthClient>,
    pub connector: Arc<dyn NodeConnector>,
    pub resolver: Arc<dyn TargetResolver>,
    pub recorder_factory: Arc<dyn RecorderFactory>,
    pub finalize_tracker: crate::ssh::recorder::FinalizeTracker,
    pub lock_set: Arc<LockSet>,
    pub live_sessions: Arc<LiveSessionRegistry>,
    pub config: Arc<SshServerConfig>,
    /// ProxyJump host-cert MITM state. `Some` only when `ssh.proxy_jump.enabled`;
    /// `None` means a `direct-tcpip` is NOT terminated as a jump hop - it falls
    /// through to the ordinary local port-forward path, which still requires
    /// `Capability::PortForwardLocal`.
    pub proxy_jump: Option<Arc<crate::ssh::proxyjump::ProxyJumpState>>,
}

pub struct SshHandler {
    deps: HandlerDeps,
    /// The real client source IP (PROXY-derived, gate-checked before this exists).
    source_ip: IpAddr,
    session_id: String,
    session_span: tracing::Span,
    username: Option<String>,
    proxyjump_node: Option<String>,
    authenticated: Option<Authenticated>,
    break_glass: bool,
    breakglass_token: Option<String>,
    /// What the connection's first Authorize asks to pin (FR-AUTH-10): see [`PinRequest`].
    pin_request: std::sync::Mutex<PinRequest>,
    ki: KiState,
    authz: Option<Arc<Authorized>>,
    authz_denied: Option<SshOutcome>,
    inner: Option<InnerClient>,
    inner_failed: Option<SshOutcome>,
    recorder: Option<Arc<dyn SessionRecorder>>,
    recorder_failed: Option<SshOutcome>,
    pty: HashMap<ChannelId, PtyParams>,
    pending_channels: HashMap<ChannelId, Channel<russh::server::Msg>>,
    writers: HashMap<ChannelId, InnerWriteHalf>,
    pumps: HashMap<ChannelId, tokio::task::JoinHandle<()>>,
    /// Channels open now. The per-connection cap bounds these, not every channel ever
    /// opened: ControlMaster and editor remotes run many short channels over one connection.
    open_channels: HashSet<ChannelId>,
    x11_reqs: HashMap<ChannelId, X11Params>,
    active_tunnels: Arc<AtomicUsize>,
    remote_forwards: std::collections::HashSet<(String, u32)>,
    grant_expiry: Arc<AtomicI64>,
    allow_remote: Arc<AtomicBool>,
    allow_x11: Arc<AtomicBool>,
    reverse_tx: Option<tokio::sync::mpsc::Sender<ReverseOpen>>,
    reverse_dispatcher: Option<tokio::task::JoinHandle<()>>,
    local_forward_pumps: tokio::task::JoinSet<()>,
    /// Count of credential-resolution attempts (bounds the CP-RPC amplification
    /// per connection - russh does NOT enforce its own `max_auth_attempts`).
    auth_attempts: usize,
    session_abort: Option<Arc<AtomicBool>>,
    live_guard: Option<SessionGuard>,
    session_control: Option<SessionControl>,
    expiry_task: Option<tokio::task::JoinHandle<()>>,
    /// The session's hard end (`DecisionContext.session_deadline_epoch_seconds`), the earliest
    /// one any verified context carried; 0 until one does.
    session_deadline: i64,
    deadline_task: Option<tokio::task::JoinHandle<()>>,
    activity: Arc<AtomicU64>,
    idle_task: Option<tokio::task::JoinHandle<()>>,
    lease_task: Option<tokio::task::JoinHandle<()>>,
    lease_expected: AtomicBool,
    conn: Arc<ConnState>,
}

struct Authorized {
    node: NodeTarget,
    dial: NodeDial,
    trust: HostTrust,
    grant: SessionGrant,
    capabilities: Vec<i32>,
    recording_token: String,
    context: DecisionContext,
    verified_at: Instant,
    bindings: LockBindings,
}

impl SshHandler {
    pub fn new(deps: HandlerDeps, source_ip: IpAddr, conn: Arc<ConnState>) -> Self {
        Self::with_proxyjump_node(deps, source_ip, conn, None)
    }

    pub fn new_proxyjump(
        deps: HandlerDeps,
        source_ip: IpAddr,
        conn: Arc<ConnState>,
        node: String,
    ) -> Self {
        Self::with_proxyjump_node(deps, source_ip, conn, Some(node))
    }

    fn with_proxyjump_node(
        deps: HandlerDeps,
        source_ip: IpAddr,
        conn: Arc<ConnState>,
        proxyjump_node: Option<String>,
    ) -> Self {
        let session_id = new_session_id();
        // The trace root. NO secret fields.
        let session_span = tracing::info_span!(
            "gateway.session",
            sessionlayer.session_id = %session_id,
            sessionlayer.correlation_id = %session_id,
            sessionlayer.node_id = tracing::field::Empty,
            sessionlayer.access_model = tracing::field::Empty,
            sessionlayer.outcome = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        );
        Self {
            deps,
            source_ip,
            session_id,
            session_span,
            username: None,
            proxyjump_node,
            authenticated: None,
            break_glass: false,
            breakglass_token: None,
            pin_request: std::sync::Mutex::new(PinRequest::default()),
            ki: KiState::Start,
            authz: None,
            authz_denied: None,
            inner: None,
            inner_failed: None,
            recorder: None,
            recorder_failed: None,
            pty: HashMap::new(),
            pending_channels: HashMap::new(),
            writers: HashMap::new(),
            pumps: HashMap::new(),
            open_channels: HashSet::new(),
            x11_reqs: HashMap::new(),
            active_tunnels: Arc::new(AtomicUsize::new(0)),
            remote_forwards: std::collections::HashSet::new(),
            grant_expiry: Arc::new(AtomicI64::new(0)),
            allow_remote: Arc::new(AtomicBool::new(false)),
            allow_x11: Arc::new(AtomicBool::new(false)),
            reverse_tx: None,
            reverse_dispatcher: None,
            local_forward_pumps: tokio::task::JoinSet::new(),
            auth_attempts: 0,
            session_abort: None,
            live_guard: None,
            session_control: None,
            expiry_task: None,
            session_deadline: 0,
            deadline_task: None,
            activity: Arc::new(AtomicU64::new(0)),
            idle_task: None,
            lease_task: None,
            lease_expected: AtomicBool::new(false),
            conn,
        }
    }

    fn remember_user(&mut self, user: &str) {
        self.username = Some(user.to_string());
    }

    pub fn trace_span(&self) -> tracing::Span {
        self.session_span.clone()
    }

    fn source_ip(&self) -> String {
        self.source_ip.to_string()
    }

    fn attempt_cap_exceeded(&mut self) -> bool {
        self.auth_attempts += 1;
        self.auth_attempts > self.deps.config.max_auth_attempts
    }

    /// A hard rejection offering NO further methods, so the client stops (russh
    /// won't stop on its own). Used when the auth-attempt cap is exceeded.
    fn hard_reject(&self) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::empty()),
            partial_success: false,
        }
    }

    fn note_sk_presence_missing(&self, algorithm: Algorithm, sk_assertion: Option<SkAssertion>) {
        tracing::warn!(
            source_ip = %self.source_ip,
            session_id = %self.session_id,
            algorithm = %algorithm.as_str(),
            sk_flags = sk_assertion.map(|a| a.flags),
            outcome = "policy_denied",
            reason = "sk_user_presence_missing",
            "security key signed without user presence (no touch); refusing it, as sshd does by default"
        );
    }

    fn note_cp_down(&self, method: &str) {
        self.conn.cp_unavailable.store(true, Ordering::SeqCst);
        crate::telemetry::record_span_fail_closed(&self.session_span, "cp_unavailable");
        tracing::warn!(source_ip = %self.source_ip, outcome = "cp_unavailable", method, "CP unreachable during resolution; failing closed");
    }

    fn pin_request_mut(&mut self) -> &mut PinRequest {
        self.pin_request
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes the pin request for an Authorize. `decide` borrows `self` immutably, hence the
    /// lock; it is never contended.
    fn take_pin_request(&self) -> Option<(String, String)> {
        self.pin_request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn set_authenticated(&mut self, id: ResolvedIdentity, method: AuthMethod) {
        tracing::info!(
            outcome = "authenticated",
            method = ?method,
            identity = %sanitize(&id.identity),
            source_ip = %self.source_ip,
            session_id = %self.session_id,
            "outer-leg authentication resolved"
        );
        self.authenticated = Some(Authenticated {
            identity: id.identity,
            principals: id.principals,
            groups: id.groups,
            method,
        });
    }

    fn set_break_glass_authenticated(&mut self, id: ResolvedIdentity, token: String) {
        self.break_glass = true;
        self.breakglass_token = Some(token);
        self.set_authenticated(id, AuthMethod::BreakGlass);
    }

    /// Best-effort target node id for a break-glass credential's scope + token binding.
    /// The AUTHORITATIVE node binding is enforced at Authorize (where the token is
    /// consumed against the real node); an unknown target yields an empty node id.
    fn break_glass_node_id(&self) -> String {
        let username = self.username.as_deref().unwrap_or_default();
        parse_username(username, self.deps.config.target_separator)
            .ok()
            .map(|mut t| {
                t.node = strip_dns_suffix(&t.node, &self.deps.config.node_dns_suffixes);
                t
            })
            .and_then(|t| self.deps.resolver.resolve_node_id(&t))
            .unwrap_or_default()
    }

    async fn resolve_break_glass_and_pin(
        &self,
        public_key: &PublicKey,
        fingerprint: &str,
        sk_assertion: Option<SkAssertion>,
    ) -> (
        Option<Result<BreakglassResolution, CpError>>,
        Result<ResolvedIdentity, CpError>,
    ) {
        let source_ip = self.source_ip();
        let node_id = self.break_glass_node_id();
        let pin = self.deps.cpauth.resolve_pin(fingerprint, &source_ip);
        match public_key.to_bytes() {
            Ok(blob) => {
                let bg = self.deps.cpauth.resolve_break_glass_key(
                    blob,
                    &source_ip,
                    &node_id,
                    sk_assertion.map(|a| a.flags),
                );
                let (bg, pin) = tokio::join!(bg, pin);
                (Some(bg), pin)
            }
            Err(_) => (None, pin.await),
        }
    }

    /// Tells the Control Plane about a break-glass-eligible key whose signature this
    /// Gateway refused, so that it can audit and alert on a registered one: a key used
    /// without its touch or PIN is what a stolen authenticator looks like. The refusal
    /// stands whatever the answer.
    async fn report_refused_break_glass(
        &self,
        public_key: &PublicKey,
        sk_assertion: Option<SkAssertion>,
    ) {
        let Ok(blob) = public_key.to_bytes() else {
            return;
        };
        let answer = self
            .deps
            .cpauth
            .resolve_break_glass_key(
                blob,
                &self.source_ip(),
                &self.break_glass_node_id(),
                sk_assertion.map(|a| a.flags),
            )
            .await;
        self.ignore_refused_break_glass(Some(answer));
    }

    /// A break-glass answer for a signature this Gateway refused is never used. A
    /// Control Plane that minted a token anyway (one that predates the flags rule)
    /// is worth a loud line, never a session.
    fn ignore_refused_break_glass(&self, answer: Option<Result<BreakglassResolution, CpError>>) {
        if let Some(Ok(res)) = answer {
            if break_glass_resolved(&res) {
                tracing::error!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "breakglass_token_for_refused_signature", "the Control Plane returned a break-glass token for a signature this Gateway refused; ignored");
            }
        }
    }

    fn apply_break_glass(
        &mut self,
        bg: Option<Result<BreakglassResolution, CpError>>,
    ) -> Option<Auth> {
        match bg? {
            Ok(res) if break_glass_resolved(&res) => {
                let id = res.identity.expect("resolved implies identity present");
                self.set_break_glass_authenticated(id, res.breakglass_token);
                Some(Auth::Accept)
            }
            Ok(_) => {
                tracing::info!(source_ip = %self.source_ip, "offered security key is not a registered break-glass credential; trying the pin path");
                None
            }
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("publickey-breakglass");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, source_ip = %self.source_ip, "break-glass key resolution failed; trying the pin path");
                None
            }
        }
    }

    async fn try_break_glass_code(&mut self, code: &str) -> Option<Auth> {
        self.conn.record_method("breakglass-code");
        let node_id = self.break_glass_node_id();
        match self
            .deps
            .cpauth
            .resolve_break_glass_code(code, &self.source_ip(), &node_id)
            .await
        {
            Ok(res) if break_glass_resolved(&res) => {
                let id = res.identity.expect("resolved implies identity present");
                self.set_break_glass_authenticated(id, res.breakglass_token);
                Some(Auth::Accept)
            }
            Ok(_) => None,
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("breakglass-code");
                self.ki = KiState::TimedOut;
                Some(partial_message(SERVICE_UNAVAILABLE))
            }
            Err(e) => {
                tracing::warn!(error = %e, source_ip = %self.source_ip, "break-glass code resolution failed; falling back to device flow");
                None
            }
        }
    }

    /// Chosen by the access model in the latest verified decision context, never by the
    /// unsigned copy beside it.
    fn mid_session_expiry_mode(&self) -> MidSessionExpiryMode {
        if self.session_is_break_glass() {
            self.deps.config.break_glass.mid_session_expiry
        } else if self.session_is_jit() {
            self.deps.config.jit.mid_session_expiry
        } else {
            self.deps.config.reeval.mid_session_expiry
        }
    }

    fn session_is_jit(&self) -> bool {
        self.authz
            .as_ref()
            .is_some_and(|a| a.context.access_model == AccessModel::Jit as i32)
    }

    fn session_is_break_glass(&self) -> bool {
        self.break_glass
            || self
                .authz
                .as_ref()
                .is_some_and(|a| a.context.access_model == AccessModel::Breakglass as i32)
    }

    fn reject_and_degrade(&self) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(
                &[MethodKind::PublicKey, MethodKind::KeyboardInteractive][..],
            )),
            partial_success: false,
        }
    }

    async fn ki_step(&mut self, response: Option<Response<'_>>) -> Auth {
        match std::mem::replace(&mut self.ki, KiState::Start) {
            KiState::Start => {
                if self.conn.cp_unavailable.load(Ordering::SeqCst) {
                    self.ki = KiState::TimedOut;
                    return partial_message(SERVICE_UNAVAILABLE);
                }
                self.ki = KiState::AwaitingOtp;
                Auth::Partial {
                    name: Cow::Borrowed("SessionLayer"),
                    instructions: Cow::Borrowed(
                        "Enter a one-time passcode, or press Enter to log in via your browser.",
                    ),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("One-time passcode: "), false)]),
                }
            }
            KiState::AwaitingOtp => {
                let otp = first_response(response);
                if let Some(otp) = otp.as_ref().map(|z| z.as_str()).filter(|s| !s.is_empty()) {
                    self.conn.record_method("otp");
                    if self.attempt_cap_exceeded() {
                        return self.hard_reject();
                    }
                    match self.deps.cpauth.resolve_otp(otp, &self.source_ip()).await {
                        Ok(resp) if resp.identity.as_ref().is_some_and(|id| id.resolved) => {
                            self.pin_request_mut().set_token(resp.pin_token);
                            self.set_authenticated(
                                resp.identity.unwrap_or_default(),
                                AuthMethod::Otp,
                            );
                            return Auth::Accept;
                        }
                        Ok(_) => {
                            if self.deps.config.break_glass.enabled {
                                if let Some(auth) = self.try_break_glass_code(otp).await {
                                    return auth;
                                }
                            }
                            tracing::info!(source_ip = %self.source_ip, "OTP did not resolve; falling back to device flow")
                        }
                        Err(e) if e.is_cp_down() => {
                            self.note_cp_down("otp");
                            self.ki = KiState::TimedOut;
                            return partial_message(SERVICE_UNAVAILABLE);
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, source_ip = %self.source_ip, "OTP resolution failed; falling back to device flow")
                        }
                    }
                }
                self.begin_device_flow().await
            }
            KiState::Device {
                device_code,
                deadline,
            } => self.device_flow_step(device_code, deadline).await,
            KiState::TimedOut => Auth::reject(),
        }
    }

    async fn begin_device_flow(&mut self) -> Auth {
        let (requested_login, requested_node) = display_target(
            self.username.as_deref().unwrap_or_default(),
            self.deps.config.target_separator,
            &self.deps.config.node_dns_suffixes,
        );
        match self
            .deps
            .cpauth
            .begin_device_flow(&self.source_ip(), &requested_login, &requested_node)
            .await
        {
            Ok(resp) => {
                let cap = self.deps.config.device_flow.poll_timeout_secs;
                let expires = if resp.expires_in_seconds > 0 {
                    (resp.expires_in_seconds as u64).min(cap)
                } else {
                    cap
                };
                let deadline = Instant::now() + Duration::from_secs(expires);
                let instructions = format!(
                    "To authenticate, open {} in a browser and enter code: {}",
                    sanitize(&resp.verification_uri),
                    sanitize(&resp.user_code)
                );
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, "device flow started; presenting verification URL + code");
                self.conn.device_flow_started.store(true, Ordering::SeqCst);
                self.ki = KiState::Device {
                    device_code: resp.device_code,
                    deadline,
                };
                Auth::Partial {
                    name: Cow::Borrowed("SessionLayer browser login"),
                    instructions: Cow::Owned(instructions),
                    prompts: Cow::Owned(Vec::new()),
                }
            }
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("device_flow");
                self.ki = KiState::TimedOut;
                partial_message(SERVICE_UNAVAILABLE)
            }
            Err(e) => {
                tracing::warn!(error = %e, source_ip = %self.source_ip, "could not begin device flow; failing auth closed");
                Auth::reject()
            }
        }
    }

    async fn device_flow_step(&mut self, device_code: String, deadline: Instant) -> Auth {
        if Instant::now() >= deadline {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "device_flow_timeout", "device flow poll deadline elapsed");
            self.ki = KiState::TimedOut;
            return timed_out_partial();
        }

        let interval = Duration::from_secs(self.deps.config.device_flow.heartbeat_interval_secs);
        let started = Instant::now();
        let poll = self.deps.cpauth.poll_device_flow(&device_code);
        let polled = match tokio::time::timeout(interval, poll).await {
            Ok(inner) => inner,
            Err(_) => Err(CpError::Timeout(interval)),
        };

        match polled {
            Ok(resp) => {
                let status = DeviceFlowStatus::try_from(resp.status)
                    .unwrap_or(DeviceFlowStatus::Unspecified);
                match status {
                    DeviceFlowStatus::Approved => {
                        let id = resp.identity.unwrap_or_default();
                        if id.resolved {
                            self.pin_request_mut().set_token(resp.pin_token);
                            self.set_authenticated(id, AuthMethod::DeviceFlow);
                            return Auth::Accept;
                        }
                        tracing::info!(source_ip = %self.source_ip, "device flow approved without an identity; denying (generic)");
                        return Auth::reject();
                    }
                    DeviceFlowStatus::Denied => {
                        tracing::info!(source_ip = %self.source_ip, "device flow denied");
                        return Auth::reject();
                    }
                    DeviceFlowStatus::Expired => {
                        tracing::info!(source_ip = %self.source_ip, outcome = "device_flow_timeout", "device flow expired");
                        self.ki = KiState::TimedOut;
                        return timed_out_partial();
                    }
                    DeviceFlowStatus::Pending | DeviceFlowStatus::Unspecified => {}
                }
            }
            Err(e) => {
                if e.code() != Some(tonic::Code::ResourceExhausted) {
                    tracing::warn!(error = %e, source_ip = %self.source_ip, "device flow poll failed transiently; heartbeating");
                }
            }
        }

        let elapsed = started.elapsed();
        let remaining_to_deadline = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(interval.saturating_sub(elapsed).min(remaining_to_deadline)).await;
        self.ki = KiState::Device {
            device_code,
            deadline,
        };
        Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(Vec::new()),
        }
    }

    /// Take a place under `max_channels_per_connection` for a channel being opened; the
    /// channel gives it back when it closes.
    fn reserve_channel(&mut self, channel: ChannelId) -> bool {
        if self.open_channels.len() >= self.deps.config.inner.max_channels_per_connection {
            return false;
        }
        self.open_channels.insert(channel);
        true
    }

    fn close_with(&self, channel: ChannelId, session: &mut Session, outcome: SshOutcome) {
        crate::telemetry::record_span_fail_closed(&self.session_span, outcome.span_label());
        if let Some(msg) = outcome.user_message() {
            let line = format!("{msg}\r\n").into_bytes();
            let _ = session.extended_data(channel, 1, line);
        }
        let _ = session.exit_status_request(channel, outcome.exit_code());
        let _ = session.eof(channel);
        let _ = session.close(channel);
    }

    async fn start_channel(
        &mut self,
        channel: ChannelId,
        kind: ChannelKind,
        session: &mut Session,
    ) {
        let accepts = required_capabilities(&kind);
        if let Err(o) = self.admit(accepts, session).await {
            self.close_with(channel, session, o);
            return;
        }
        let inner = self
            .inner
            .as_ref()
            .expect("inner client established by admit");

        let (pty_cols, pty_rows) = self
            .pty
            .get(&channel)
            .map(|p| (p.col as u16, p.row as u16))
            .unwrap_or((0, 0));
        let rec_kind = classify_rec_kind(&kind, pty_cols, pty_rows);
        let pty = self.pty.get(&channel);
        let x11 = self.x11_reqs.get(&channel);
        let inner_chan = match inner.open_channel(kind, pty, x11).await {
            Ok(c) => c,
            Err(e) => {
                let m = metrics::node_unreachable(UnreachableReason::ChannelOpenFailed);
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = m.outcome(), reason = m.reason(), "inner channel open/replay failed");
                self.close_with(channel, session, SshOutcome::NodeUnreachable(m));
                return;
            }
        };

        let _bridge_setup =
            tracing::info_span!(parent: &self.session_span, "gateway.bridge_setup").entered();
        let (read, write) = crate::ssh::innerleg::split_channel(inner_chan);
        self.writers.insert(channel, write);
        // Drive node→client through the outer channel's WRITE half (backpressured);
        // the read half is dropped (outer→inner flows via the `data` callback).
        let Some(outer_chan) = self.pending_channels.remove(&channel) else {
            let m = metrics::node_unreachable(UnreachableReason::OuterChannelLost);
            self.close_with(channel, session, SshOutcome::NodeUnreachable(m));
            return;
        };
        let (_outer_read, outer_write) = outer_chan.split();

        let recorder = self.recorder.clone().expect("recorder set above");
        recorder.open_channel(channel, rec_kind);
        let tap: Arc<dyn RecorderTap> = Arc::new(ActivityTap {
            tap: recorder,
            activity: self.activity.clone(),
        });

        // Pass the shared session-abort flag DIRECTLY so the output pump observes a
        // lock/expiry teardown even for the non-strict disabled recorder (whose
        // should_abort() is always false) - symmetric with the input path.
        let abort = self
            .session_abort
            .clone()
            .expect("session registered before the pump starts");
        let pump = tokio::spawn(bridge::pump_inner_to_outer(
            read,
            outer_write,
            session.handle(),
            channel,
            tap,
            abort,
        ));
        self.pumps.insert(channel, pump);
        self.session_span.record("sessionlayer.outcome", "allow");
        tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "bridged", "inner leg bridged; session flowing");
    }

    async fn local_recheck_value(
        &mut self,
        mut authz: Arc<Authorized>,
    ) -> Result<Arc<Authorized>, SshOutcome> {
        let grant_expiry_skew_secs = self.deps.config.reeval.grant_expiry_skew_secs;

        // A BREAK-GLASS session is authorized ONCE by its single-use token and does NOT
        // re-authorize - a re-auth would replay the consumed token (fail-closed replay-DENY).
        // Its deny-side safety comes from the pushed LockFeed + conservative
        // grant_expiry, enforced in (b)/(d). When the feed is UNHEALTHY it cannot confirm the
        // absence of a lock, so it refuses NEW privileged channel-opens (fail closed);
        // existing channels run to grant_expiry.
        if self.session_is_break_glass() {
            if !self.deps.lock_set.healthy() {
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "breakglass_lock_feed_unhealthy", "break-glass: lock feed unhealthy; refusing new channel (fail closed)");
                return Err(SshOutcome::PolicyDenied);
            }
        } else {
            let max_decision_ttl_secs = self.deps.config.reeval.max_decision_ttl_secs;
            let healthy = self.deps.lock_set.healthy();
            let effective_ttl = if healthy {
                authz
                    .context
                    .decision_ttl_seconds
                    .min(max_decision_ttl_secs)
                    .max(0)
            } else {
                0
            };
            if authz.verified_at.elapsed().as_secs() as i64 >= effective_ttl {
                match self.decide().await {
                    Ok(fresh) => {
                        let fresh = Arc::new(fresh);
                        self.authz = Some(fresh.clone());
                        if let Some(control) = self.session_control.clone() {
                            control.update_bindings(fresh.bindings.clone());
                            self.grant_expiry
                                .store(fresh.context.grant_expiry_epoch_seconds, Ordering::SeqCst);
                            self.arm_expiry(fresh.context.grant_expiry_epoch_seconds);
                            self.arm_deadline(fresh.context.session_deadline_epoch_seconds);
                            self.arm_idle(fresh.context.idle_timeout_seconds);
                        }
                        // A narrowed capability set must also retighten an already-bound
                        // `-R`/X11 listener, which is not re-admitted per inbound connection.
                        self.refresh_reverse_caps(&fresh);
                        authz = fresh;
                    }
                    Err(o) => {
                        tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "revalidate_failed", "per-channel re-authorize failed; refusing new channel");
                        return Err(o);
                    }
                }
            }
        }

        // (b) grant_expiry vs the Gateway clock (conservative/early): once expired, NO new
        // privileged channel-open is admitted in any mode. For a BREAK-GLASS session a
        // missing grant_expiry (==0) is FAIL-CLOSED: an always-available override MUST be
        // time-boxed. A standing/JIT session with ge==0 is bounded by decision_ttl re-auth
        // + the pushed lock-set, so 0 remains "no fixed expiry" there.
        let now = now_epoch_secs();
        let ge = authz.context.grant_expiry_epoch_seconds;
        if ge == 0 {
            if self.session_is_break_glass() {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, break_glass = true, outcome = "policy_denied", reason = "breakglass_no_grant_expiry", "break-glass ALLOW without a grant_expiry; refusing (must be time-boxed)");
                return Err(SshOutcome::PolicyDenied);
            }
        } else if grant_is_expired(now, ge, grant_expiry_skew_secs) {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "grant_expired", "grant expired; refusing new channel");
            return Err(SshOutcome::PolicyDenied);
        }

        if !authz.context.source_address.is_empty()
            && authz.context.source_address != self.source_ip()
        {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "source_pin_mismatch", "channel source does not match the decision context");
            return Err(SshOutcome::PolicyDenied);
        }

        // (d) Local lock-set (deny wins, independent of the datastore). A live match
        // is also being torn down by the feed; refusing here closes the race window.
        if let Some(lock) = self.deps.lock_set.matching(&authz.bindings) {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, lock_id = %sanitize(&lock.lock_id), outcome = "policy_denied", reason = "locked", "channel refused by a pushed lock");
            return Err(SshOutcome::PolicyDenied);
        }

        Ok(authz)
    }

    fn ensure_registered(&mut self, authz: &Arc<Authorized>, session: &Session) {
        if self.live_guard.is_some() {
            return;
        }
        let abort = Arc::new(AtomicBool::new(false));
        let control = SessionControl::new(authz.bindings.clone(), session.handle(), abort.clone());
        self.session_abort = Some(abort);
        self.live_guard = Some(
            self.deps
                .live_sessions
                .register(self.session_id.clone(), control.clone()),
        );
        self.session_control = Some(control);
        self.grant_expiry
            .store(authz.context.grant_expiry_epoch_seconds, Ordering::SeqCst);
        self.arm_expiry(authz.context.grant_expiry_epoch_seconds);
        self.arm_deadline(authz.context.session_deadline_epoch_seconds);
        self.arm_idle(authz.context.idle_timeout_seconds);
        self.arm_lease_keeper(authz);
    }

    async fn ensure_authorized(&mut self) -> Result<Arc<Authorized>, SshOutcome> {
        if self.authz.is_none() && self.authz_denied.is_none() {
            match self.decide().await {
                Ok(a) => self.authz = Some(Arc::new(a)),
                Err(o) => self.authz_denied = Some(o),
            }
        }
        if let Some(o) = self.authz_denied {
            return Err(o);
        }
        Ok(self.authz.clone().expect("authorized cached above"))
    }

    /// Authorize once, then check the grant carries one of `accepts`. Used where a request
    /// must be gated but not yet fully admitted (e.g. stashing an `x11-req` before the
    /// shell opens); full admission ([`Self::admit`]) runs the lock/recorder/inner steps.
    async fn decide_capability(
        &mut self,
        accepts: &[Capability],
    ) -> Result<Arc<Authorized>, SshOutcome> {
        let authz = self.ensure_authorized().await?;
        if capability_granted(accepts, &authz) {
            Ok(authz)
        } else {
            Err(SshOutcome::PolicyDenied)
        }
    }

    async fn admit(
        &mut self,
        accepts: &[Capability],
        session: &mut Session,
    ) -> Result<Arc<Authorized>, SshOutcome> {
        let authz = self.ensure_authorized().await?;
        let authz = self.local_recheck_value(authz).await?;
        self.ensure_registered(&authz, session);
        if let Some(lock) = self.deps.lock_set.matching(&authz.bindings) {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, lock_id = %sanitize(&lock.lock_id), outcome = "policy_denied", reason = "locked", "channel refused by a pushed lock (post-register recheck)");
            return Err(SshOutcome::PolicyDenied);
        }
        if !capability_granted(accepts, &authz) {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "capability_withheld", accepts = ?accepts, "channel refused: capability not granted");
            return Err(SshOutcome::PolicyDenied);
        }
        self.ensure_recorder(&authz, session).await?;
        self.ensure_inner(&authz, session).await?;
        Ok(authz)
    }

    async fn ensure_recorder(
        &mut self,
        authz: &Arc<Authorized>,
        session: &mut Session,
    ) -> Result<(), SshOutcome> {
        if self.recorder.is_some() {
            return Ok(());
        }
        if let Some(o) = self.recorder_failed {
            return Err(o);
        }
        let force_strict = self.session_is_break_glass();
        let params = RecordingParams {
            recording_token: authz.recording_token.clone(),
            session_id: self.session_id.clone(),
            node_id: authz.node.node_id.clone(),
            principal: authz.node.principal.clone(),
            identity: authz.context.identity.clone(),
            teardown: Some(session.handle()),
            abort: self
                .session_abort
                .clone()
                .expect("session registered before the recorder begins"),
            force_strict,
        };
        let strict = self.deps.config.recorder.strict || force_strict;
        match self.deps.recorder_factory.begin(params).await {
            Ok(r) => {
                self.recorder = Some(r);
                Ok(())
            }
            Err(e) if strict || e.fails_closed() => {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, break_glass = force_strict, strict, outcome = "recording_unavailable", "recording setup failed; refusing the session");
                self.recorder_failed = Some(SshOutcome::RecordingUnavailable);
                Err(SshOutcome::RecordingUnavailable)
            }
            Err(e) => {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, "STRICT MODE OFF: recording setup failed; proceeding UNRECORDED (degraded)");
                self.recorder = Some(bridge::disabled_recorder());
                Ok(())
            }
        }
    }

    async fn ensure_inner(
        &mut self,
        authz: &Arc<Authorized>,
        session: &mut Session,
    ) -> Result<(), SshOutcome> {
        if self.inner.is_some() {
            return Ok(());
        }
        if let Some(o) = self.inner_failed {
            return Err(o);
        }
        // Fail-closed per direction: relay a node-initiated reverse channel ONLY for a
        // capability actually granted, so even a compromised node cannot push an
        // unsolicited forwarded-tcpip/x11 at the client. When NEITHER is granted, hand the
        // inner leg no reverse sink at all (it then REJECTS reverse opens at the source).
        self.refresh_reverse_caps(authz);
        let allow_remote = self.allow_remote.load(Ordering::SeqCst);
        let allow_x11 = self.allow_x11.load(Ordering::SeqCst);
        let reverse_capable = allow_remote || allow_x11;

        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let reverse_tx = reverse_capable.then(|| tx.clone());
        match self.establish_inner(authz, reverse_tx.clone()).await {
            Ok(c) => {
                self.inner = Some(c);
                self.reverse_tx = reverse_tx;
                if reverse_capable {
                    let recorder = self.recorder.clone().expect("recorder begun before inner");
                    let abort = self
                        .session_abort
                        .clone()
                        .expect("session registered before inner");
                    let dispatcher = ReverseDispatcher {
                        rx,
                        outer: session.handle(),
                        recorder,
                        lock_set: self.deps.lock_set.clone(),
                        // The LIVE bindings (shared with SessionControl), not a frozen
                        // clone - a mid-session re-auth relabel must gate reverse opens too.
                        bindings: self
                            .session_control
                            .as_ref()
                            .expect("session registered before inner")
                            .shared_bindings(),
                        abort,
                        active_tunnels: self.active_tunnels.clone(),
                        max_channels: self.deps.config.inner.max_channels_per_connection,
                        allow_remote: self.allow_remote.clone(),
                        allow_x11: self.allow_x11.clone(),
                        grant_expiry: self.grant_expiry.clone(),
                        grant_expiry_skew_secs: self.deps.config.reeval.grant_expiry_skew_secs,
                        op_timeout: Duration::from_secs(
                            self.deps.config.inner.handshake_timeout_secs,
                        ),
                        session_id: self.session_id.clone(),
                        source_ip: self.source_ip,
                    };
                    self.reverse_dispatcher = Some(tokio::spawn(dispatcher.run()));
                }
                Ok(())
            }
            Err(o) => {
                self.inner_failed = Some(o);
                Err(o)
            }
        }
    }

    fn refresh_reverse_caps(&self, authz: &Arc<Authorized>) {
        self.allow_remote.store(
            authz
                .capabilities
                .contains(&(Capability::PortForwardRemote as i32)),
            Ordering::SeqCst,
        );
        self.allow_x11.store(
            authz.capabilities.contains(&(Capability::X11 as i32)),
            Ordering::SeqCst,
        );
    }

    fn arm_expiry(&mut self, grant_expiry: i64) {
        if let Some(task) = self.expiry_task.take() {
            task.abort();
        }
        // Defense in depth: a break-glass session MUST be time-boxed. A missing
        // grant_expiry is a contract violation - tear it down rather than run unbounded.
        // (local_recheck (b) already refuses the channel; this is the backstop.)
        if grant_expiry == 0 && self.session_is_break_glass() {
            if let Some(control) = self.session_control.clone() {
                tracing::warn!(session_id = %self.session_id, break_glass = true, outcome = "grant_expired", "break-glass session without a grant_expiry; tearing down (must be time-boxed)");
                control.terminate_with(SessionEndReason::Expired);
            }
            return;
        }
        let mode = self.mid_session_expiry_mode();
        if mode == MidSessionExpiryMode::RunToTtl || grant_expiry == 0 {
            return;
        }
        let Some(control) = self.session_control.clone() else {
            return;
        };
        let grace = if mode == MidSessionExpiryMode::GraceThenKill {
            self.deps.config.reeval.mid_session_grace_secs
        } else {
            0
        };
        let wait = (grant_expiry - now_epoch_secs()).max(0) as u64 + grace;
        let session_id = self.session_id.clone();
        self.expiry_task = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            tracing::info!(session_id = %session_id, outcome = "grant_expired", "mid-session grant expiry: tearing session down");
            control.terminate_with(SessionEndReason::Expired);
        }));
    }

    /// The hard end of the session. Unlike `grant_expiry`, it does not depend on the
    /// mid-session-expiry mode: `run_to_ttl` included, the session ends at the deadline, with
    /// no grace. A later context can bring the deadline forward but never push it back.
    fn arm_deadline(&mut self, context_deadline: i64) {
        let deadline = earliest_deadline(self.session_deadline, context_deadline);
        if deadline == self.session_deadline && self.deadline_task.is_some() {
            return;
        }
        self.session_deadline = deadline;
        if deadline == 0 {
            return;
        }
        if let Some(task) = self.deadline_task.take() {
            task.abort();
        }
        let Some(control) = self.session_control.clone() else {
            return;
        };
        let wait = (deadline - now_epoch_secs()).max(0) as u64;
        let session_id = self.session_id.clone();
        self.deadline_task = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            tracing::info!(session_id = %session_id, outcome = "session_deadline", "maximum session duration reached: tearing session down");
            control.terminate_with(SessionEndReason::Expired);
        }));
    }

    fn arm_idle(&mut self, context_idle_secs: i64) {
        if let Some(task) = self.idle_task.take() {
            task.abort();
        }
        let idle = effective_idle_secs(
            self.deps.config.inner.max_session_idle_secs,
            context_idle_secs,
        );
        if idle == 0 {
            return;
        }
        let Some(control) = self.session_control.clone() else {
            return;
        };
        // Start the idle clock now - a zero "last activity" would fire instantly.
        self.activity
            .store(now_epoch_secs().max(0) as u64, Ordering::Relaxed);
        let activity = self.activity.clone();
        let session_id = self.session_id.clone();
        self.idle_task = Some(tokio::spawn(async move {
            loop {
                let deadline = activity.load(Ordering::Relaxed) as i64 + idle as i64;
                let now = now_epoch_secs();
                if now >= deadline {
                    tracing::info!(session_id = %session_id, idle_secs = idle, outcome = "idle_timeout", "session idle bound reached; tearing session down");
                    control.terminate_with(SessionEndReason::IdleTimeout);
                    return;
                }
                tokio::time::sleep(Duration::from_secs((deadline - now) as u64)).await;
            }
        }));
    }

    fn arm_lease_keeper(&mut self, authz: &Arc<Authorized>) {
        if self.lease_task.is_some() || self.session_is_break_glass() {
            return;
        }
        // Only a RunToTtl session can outlive its grant. GraceThenKill/HardKill die at/near
        // grant_expiry, where the CP-side lease self-heal already matches the session
        // lifetime; extending would let a lost end-signal over-count past expiry.
        if self.mid_session_expiry_mode() != MidSessionExpiryMode::RunToTtl {
            return;
        }
        self.lease_task = Some(tokio::spawn(keep_lease_stamped(
            self.deps.cpauth.clone(),
            self.session_id.clone(),
            authz.context.grant_expiry_epoch_seconds,
        )));
    }

    /// Asks the Control Plane whether this connection's identity may reach the node a
    /// ProxyJump client dialed, before the Gateway asks for any host certificate. The
    /// client verifies that certificate during the inner hop's key exchange, before it
    /// sends the login it wants, so this decision is for the node alone: no login, no
    /// session, no lease. The node is named as dialed (any configured DNS suffix
    /// stripped); the Control Plane resolves it to a registered node, and everything
    /// returned is read from the verified signed context.
    async fn authorize_proxy_jump_hop(
        &self,
        host_to_connect: &str,
    ) -> Result<crate::ssh::proxyjump::AuthorizedHop, SshOutcome> {
        let Some(auth) = &self.authenticated else {
            return Err(SshOutcome::AuthFailed);
        };
        let req = AuthorizeRequest {
            purpose: AuthorizePurpose::ProxyJumpHop as i32,
            identity: auth.identity.clone(),
            identity_groups: auth.groups.clone(),
            node_name: strip_dns_suffix(host_to_connect, &self.deps.config.node_dns_suffixes),
            credential_principals: auth.principals.clone(),
            source_ip: self.source_ip(),
            client: Some(version::component_info()),
            ..Default::default()
        };
        let resp = match self.deps.cpauth.authorize(req).await {
            Ok(resp) => resp,
            Err(e) => {
                self.note_cp_down("authorize_hop");
                tracing::warn!(error = %e, source_ip = %self.source_ip, outcome = "cp_unavailable", "ProxyJump hop authorization failed; refusing the hop (fail closed)");
                return Err(SshOutcome::ServiceUnavailable);
            }
        };
        if resp.decision != Decision::Allow as i32 {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, node = %sanitize(host_to_connect), outcome = "policy_denied", reason = "proxyjump_hop_denied", "generic denial");
            return Err(SshOutcome::PolicyDenied);
        }
        let context = match decisionctx::verify_decision_context(
            &resp.signed_context,
            &resp.signature,
            &resp.signer_certificate,
            &self.deps.cpauth.current_ca_chain(),
        ) {
            Ok(ctx) => ctx,
            Err(e) => {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = "policy_denied", reason = "decision_context_unverified", "rejecting an unverified ProxyJump hop decision (fail closed)");
                return Err(SshOutcome::PolicyDenied);
            }
        };
        if !decisionctx::is_proxy_jump_hop_decision(&context)
            || context.identity != auth.identity
            || context.hop_decision_id.is_empty()
            || context.node_id.is_empty()
            || context.node_name.is_empty()
        {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "hop_context_mismatch", "the allowed context is not a ProxyJump hop decision for this identity (fail closed)");
            return Err(SshOutcome::PolicyDenied);
        }
        Ok(crate::ssh::proxyjump::AuthorizedHop {
            hop_decision_id: context.hop_decision_id,
            node_id: context.node_id,
            node_name: context.node_name,
        })
    }

    async fn decide(&self) -> Result<Authorized, SshOutcome> {
        let Some(auth) = &self.authenticated else {
            return Err(SshOutcome::AuthFailed);
        };
        let username = self.username.as_deref().unwrap_or_default();
        let target = if let Some(node) = &self.proxyjump_node {
            Target {
                login: username.to_string(),
                node: node.clone(),
            }
        } else {
            let Ok(mut target) = parse_username(username, self.deps.config.target_separator) else {
                tracing::info!(source_ip = %self.source_ip, username = %sanitize(username), outcome = "policy_denied", reason = "malformed_target", "generic denial");
                return Err(SshOutcome::PolicyDenied);
            };
            target.node = strip_dns_suffix(&target.node, &self.deps.config.node_dns_suffixes);
            target
        };

        // An unresolvable target is NOT pre-empted here: the CP resolves node_name
        // server-side and audits its own no-match, and a local refusal would leave a
        // name-probing user with no decision record anywhere.
        let node_id = self
            .deps
            .resolver
            .resolve_node_id(&target)
            .unwrap_or_default();

        let (pin_public_key_fingerprint, pin_token) = self.take_pin_request().unwrap_or_default();
        if !pin_public_key_fingerprint.is_empty() {
            tracing::info!(
                session_id = %self.session_id,
                fingerprint = %pin_public_key_fingerprint,
                "asking the Control Plane to pin the key proven before this OTP or device-flow login"
            );
        }
        let req = AuthorizeRequest {
            purpose: AuthorizePurpose::Session as i32,
            pin_public_key_fingerprint,
            pin_token,
            identity: auth.identity.clone(),
            identity_groups: auth.groups.clone(),
            node_name: target.node.clone(),
            node_id: node_id.clone(),
            credential_principals: auth.principals.clone(),
            requested_principal: target.login.clone(),
            source_ip: self.source_ip(),
            session_id: self.session_id.clone(),
            client: Some(version::component_info()),
            breakglass_token: self.breakglass_token.clone().unwrap_or_default(),
        };

        let resp = match self.deps.cpauth.authorize(req).await {
            Ok(resp) => resp,
            Err(e) => {
                self.note_cp_down("authorize");
                tracing::warn!(error = %e, source_ip = %self.source_ip, outcome = "cp_unavailable", "authorization RPC failed; failing closed (service unavailable)");
                return Err(SshOutcome::ServiceUnavailable);
            }
        };
        // The CP takes the concurrency lease inside the ALLOW tx, so from here
        // teardown owes a session-end signal even if the Gateway then fails the session closed.
        if resp.decision == Decision::Allow as i32 {
            self.lease_expected.store(true, Ordering::SeqCst);
        }
        match resp {
            resp if resp.decision == Decision::Allow as i32 && !resp.session_token.is_empty() => {
                // Trust the decision context only because its signature verifies (chain to
                // the pinned internal mTLS CA + signer marker + codeSigning EKU +
                // ECDSA-P256/SHA-256). Fail closed on any doubt. EVERY security field the
                // Gateway acts on is read from THIS decoded-from-`signed_context` struct; the
                // response's redundant UNSIGNED `resp.context` is deliberately NEVER read, so
                // stripping/downgrading it cannot weaken enforcement.
                let context = match decisionctx::verify_decision_context(
                    &resp.signed_context,
                    &resp.signature,
                    &resp.signer_certificate,
                    &self.deps.cpauth.current_ca_chain(),
                ) {
                    Ok(ctx) => ctx,
                    Err(e) => {
                        tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = "policy_denied", reason = "decision_context_unverified", "rejecting unverified decision context (fail closed)");
                        return Err(SshOutcome::PolicyDenied);
                    }
                };
                if !decisionctx::is_session_decision(&context) {
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "context_purpose_mismatch", "decision context is not a session decision (fail closed)");
                    return Err(SshOutcome::PolicyDenied);
                }
                if context.session_id != self.session_id {
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "context_session_mismatch", "decision context bound to a different session (fail closed)");
                    return Err(SshOutcome::PolicyDenied);
                }
                let principal = match inner_leg_principal(&context, &target.login) {
                    Ok(p) => p,
                    Err(o) => {
                        tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "context_principal_mismatch", "decision context principal differs from the requested login (fail closed)");
                        return Err(o);
                    }
                };
                // Credential-principal reducer, backstop half: sending the scope to the CP
                // is what makes the refusal auditable, but re-checking it here is what makes
                // it unforgeable - a CP older than the contract field, or one that ignores
                // it, still cannot hand this Gateway an out-of-scope allow. Checked against
                // the SIGNED principal, the login everything downstream actually runs as.
                // Its own reason: a CP allow the Gateway then refuses is an anomaly, not the
                // ordinary deny.
                if !credential_scope_permits(&auth.principals, &principal) {
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "credential_principal_scope_backstop", "authorized login is outside the credential's scope; refusing (generic denial)");
                    return Err(SshOutcome::PolicyDenied);
                }
                // Reachability is decided AFTER the signed context: a session policy refuses
                // must be refused as such, not reported as an offline node, and the anomaly
                // above has to reach the operator log even when the node is unreachable.
                let Some(nc) = resp.node_connection else {
                    let m = metrics::node_unreachable(UnreachableReason::NoNodeConnection);
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, node_id = %sanitize(&node_id), outcome = m.outcome(), reason = m.reason(), "authorized but the CP returned no node connection; failing closed");
                    return Err(SshOutcome::NodeUnreachable(m));
                };
                let trust = host_trust_from(nc.host_verification);
                if trust.is_empty() {
                    let m =
                        metrics::node_unreachable(UnreachableReason::NoHostVerificationMaterial);
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, node_id = %sanitize(&node_id), outcome = m.outcome(), reason = m.reason(), "aborting: node has no host-verification anchor (never TOFU)");
                    return Err(SshOutcome::NodeUnreachable(m));
                }
                // Per-node connector selection. An OUTBOUND_AGENT node is joined
                // to its Agent by the CP-stamped enrollment NAME; without one there is no
                // join key, so fail closed to node-offline rather than dial anything.
                if nc.connector_kind == ConnectorKind::OutboundAgent as i32
                    && nc.node_name.is_empty()
                {
                    let m = metrics::node_unreachable(UnreachableReason::AgentNodeWithoutName);
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, node_id = %sanitize(&node_id), outcome = m.outcome(), reason = m.reason(), "outbound-agent node has no enrollment name; failing closed");
                    return Err(SshOutcome::NodeUnreachable(m));
                }
                if self.break_glass && context.access_model != AccessModel::Breakglass as i32 {
                    tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, break_glass = true, access_model = context.access_model, "break-glass auth resolved to a non-BREAKGLASS access model (token mis-binding / contract drift?)");
                }
                let capabilities = granted_capabilities(Some(&context));
                let bindings = LockBindings::from_context(&context);
                tracing::info!(
                    outcome = "authorized",
                    identity = %sanitize(&auth.identity),
                    method = ?auth.method,
                    node_id = %sanitize(&node_id),
                    principal = %sanitize(&principal),
                    session_id = %self.session_id,
                    "authorized; establishing inner leg"
                );
                // Downstream keys on the CP-RESOLVED node id from the SIGNED context, NOT the
                // parsed name. The session token is bound to the resolved id, so the inner-leg
                // SignContext.node_id MUST be context.node_id or SignSessionCertificate fails
                // closed. The parsed `node_id` local remains only for pre-verification logging.
                Ok(Authorized {
                    node: NodeTarget {
                        node_id: context.node_id.clone(),
                        principal: principal.clone(),
                    },
                    dial: NodeDial {
                        node_id: context.node_id.clone(),
                        dial_address: nc.dial_address,
                        connector_kind: nc.connector_kind,
                        node_name: nc.node_name,
                        session_id: self.session_id.clone(),
                        principal,
                        owning_gateway_id: nc.owning_gateway_id,
                        owning_gateway_addr: nc.owning_gateway_addr,
                        owner_nonce: nc.owner_nonce,
                    },
                    trust,
                    grant: SessionGrant {
                        session_token: resp.session_token,
                        context: Some(context.clone()),
                    },
                    capabilities,
                    recording_token: resp.recording_token,
                    context,
                    verified_at: Instant::now(),
                    bindings,
                })
            }
            _ => {
                // DENY, a Lock, no-match, or ALLOW-without-token - one generic
                // denial to the user; the CP logged the specific reason.
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, break_glass = self.break_glass, outcome = "policy_denied", reason = "authorization_denied", "generic denial");
                Err(SshOutcome::PolicyDenied)
            }
        }
    }

    async fn establish_inner(
        &self,
        authz: &Authorized,
        reverse_tx: Option<tokio::sync::mpsc::Sender<ReverseOpen>>,
    ) -> Result<InnerClient, SshOutcome> {
        use tracing::Instrument;
        self.session_span
            .record("sessionlayer.node_id", sanitize(&authz.node.node_id));
        self.session_span.record(
            "sessionlayer.access_model",
            access_model_label(authz.context.access_model),
        );
        let stream = match self
            .deps
            .connector
            .connect(&authz.dial)
            .instrument(tracing::info_span!(parent: &self.session_span, "gateway.node.connect", connector_kind = authz.dial.connector_kind))
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let m = metrics::node_unreachable(UnreachableReason::NodeConnectFailed);
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, connector_kind = authz.dial.connector_kind, error = %e, outcome = m.outcome(), reason = m.reason(), "node connect failed");
                return Err(SshOutcome::NodeUnreachable(m));
            }
        };

        let inner_kp = match InnerKeyPair::generate() {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(error = %e, session_id = %self.session_id, "inner keypair generation failed");
                return Err(SshOutcome::NodeUnreachable(metrics::node_unreachable(
                    UnreachableReason::InnerKeypairFailed,
                )));
            }
        };
        let sign_ctx = Some(SignContext {
            session_id: self.session_id.clone(),
            node_id: authz.node.node_id.clone(),
            requested_principal: authz.node.principal.clone(),
        });
        let signed = match self
            .deps
            .cpauth
            .sign_session_certificate(&authz.grant.session_token, &inner_kp, sign_ctx)
            .await
        {
            Ok(c) => c,
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("sign");
                tracing::warn!(error = %e, session_id = %self.session_id, outcome = "cp_unavailable", "inner-cert signing failed (CP unreachable)");
                return Err(SshOutcome::ServiceUnavailable);
            }
            Err(e) => {
                let m = metrics::node_unreachable(UnreachableReason::InnerCertRejected);
                tracing::warn!(error = %e, session_id = %self.session_id, outcome = m.outcome(), reason = m.reason(), "inner-cert signing rejected (fail closed)");
                return Err(SshOutcome::NodeUnreachable(m));
            }
        };

        let cert = match Certificate::from_bytes(&signed.certificate_blob) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, session_id = %self.session_id, "CP returned an unparseable inner certificate");
                return Err(SshOutcome::NodeUnreachable(metrics::node_unreachable(
                    UnreachableReason::InnerCertUnparseable,
                )));
            }
        };
        let key = match inner_kp
            .private_key_openssh_pem()
            .map_err(|e| e.to_string())
            .and_then(|pem| PrivateKey::from_openssh(&pem).map_err(|e| e.to_string()))
        {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(error = %e, session_id = %self.session_id, "inner private key could not be prepared");
                return Err(SshOutcome::NodeUnreachable(metrics::node_unreachable(
                    UnreachableReason::InnerKeyUnusable,
                )));
            }
        };
        drop(inner_kp); // the local keypair is no longer needed (zeroized on drop)

        let verifier = HostVerifier::new(authz.trust.clone());
        let cfg = self.inner_leg_config(authz.context.idle_timeout_seconds);
        match InnerClient::establish(
            stream,
            verifier,
            &authz.node.principal,
            cert,
            key,
            &cfg,
            reverse_tx,
        )
        .instrument(tracing::info_span!(parent: &self.session_span, "gateway.host_verify"))
        .await
        {
            Ok(inner) => {
                tracing::info!(outcome = "host_verified", source_ip = %self.source_ip, session_id = %self.session_id, node_id = %sanitize(&authz.node.node_id), host_verified = ?inner.verified(), key_id = %sanitize(&signed.key_id), "inner leg established; node host identity verified (no TOFU)");
                Ok(inner)
            }
            Err(InnerLegError::HostVerification(reason)) => {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, node_id = %sanitize(&authz.node.node_id), reason = %reason, outcome = "host_verification_failed", "ABORT: node host identity not verified (no TOFU)");
                Err(SshOutcome::NodeUnreachable(metrics::node_unreachable(
                    UnreachableReason::HostVerificationFailed,
                )))
            }
            Err(e) => {
                let m = metrics::node_unreachable(UnreachableReason::InnerHandshakeFailed);
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = m.outcome(), reason = m.reason(), "inner SSH handshake failed");
                Err(SshOutcome::NodeUnreachable(m))
            }
        }
    }

    fn inner_leg_config(&self, context_idle_secs: i64) -> InnerLegConfig {
        let inner = &self.deps.config.inner;
        // Transport-level backstop for the per-session idle bound: the effective
        // idle plus a small slack so the watchdog - which attributes IDLE_TIMEOUT and runs the
        // clean teardown - is ALWAYS the enforcer. Clamping the backstop to exactly `static`
        // let russh race the watchdog and report CLOSED.
        let idle = match effective_idle_secs(inner.max_session_idle_secs, context_idle_secs) {
            0 => None,
            idle => Some(Duration::from_secs(
                idle.saturating_add(IDLE_BACKSTOP_SLACK_SECS),
            )),
        };
        InnerLegConfig {
            handshake_timeout: Duration::from_secs(inner.handshake_timeout_secs),
            window_size: inner.window_bytes,
            max_packet_size: inner.max_packet_bytes,
            idle_timeout: idle,
        }
    }

    fn end_reason(&self) -> SessionEndReason {
        let recorded = self
            .session_control
            .as_ref()
            .map(|c| c.end_reason())
            .unwrap_or(SessionEndReason::Unspecified);
        if recorded != SessionEndReason::Unspecified {
            recorded
        } else if self.authz_denied.is_some()
            || self.inner_failed.is_some()
            || self.recorder_failed.is_some()
        {
            SessionEndReason::Error
        } else {
            SessionEndReason::Closed
        }
    }
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        for (_, pump) in self.pumps.drain() {
            pump.abort();
        }
        if let Some(d) = self.reverse_dispatcher.take() {
            d.abort();
        }
        self.local_forward_pumps.abort_all();
        if let Some(task) = self.expiry_task.take() {
            task.abort();
        }
        if let Some(task) = self.deadline_task.take() {
            task.abort();
        }
        if let Some(task) = self.idle_task.take() {
            task.abort();
        }
        if let Some(task) = self.lease_task.take() {
            task.abort();
        }
        if let Some(rec) = self.recorder.take() {
            self.deps.finalize_tracker.spawn(rec.finalize());
        }
        // Release the concurrency lease on EVERY teardown path - including the
        // degraded ones where FinalizeRecording never fires. Drop is the one funnel every
        // path ends in, so this single send site is the exactly-once guard. Best-effort -
        // the CP-side lease expiry/reaper self-heals a lost signal.
        if self.lease_expected.load(Ordering::SeqCst) {
            self.deps.finalize_tracker.spawn(Box::pin(send_session_end(
                self.deps.cpauth.clone(),
                self.session_id.clone(),
                self.end_reason(),
            )));
        }
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.remember_user(user);
        // Request the signature so pins are only resolved on proven possession.
        Ok(Auth::Accept)
    }

    // russh calls this, not `auth_publickey`, for a plain public key whose signature
    // it has verified (the vendored russh patch: SESSIONLAYER-PATCHES.md §3). The
    // Gateway does not implement `auth_publickey`, so a path that skipped this hook
    // would meet the trait default, which rejects.
    #[tracing::instrument(name = "gateway.outer_leg.auth", parent = &self.session_span, skip_all)]
    async fn auth_publickey_with_sk_assertion(
        &mut self,
        user: &str,
        public_key: &PublicKey,
        sk_assertion: Option<SkAssertion>,
    ) -> Result<Auth, Self::Error> {
        self.remember_user(user);
        if self.attempt_cap_exceeded() {
            return Ok(self.hard_reject());
        }
        let break_glass_key = self.deps.config.break_glass.enabled
            && is_break_glass_algorithm(public_key.algorithm());
        if !security_key_presence_ok(public_key.algorithm(), sk_assertion) {
            self.note_sk_presence_missing(public_key.algorithm(), sk_assertion);
            if break_glass_key {
                self.report_refused_break_glass(public_key, sk_assertion)
                    .await;
            }
            return Ok(self.reject_and_degrade());
        }
        // Break-glass FIDO2: an sk-ecdsa or sk-ed25519 security key is the PRIMARY
        // break-glass path. The registered key is PUBLIC/listable, so its security rests
        // on what the signature proves. russh has verified it before this callback:
        // POSSESSION of the authenticator. Its FIDO flags, covered by that signature, must
        // also assert user PRESENCE (a touch, required of every security key above) and
        // user VERIFICATION (a PIN or biometric): without UV, a stolen authenticator alone
        // would open a break-glass session (FR-ACC-6, Q-8=a; the rule sshd applies for
        // `verify-required`). A signature without UV is refused here whatever the Control
        // Plane answers, and the key goes on to the pin path like any other. The Control
        // Plane is still asked, with the flags, so that it audits and alerts on a
        // registered key used without its PIN; it mints no token for one. The calls are
        // the ones a verified break-glass key costs, so neither their number nor their
        // latency tells the client whether the key is registered.
        let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
        // Resolved eagerly alongside the break-glass lookup below so BOTH outcomes cost the
        // same number of CP round-trips. Resolving the pin only after a break-glass miss
        // made a registered emergency key answer in one RPC and an unregistered one in two,
        // which let anyone holding a security key's private material learn by latency alone
        // whether it is provisioned for break-glass -- without tripping the alert path that
        // makes break-glass probing visible. The OTP path already keeps this uniform.
        let mut pin = None;
        // Without user verification a security key never opens a break-glass session. The
        // Control Plane is still told, with the flags, so that it audits and alerts on a
        // registered key used without its PIN, and any token it returns is ignored. Most
        // such keys are ordinary touch-only FIDO2 keys, not break-glass credentials, so the
        // Gateway logs this at info, not as a refused break-glass attempt.
        let break_glass_ineligible =
            break_glass_key && !break_glass_assertion_accepted(sk_assertion);
        // Decided from what this signature proved: see `auto_pin_candidate`.
        let pin_candidate = auto_pin_candidate(public_key.algorithm(), sk_assertion);
        if break_glass_ineligible {
            tracing::info!(
                source_ip = %self.source_ip,
                session_id = %self.session_id,
                algorithm = %public_key.algorithm().as_str(),
                sk_flags = sk_assertion.map(|a| a.flags),
                reason = "sk_user_verification_absent",
                "security key signed without user verification; not eligible for break-glass - trying the pin path"
            );
            let (bg, resolved_pin) = self
                .resolve_break_glass_and_pin(public_key, &fingerprint, sk_assertion)
                .await;
            self.ignore_refused_break_glass(bg);
            pin = Some(resolved_pin);
        } else if break_glass_key {
            self.conn.record_method("publickey-breakglass");
            let (bg, resolved_pin) = self
                .resolve_break_glass_and_pin(public_key, &fingerprint, sk_assertion)
                .await;
            pin = Some(resolved_pin);
            if let Some(auth) = self.apply_break_glass(bg) {
                return Ok(auth);
            }
        }
        self.conn.record_method("publickey-pin");
        let pin = match pin {
            Some(already) => already,
            None => {
                self.deps
                    .cpauth
                    .resolve_pin(&fingerprint, &self.source_ip())
                    .await
            }
        };
        match pin {
            Ok(id) if id.resolved => {
                self.set_authenticated(id, AuthMethod::Pin);
                Ok(Auth::Accept)
            }
            Ok(_) => {
                tracing::info!(source_ip = %self.source_ip, "offered key is not pinned; degrading");
                if pin_candidate {
                    self.pin_request_mut().note_proven_key(&fingerprint);
                }
                Ok(self.reject_and_degrade())
            }
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("publickey-pin");
                if pin_candidate {
                    self.pin_request_mut().note_proven_key(&fingerprint);
                }
                Ok(self.reject_and_degrade())
            }
            Err(e) => {
                tracing::warn!(error = %e, source_ip = %self.source_ip, "pin resolution failed; degrading");
                if pin_candidate {
                    self.pin_request_mut().note_proven_key(&fingerprint);
                }
                Ok(self.reject_and_degrade())
            }
        }
    }

    // As `auth_publickey_with_sk_assertion`, russh calls this, not
    // `auth_openssh_certificate`, once the signature has verified; the Gateway does
    // not implement the latter, whose trait default rejects.
    async fn auth_openssh_certificate_with_sk_assertion(
        &mut self,
        user: &str,
        certificate: &Certificate,
        sk_assertion: Option<SkAssertion>,
    ) -> Result<Auth, Self::Error> {
        self.remember_user(user);
        self.conn.record_method("publickey-cert");
        if self.attempt_cap_exceeded() {
            return Ok(self.hard_reject());
        }
        let certified = certificate.public_key().algorithm();
        if !security_key_presence_ok(certified.clone(), sk_assertion) {
            self.note_sk_presence_missing(certified, sk_assertion);
            return Ok(self.reject_and_degrade());
        }
        let blob = match certificate.to_bytes() {
            Ok(b) => b,
            Err(_) => return Ok(self.reject_and_degrade()),
        };
        match self
            .deps
            .cpauth
            .resolve_user_cert(blob, &self.source_ip())
            .await
        {
            Ok(id) if id.resolved => {
                self.set_authenticated(id, AuthMethod::UserCert);
                Ok(Auth::Accept)
            }
            Ok(_) => {
                tracing::info!(source_ip = %self.source_ip, "user certificate did not resolve; degrading");
                Ok(self.reject_and_degrade())
            }
            Err(e) if e.is_cp_down() => {
                self.note_cp_down("publickey-cert");
                Ok(self.reject_and_degrade())
            }
            Err(e) => {
                tracing::warn!(error = %e, source_ip = %self.source_ip, "user-cert resolution failed; degrading");
                Ok(self.reject_and_degrade())
            }
        }
    }

    // `skip_all`: the KI response (which may carry an OTP / device code) never
    // enters the span.
    #[tracing::instrument(name = "gateway.outer_leg.auth", parent = &self.session_span, skip_all)]
    async fn auth_keyboard_interactive(
        &mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        self.remember_user(user);
        Ok(self.ki_step(response).await)
    }

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        self.conn.key_exchanged.store(true, Ordering::SeqCst);
        Ok(None)
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        self.conn.mark_authenticated();
        tracing::info!(outcome = "auth_succeeded", session_id = %self.session_id, source_ip = %self.source_ip, "outer-leg authentication succeeded");
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Tier-0 per-connection channel cap (bounds pump tasks + node channels +
        // buffers; russh enforces none). Over the cap → reject (drop the reply).
        if !self.reserve_channel(channel.id()) {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "channel_cap", "per-connection channel cap exceeded; refusing channel open");
            return Ok(());
        }
        self.pending_channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col: u32,
        row: u32,
        pw: u32,
        ph: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty.insert(
            channel,
            PtyParams {
                term: term.to_string(),
                col,
                row,
                pix_w: pw,
                pix_h: ph,
                modes: modes.to_vec(),
            },
        );
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.start_channel(channel, ChannelKind::Shell, session)
            .await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.start_channel(channel, ChannelKind::Exec(data.to_vec()), session)
            .await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.start_channel(channel, ChannelKind::Subsystem(name.to_string()), session)
            .await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // A lock or strict-mode teardown flips the shared abort flag; stop forwarding client
        // bytes to the node AT ONCE - before the async disconnect lands - so no
        // keystroke/command reaches the node after a lock. Covers both the strict recorder
        // (torn) and the non-strict/disabled recorder (which shares only session_abort).
        if self
            .session_abort
            .as_ref()
            .is_some_and(|a| a.load(Ordering::SeqCst))
        {
            return Ok(());
        }
        if let Some(rec) = &self.recorder {
            if rec.should_abort() {
                return Ok(());
            }
            rec.tap(channel, TapDirection::Input, None, data);
            rec.ready().await;
        }
        if let Some(w) = self.writers.get(&channel) {
            // Only genuinely-FORWARDED client input counts as activity: bytes aimed at a
            // closed or refused channel must not reset the idle clock.
            self.activity
                .store(now_epoch_secs().max(0) as u64, Ordering::Relaxed);
            let _ = w.data(data).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(w) = self.writers.get(&channel) {
            let _ = w.eof().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(w) = self.writers.remove(&channel) {
            let _ = w.close().await;
        }
        if let Some(rec) = &self.recorder {
            rec.close_channel(channel);
        }
        if let Some(pump) = self.pumps.remove(&channel) {
            pump.abort();
        }
        self.pending_channels.remove(&channel);
        self.pty.remove(&channel);
        self.x11_reqs.remove(&channel);
        self.open_channels.remove(&channel);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col: u32,
        row: u32,
        pw: u32,
        ph: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(rec) = &self.recorder {
            rec.resize(channel, col as u16, row as u16);
        }
        if let Some(w) = self.writers.get(&channel) {
            self.activity
                .store(now_epoch_secs().max(0) as u64, Ordering::Relaxed);
            let _ = w.window_change(col, row, pw, ph).await;
        }
        Ok(())
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "agent_forward_refused", "agent forwarding refused (always)");
        Ok(false)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Nested ProxyJump: an already-terminated inner hop NEVER forwards,
        // regardless of any port-forward grant (structural one-hop-only invariant).
        if self.proxyjump_node.is_some() {
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "port_forward_refused", reason = "nested_proxyjump", "direct-tcpip from a terminated ProxyJump inner hop refused (one hop only)");
            return Ok(());
        }
        if let Some(pj) = self.deps.proxy_jump.clone() {
            if !self.reserve_channel(channel.id()) {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "channel_cap", "per-connection channel cap exceeded; refusing ProxyJump direct-tcpip");
                return Ok(());
            }
            // The hop is authorized before the channel is accepted, and so before any host
            // certificate is asked for: a refused hop never reaches the signer, and the
            // certificate can only name the registered node the hop was allowed to.
            let hop = match self.authorize_proxy_jump_hop(host_to_connect).await {
                Ok(hop) => hop,
                Err(_) => {
                    self.open_channels.remove(&channel.id());
                    return Ok(());
                }
            };
            reply.accept().await;
            let stream = channel.into_stream();
            let deps = self.deps.clone();
            let source_ip = self.source_ip;
            let login_grace = Duration::from_secs(self.deps.config.login_grace_secs);
            tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, node = %sanitize(&hop.node_name), outcome = "proxyjump_inner", "ProxyJump: terminating inner hop with a host-CA host cert (no TOFU)");
            tokio::spawn(async move {
                crate::ssh::proxyjump::serve_inner_hop(
                    deps,
                    pj,
                    source_ip,
                    hop,
                    stream,
                    login_grace,
                )
                .await;
            });
            return Ok(());
        }

        match self.admit(&[Capability::PortForwardLocal], session).await {
            Ok(_) => {}
            Err(o) => {
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = o.span_label(), reason = "local_forward", "local port-forward refused");
                return Ok(());
            }
        }
        let max = self.deps.config.inner.max_channels_per_connection;
        if !forward::reserve_tunnel_slot(&self.active_tunnels, max) {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "channel_cap", "per-connection tunnel cap exceeded; refusing local forward");
            return Ok(());
        }
        // Dial FROM THE NODE (via the inner leg): the node reaches the target, not
        // the Gateway's network namespace.
        let inner = self.inner.as_ref().expect("inner established by admit");
        let inner_chan = match inner
            .open_direct_tcpip(
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                self.active_tunnels.fetch_sub(1, Ordering::SeqCst);
                let m = metrics::node_unreachable(UnreachableReason::LocalForwardDialFailed);
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = m.outcome(), reason = m.reason(), "node refused/failed the local-forward dial");
                return Ok(());
            }
        };
        reply.accept().await;
        let counters = TunnelCounters::default();
        let outer_id = channel.id();
        let target = format!("{host_to_connect}:{port_to_connect}");
        let recorder = self.recorder.clone().expect("recorder begun by admit");
        recorder.open_channel(
            outer_id,
            RecChannelKind::Tunnel {
                direction: TunnelDirection::Local,
                target: sanitize(&target),
                counters: counters.clone(),
            },
        );
        tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, target = %sanitize(&target), capability = "port_forward_local", outcome = "forward_opened", "local port-forward bridged (node-dialled)");
        let abort = self
            .session_abort
            .clone()
            .expect("session registered by admit");
        let bridge = forward::tunnel_bridge_task(channel, inner_chan, counters, abort);
        let active = self.active_tunnels.clone();
        while self.local_forward_pumps.try_join_next().is_some() {}
        self.local_forward_pumps.spawn(async move {
            let _ = bridge.await;
            recorder.close_channel(outer_id);
            active.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        match self.admit(&[Capability::PortForwardRemote], session).await {
            Ok(_) => {}
            Err(_) => {
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "port_forward_refused", reason = "remote_forward", "remote port-forward refused: capability not granted");
                return Ok(false);
            }
        }
        if self.remote_forwards.len() >= self.deps.config.inner.max_channels_per_connection {
            tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "channel_cap", "per-connection listener cap exceeded; refusing remote forward");
            return Ok(false);
        }
        let requested = *port;
        let inner = self.inner.as_ref().expect("inner established by admit");
        match inner.remote_forward(address, requested).await {
            Ok(bound) => {
                if requested == 0 {
                    *port = bound;
                }
                self.remote_forwards.insert((address.to_string(), *port));
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, bind = %sanitize(address), port = *port, capability = "port_forward_remote", outcome = "forward_bound", "remote port-forward listener bound on the node");
                Ok(true)
            }
            Err(e) => {
                let m = metrics::node_unreachable(UnreachableReason::RemoteForwardBindFailed);
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, outcome = m.outcome(), reason = m.reason(), "node refused the remote-forward bind");
                Ok(false)
            }
        }
    }

    /// Unbind a remote-forward listener on the node (`cancel-tcpip-forward`). A
    /// de-escalation - always honored when the inner leg is up (no capability gate).
    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(false);
        };
        let outcome = inner.cancel_remote_forward(address, port).await;
        apply_cancel_forward_outcome(&mut self.remote_forwards, address, port, &outcome);
        match outcome {
            Ok(()) => {
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, bind = %sanitize(address), port, outcome = "forward_unbound", "remote port-forward listener unbound");
                Ok(true)
            }
            Err((timed_out, e)) => {
                tracing::warn!(source_ip = %self.source_ip, session_id = %self.session_id, error = %e, timed_out, "node rejected cancel-tcpip-forward");
                Ok(false)
            }
        }
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_connection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.decide_capability(&[Capability::X11]).await {
            Ok(_) => {
                // Too late to relay: the inner session channel already started (OpenSSH
                // always sends x11-req pre-shell). A non-conforming client gets an honest
                // channel_failure, not a false ack that never forwards anything.
                if self.writers.contains_key(&channel) {
                    tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "x11_late", "x11-req after session start refused (cannot be relayed)");
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                // Cookie is a secret - stored to replay, NEVER logged.
                self.x11_reqs.insert(
                    channel,
                    X11Params {
                        single_connection,
                        auth_protocol: x11_auth_protocol.to_string(),
                        auth_cookie: x11_auth_cookie.to_string(),
                        screen_number: x11_screen_number,
                    },
                );
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, capability = "x11", outcome = "x11_requested", "x11 forwarding granted; relaying request to the node");
                session.channel_success(channel)?;
            }
            Err(_) => {
                tracing::info!(source_ip = %self.source_ip, session_id = %self.session_id, outcome = "policy_denied", reason = "x11", "x11 forwarding refused: capability not granted");
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }
}

/// The SSH capabilities that admit a channel kind - allowed if ANY is granted.
/// Legacy `scp` is `exec` of the `scp` binary with attacker-controlled argv (`scp -S <prog>`,
/// shell metacharacters), so it can never be a safe standalone capability: it requires EXEC.
/// Modern scp runs over the SFTP subsystem. An unknown subsystem has NO acceptable
/// capability → always refused (fail closed).
fn required_capabilities(kind: &ChannelKind) -> &'static [Capability] {
    match kind {
        ChannelKind::Shell => &[Capability::Shell],
        ChannelKind::Exec(_) => &[Capability::Exec],
        ChannelKind::Subsystem(name) if name == "sftp" => &[Capability::Sftp, Capability::Scp],
        ChannelKind::Subsystem(_) => &[],
    }
}

fn capability_granted(accepts: &[Capability], authz: &Authorized) -> bool {
    accepts
        .iter()
        .any(|c| *c != Capability::Unspecified && authz.capabilities.contains(&(*c as i32)))
}

/// Classify a bridged channel for the recorder: a shell / exec is ALWAYS a
/// terminal (asciicast v2) - a legacy scp-over-exec additionally runs the SCP decoder, but
/// NEVER instead of asciicast, so the exec command string can never suppress content
/// capture. Only the sftp SUBSYSTEM is decode-only.
fn classify_rec_kind(kind: &ChannelKind, cols: u16, rows: u16) -> RecChannelKind {
    match kind {
        ChannelKind::Shell => RecChannelKind::Terminal {
            command: None,
            scp: None,
            cols,
            rows,
        },
        ChannelKind::Exec(cmd) => RecChannelKind::Terminal {
            command: Some(cmd.clone()),
            scp: crate::ssh::recorder::scp::parse_scp_command(cmd)
                .map(|(upload, target)| crate::ssh::bridge::ScpMode { upload, target }),
            cols,
            rows,
        },
        ChannelKind::Subsystem(name) if name == "sftp" => RecChannelKind::Sftp,
        ChannelKind::Subsystem(_) => RecChannelKind::Terminal {
            command: None,
            scp: None,
            cols,
            rows,
        },
    }
}

fn is_security_key_algorithm(alg: &Algorithm) -> bool {
    matches!(alg, Algorithm::SkEcdsaSha2NistP256 | Algorithm::SkEd25519)
}

fn is_break_glass_algorithm(alg: Algorithm) -> bool {
    is_security_key_algorithm(&alg)
}

/// sshd's default for every security key, plain or certified, on every path: the
/// signature must assert user presence (a touch). Without it, malware on the user's
/// machine could use an authenticator left plugged in. A security key with no
/// assertion at all (`None`, which the patched russh never produces for one) never
/// qualifies. Other keys carry no FIDO flags and are not affected.
fn security_key_presence_ok(alg: Algorithm, sk_assertion: Option<SkAssertion>) -> bool {
    !is_security_key_algorithm(&alg) || sk_assertion.is_some_and(|a| a.user_present())
}

/// Whether a key whose signature russh verified, and which resolved no pin, may be offered
/// for auto-pin after an OTP or device-flow login on the same connection (FR-AUTH-10).
///
/// A plain key qualifies: its signature proves possession. A security key qualifies only if
/// its signature asserted user presence (a touch, `security_key_presence_ok`); without that,
/// the "proof" is a stolen authenticator answering on its own. The hook already refuses such
/// a signature before this is asked; the check stays here so a pin never depends on that
/// ordering.
///
/// User verification is not required: a touch-only key, the usual FIDO2 setup, qualifies
/// like any other key the user proved they hold. Whether a key is a registered break-glass
/// credential is not in its flags, and the Control Plane's break-glass answer never
/// discloses it, so the Gateway cannot tell and does not try. The Control Plane refuses to
/// pin any fingerprint registered as a break-glass credential: pinned, a key that needs
/// user verification for break-glass would get in with a touch alone.
fn auto_pin_candidate(algorithm: Algorithm, sk_assertion: Option<SkAssertion>) -> bool {
    security_key_presence_ok(algorithm, sk_assertion)
}

/// FR-ACC-6 as decided by Q-8=a: a break-glass signature must assert both user
/// presence and user verification. `None` (not a security-key signature over the
/// key) never qualifies.
fn break_glass_assertion_accepted(sk_assertion: Option<SkAssertion>) -> bool {
    sk_assertion.is_some_and(|a| a.user_present() && a.user_verified())
}

fn break_glass_resolved(res: &crate::pb::BreakglassResolution) -> bool {
    res.identity.as_ref().is_some_and(|i| i.resolved) && !res.breakglass_token.is_empty()
}

/// The granted capabilities from the decision context; default shell+exec when
/// the context declares none. This returns whatever the context grants -
/// agent forwarding is refused unconditionally in `agent_request`, not filtered
/// out here.
fn granted_capabilities(context: Option<&DecisionContext>) -> Vec<i32> {
    match context {
        Some(ctx) if !ctx.capabilities.is_empty() => ctx.capabilities.clone(),
        _ => vec![Capability::Shell as i32, Capability::Exec as i32],
    }
}

/// The Linux login the inner leg runs as: the one the CP SIGNED, never the one the
/// client asked for. The two agree only because the CP echoes the request back into
/// the context, which is the CP's property and not this component's - so a context
/// naming a different login is a mis-bound decision and fails closed here rather than
/// silently authenticating to the node as somebody else.
fn inner_leg_principal(context: &DecisionContext, requested: &str) -> Result<String, SshOutcome> {
    if context.principal != requested {
        return Err(SshOutcome::PolicyDenied);
    }
    Ok(context.principal.clone())
}

fn credential_scope_permits(principals: &[String], login: &str) -> bool {
    principals.is_empty() || principals.iter().any(|p| p == login)
}

fn host_trust_from(hv: Option<crate::pb::HostVerification>) -> HostTrust {
    match hv {
        Some(h) => HostTrust {
            host_ca_keys: h.host_ca_keys,
            expected_principals: h.expected_host_principals,
            host_certificates: h.host_certificates,
            pinned_host_keys: h.pinned_host_keys,
        },
        None => HostTrust::default(),
    }
}

fn partial_message(msg: &'static str) -> Auth {
    Auth::Partial {
        name: Cow::Borrowed(""),
        instructions: Cow::Borrowed(msg),
        prompts: Cow::Owned(Vec::new()),
    }
}

fn timed_out_partial() -> Auth {
    partial_message(DEVICE_FLOW_TIMEOUT)
}

fn first_response(response: Option<Response<'_>>) -> Option<Zeroizing<String>> {
    let bytes = response?.next()?;
    std::str::from_utf8(&bytes)
        .ok()
        .map(|s| Zeroizing::new(s.to_string()))
}

fn is_unsafe_display(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{200B}'..='\u{200F}' // zero-width space/joiners + LRM/RLM
            | '\u{202A}'..='\u{202E}' // bidi embeddings/overrides (RLO/LRO/…)
            | '\u{2060}'..='\u{2064}' // word joiner + invisible math operators
            | '\u{2066}'..='\u{206F}' // bidi isolates + deprecated format chars
            | '\u{FEFF}'              // BOM / zero-width no-break space
            | '\u{061C}'              // Arabic letter mark
            | '\u{180E}'              // Mongolian vowel separator
        )
}

pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !is_unsafe_display(*c))
        .take(256)
        .collect()
}

fn access_model_label(access_model: i32) -> &'static str {
    match AccessModel::try_from(access_model) {
        Ok(AccessModel::Jit) => "jit",
        Ok(AccessModel::Breakglass) => "break_glass",
        _ => "standing",
    }
}

/// A random session id for this connect: a canonical RFC 4122 v4 UUID string. The CP
/// `parseUuid`s it - an un-dashed hex blob is rejected and denies the connect (fail-closed
/// `missing_input`). Kept dependency-free over the existing CSPRNG.
fn new_session_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the OS CSPRNG is available");
    b[6] = (b[6] & 0x0F) | 0x40; // version 4
    b[8] = (b[8] & 0x3F) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub(crate) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Whether a grant with a fixed expiry is expired against the local clock, CONSERVATIVELY -
/// early, never late. With a non-negative `skew_secs` the grant is
/// treated as expired that many seconds BEFORE `grant_expiry`, so a fast local clock never
/// serves a new privileged channel past the real expiry. `grant_expiry == 0` means "no fixed
/// expiry" and is handled by the caller, never expired here.
pub(crate) fn grant_is_expired(now_epoch: i64, grant_expiry: i64, skew_secs: i64) -> bool {
    grant_expiry != 0 && now_epoch.saturating_add(skew_secs) >= grant_expiry
}

/// The idle bound a session gets. The context's per-identity value tightens the static bound
/// and never loosens it; a static bound of 0 sets no Gateway-side bound and defers to the
/// context's value; 0 from both means no idle bound.
fn effective_idle_secs(static_secs: u64, context_secs: i64) -> u64 {
    match (static_secs, u64::try_from(context_secs).unwrap_or(0)) {
        (0, context) => context,
        (static_secs, 0) => static_secs,
        (static_secs, context) => static_secs.min(context),
    }
}

/// The session deadline after a newly verified context: the earliest non-zero deadline seen.
/// 0 (or a negative value) from a context carries no deadline and leaves the current one.
fn earliest_deadline(current: i64, from_context: i64) -> i64 {
    match (current, from_context) {
        (_, d) if d <= 0 => current,
        (0, d) => d,
        (c, d) => c.min(d),
    }
}

/// Apply a `cancel-tcpip-forward` round-trip to the per-connection listener-count
/// bookkeeping. An explicit node ack releases the slot (existing behavior). A
/// TIMEOUT also releases it: RFC 4254 gives no way to retract the request
/// once sent, so a stalling node must not be able to pin this slot for the rest of
/// the connection no matter how many times the operator asks. An explicit
/// rejection is left alone - unlike a stalling node, this one is demonstrably
/// still there and answering. This bounds only the per-connection listener
/// *count*; the actual forwarded traffic remains independently gated by
/// `allow_remote`/the lock set in the `ReverseDispatcher`, so releasing early on a
/// timeout is availability-only.
fn apply_cancel_forward_outcome(
    remote_forwards: &mut std::collections::HashSet<(String, u32)>,
    address: &str,
    port: u32,
    outcome: &Result<(), (bool, InnerLegError)>,
) {
    let release = match outcome {
        Ok(()) => true,
        Err((timed_out, _)) => *timed_out,
    };
    if release {
        remote_forwards.remove(&(address.to_string(), port));
    }
}

pub(crate) const IDLE_BACKSTOP_SLACK_SECS: u64 = 5;

struct ActivityTap {
    tap: Arc<dyn RecorderTap>,
    activity: Arc<AtomicU64>,
}

impl RecorderTap for ActivityTap {
    fn tap(&self, channel: ChannelId, direction: TapDirection, ext: Option<u32>, data: &[u8]) {
        self.activity
            .store(now_epoch_secs().max(0) as u64, Ordering::Relaxed);
        self.tap.tap(channel, direction, ext, data);
    }

    fn resize(&self, channel: ChannelId, cols: u16, rows: u16) {
        self.tap.resize(channel, cols, rows);
    }

    fn should_abort(&self) -> bool {
        self.tap.should_abort()
    }

    fn ready(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        self.tap.ready()
    }
}

const LEASE_EXTEND_LEAD_SECS: i64 = 60;
const LEASE_RETRY_SECS: i64 = 5;
const LEASE_MIN_TICK_SECS: i64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseRefusal {
    RetryTransient,
    StopQuiet,
    StopLoud,
}

fn classify_lease_failure(e: &CpError) -> LeaseRefusal {
    match e.code() {
        Some(tonic::Code::Unimplemented) => LeaseRefusal::StopQuiet,
        Some(tonic::Code::NotFound) | Some(tonic::Code::FailedPrecondition) => {
            LeaseRefusal::StopLoud
        }
        _ => LeaseRefusal::RetryTransient,
    }
}

/// Keep a live session's CP concurrency lease stamped (exact accounting): the first
/// extension fires a lead ahead of `grant_expiry`, then re-extends at half the returned
/// window. Accounting, never authorization: only a definitive "the lease is gone" verdict
/// stops the keeper - quietly for an N-1 CP, LOUDLY for a lost live lease. The session itself
/// is never touched.
async fn keep_lease_stamped(cpauth: Arc<CpAuthClient>, session_id: String, grant_expiry: i64) {
    let mut next_at = if grant_expiry > 0 {
        grant_expiry - LEASE_EXTEND_LEAD_SECS
    } else {
        now_epoch_secs() + LEASE_EXTEND_LEAD_SECS
    };
    loop {
        let wait = next_at - now_epoch_secs();
        if wait > 0 {
            tokio::time::sleep(Duration::from_secs(wait as u64)).await;
        }
        match cpauth.extend_session_lease(&session_id).await {
            Ok(resp) => {
                let now = now_epoch_secs();
                let half_window = (resp.expires_at_epoch_seconds - now) / 2;
                next_at = now + half_window.max(LEASE_MIN_TICK_SECS);
            }
            Err(e) => match classify_lease_failure(&e) {
                LeaseRefusal::RetryTransient => {
                    tracing::debug!(session_id = %session_id, error = %e, "lease extension failed transiently; retrying");
                    next_at = now_epoch_secs() + LEASE_RETRY_SECS;
                }
                LeaseRefusal::StopQuiet => {
                    tracing::debug!(session_id = %session_id, "CP predates ExtendSessionLease (N-1); stopping the keeper");
                    return;
                }
                LeaseRefusal::StopLoud => {
                    tracing::warn!(session_id = %session_id, code = ?e.code(), "live session's lease refused extension - the CP no longer holds it (reaped/released); the concurrency count under-reports until this session ends");
                    return;
                }
            },
        }
    }
}

const SESSION_END_RETRY_DELAY: Duration = Duration::from_secs(2);

async fn send_session_end(cpauth: Arc<CpAuthClient>, session_id: String, reason: SessionEndReason) {
    for attempt in 0..2u8 {
        match cpauth.notify_session_end(&session_id, reason).await {
            Ok(resp) => {
                tracing::debug!(session_id = %session_id, reason = ?reason, released = resp.released, "session-end signal delivered");
                return;
            }
            Err(e) if e.code() == Some(tonic::Code::Unimplemented) => {
                tracing::debug!(session_id = %session_id, "CP predates NotifySessionEnd (N-1); relying on lease expiry");
                return;
            }
            Err(e) if attempt == 0 && e.is_cp_down() => {
                tracing::debug!(session_id = %session_id, error = %e, "session-end signal failed; retrying once");
                tokio::time::sleep(SESSION_END_RETRY_DELAY).await;
            }
            Err(e) => {
                tracing::warn!(session_id = %session_id, error = %e, "session-end signal undelivered; the CP lease reaper will self-heal");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_expire_conservatively_early_never_late() {
        let skew = 30;
        let ge = 1_000_000;

        assert!(
            !grant_is_expired(ge - skew - 1, ge, skew),
            "still valid just before the skewed cutoff"
        );
        assert!(
            grant_is_expired(ge - skew, ge, skew),
            "expired `skew` seconds early (conservative)"
        );

        for now in [ge, ge + 1, ge + 10_000] {
            assert!(
                grant_is_expired(now, ge, 0),
                "expired at/after grant_expiry with zero skew"
            );
            assert!(
                grant_is_expired(now, ge, skew),
                "still expired at/after grant_expiry with skew"
            );
        }

        for now in [ge - 100, ge - 31, ge - 30, ge - 1, ge, ge + 1] {
            if grant_is_expired(now, ge, 0) {
                assert!(
                    grant_is_expired(now, ge, skew),
                    "positive skew must not un-expire what a zero-skew clock already expired"
                );
            }
        }

        assert!(!grant_is_expired(i64::MAX / 2, 0, skew));
        assert!(grant_is_expired(i64::MAX, ge, skew));
    }

    #[test]
    fn idle_bound_is_tighten_only() {
        assert_eq!(effective_idle_secs(900, 300), 300, "context tightens");
        assert_eq!(effective_idle_secs(900, 1), 1, "smallest positive tightens");
        assert_eq!(effective_idle_secs(900, 900), 900, "equal keeps static");
        assert_eq!(
            effective_idle_secs(900, 4000),
            900,
            "a larger context value must be clamped to the static bound (never loosen)"
        );
        assert_eq!(
            effective_idle_secs(900, 0),
            900,
            "0 = no per-identity policy"
        );
        assert_eq!(effective_idle_secs(900, -5), 900, "negative → static");
        assert_eq!(
            effective_idle_secs(900, i64::MAX),
            900,
            "overflow-shaped context value still clamps to static"
        );
        assert_eq!(
            effective_idle_secs(0, 300),
            300,
            "a zero static bound sets no Gateway bound and defers to the context"
        );
        assert_eq!(effective_idle_secs(0, 0), 0, "no bound from either side");
        assert_eq!(
            effective_idle_secs(0, -5),
            0,
            "negative context, no static bound"
        );
    }

    #[test]
    fn a_pin_request_needs_both_a_proven_key_and_a_token() {
        let mut only_key = PinRequest::default();
        only_key.note_proven_key("SHA256:aaa");
        assert_eq!(
            only_key.take(),
            None,
            "a proven key without an OTP or device-flow token asks for nothing"
        );

        let mut only_token = PinRequest::default();
        only_token.set_token("pin-1".to_string());
        assert_eq!(
            only_token.take(),
            None,
            "a token without a proven key asks for nothing"
        );

        let mut empty_token = PinRequest::default();
        empty_token.note_proven_key("SHA256:aaa");
        empty_token.set_token(String::new());
        assert_eq!(empty_token.take(), None, "an empty token is no token");
    }

    #[test]
    fn a_pin_request_keeps_the_first_proven_key_and_is_taken_once() {
        let mut req = PinRequest::default();
        req.note_proven_key("SHA256:first");
        req.note_proven_key("SHA256:second");
        req.set_token("pin-1".to_string());
        assert_eq!(
            req.take(),
            Some(("SHA256:first".to_string(), "pin-1".to_string())),
            "the first key the client proved is the one it tries first on reconnect"
        );
        assert_eq!(req.take(), None, "a re-authorization never sends it again");
    }

    #[test]
    fn the_session_deadline_only_ever_moves_earlier() {
        assert_eq!(earliest_deadline(0, 0), 0, "no deadline yet");
        assert_eq!(earliest_deadline(0, 1_000), 1_000, "the first deadline");
        assert_eq!(
            earliest_deadline(1_000, 2_000),
            1_000,
            "a later context cannot push the end back"
        );
        assert_eq!(
            earliest_deadline(1_000, 500),
            500,
            "it can bring it forward"
        );
        assert_eq!(
            earliest_deadline(1_000, 0),
            1_000,
            "a context without a deadline leaves the current one"
        );
        assert_eq!(
            earliest_deadline(1_000, -1),
            1_000,
            "nor does a negative one"
        );
    }

    #[test]
    fn lease_failure_taxonomy_retries_blips_and_is_loud_only_for_a_lost_lease() {
        use crate::cpauth::CpError;
        for retry in [
            CpError::Timeout(Duration::from_secs(1)),
            CpError::CircuitOpen,
            CpError::Rpc(tonic::Status::unavailable("x")),
            CpError::Rpc(tonic::Status::internal("x")),
            CpError::Rpc(tonic::Status::aborted("serialize conflict")),
            CpError::Rpc(tonic::Status::cancelled("x")),
            CpError::Rpc(tonic::Status::resource_exhausted("x")),
            CpError::Rpc(tonic::Status::deadline_exceeded("x")),
            CpError::Rpc(tonic::Status::unknown("x")),
            CpError::Rpc(tonic::Status::permission_denied("x")),
            CpError::Rpc(tonic::Status::invalid_argument("x")),
        ] {
            assert_eq!(
                classify_lease_failure(&retry),
                LeaseRefusal::RetryTransient,
                "{retry:?} must reschedule, never stop the keeper"
            );
        }
        assert_eq!(
            classify_lease_failure(&CpError::Rpc(tonic::Status::unimplemented("x"))),
            LeaseRefusal::StopQuiet,
            "an N-1 CP without the RPC is benign"
        );
        for gone in [
            tonic::Status::failed_precondition("released"),
            tonic::Status::not_found("no lease"),
        ] {
            assert_eq!(
                classify_lease_failure(&CpError::Rpc(gone.clone())),
                LeaseRefusal::StopLoud,
                "a lost live lease must stop LOUDLY: {gone:?}"
            );
        }
    }

    #[test]
    fn session_id_is_a_canonical_uuid() {
        let id = new_session_id();
        let groups: Vec<&str> = id.split('-').collect();
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(id
            .chars()
            .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(groups[2].as_bytes()[0], b'4');
        assert!(matches!(groups[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'));
        assert_ne!(new_session_id(), new_session_id());
    }

    #[test]
    fn sanitize_strips_control_and_bounds_length() {
        let cleaned = sanitize("ab\nc\u{1b}[2Jd");
        assert!(!cleaned.contains('\n') && !cleaned.contains('\u{1b}'));
        assert_eq!(cleaned, "abc[2Jd");
        assert_eq!(sanitize(&"x".repeat(500)).len(), 256);
    }

    #[test]
    fn sanitize_strips_bidi_and_format_chars() {
        let cleaned = sanitize("admin\u{202E}txt\u{200D}\u{FEFF}");
        assert_eq!(cleaned, "admintxt");
        assert!(!cleaned.contains('\u{202E}'));
    }

    #[test]
    fn cancel_forward_bookkeeping_releases_on_timeout_not_on_rejection() {
        let mut set: std::collections::HashSet<(String, u32)> = std::collections::HashSet::new();
        set.insert(("0.0.0.0".to_string(), 9000));
        set.insert(("0.0.0.0".to_string(), 9001));
        set.insert(("0.0.0.0".to_string(), 9002));

        apply_cancel_forward_outcome(
            &mut set,
            "0.0.0.0",
            9000,
            &Err((true, InnerLegError::ChannelOpen("x".into()))),
        );
        assert!(
            !set.contains(&("0.0.0.0".to_string(), 9000)),
            "a stalling node (timeout) releases the slot"
        );

        apply_cancel_forward_outcome(
            &mut set,
            "0.0.0.0",
            9001,
            &Err((false, InnerLegError::ChannelOpen("x".into()))),
        );
        assert!(
            set.contains(&("0.0.0.0".to_string(), 9001)),
            "an explicit rejection is left alone"
        );

        apply_cancel_forward_outcome(&mut set, "0.0.0.0", 9002, &Ok(()));
        assert!(
            !set.contains(&("0.0.0.0".to_string(), 9002)),
            "a real ack releases the slot (unchanged existing behavior)"
        );
    }

    #[test]
    fn inner_leg_principal_comes_from_the_signed_context_and_a_mismatch_fails_closed() {
        let ctx = DecisionContext {
            principal: "deploy".into(),
            ..DecisionContext::default()
        };
        assert_eq!(inner_leg_principal(&ctx, "deploy").unwrap(), "deploy");

        for requested in ["root", "", "Deploy", "deploy "] {
            assert!(
                matches!(
                    inner_leg_principal(&ctx, requested),
                    Err(SshOutcome::PolicyDenied)
                ),
                "requested {requested:?} against a context principal of \"deploy\" must fail closed"
            );
        }
        assert!(matches!(
            inner_leg_principal(&DecisionContext::default(), "root"),
            Err(SshOutcome::PolicyDenied)
        ));
    }

    #[test]
    fn the_credential_scope_reducer_only_ever_denies() {
        let scoped = vec!["deploy".to_string(), "ops".to_string()];
        assert!(credential_scope_permits(&scoped, "deploy"));
        assert!(credential_scope_permits(&scoped, "ops"));
        for outside in ["root", "", "Deploy", "deploy "] {
            assert!(
                !credential_scope_permits(&scoped, outside),
                "{outside:?} is outside the credential's scope"
            );
        }
        for login in ["root", "deploy", ""] {
            assert!(credential_scope_permits(&[], login));
        }
    }

    #[test]
    fn only_security_keys_route_to_break_glass() {
        assert!(is_break_glass_algorithm(Algorithm::SkEcdsaSha2NistP256));
        assert!(is_break_glass_algorithm(Algorithm::SkEd25519));
        assert!(!is_break_glass_algorithm(Algorithm::Ed25519));
        assert!(!is_break_glass_algorithm(Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256
        }));
    }

    #[test]
    fn every_security_key_requires_user_presence() {
        let with = |flags| Some(SkAssertion { flags, counter: 1 });
        for sk in [Algorithm::SkEcdsaSha2NistP256, Algorithm::SkEd25519] {
            assert!(security_key_presence_ok(sk.clone(), with(0x01)));
            assert!(security_key_presence_ok(sk.clone(), with(0x05)));
            assert!(
                !security_key_presence_ok(sk.clone(), with(0x00)),
                "no touch"
            );
            assert!(
                !security_key_presence_ok(sk.clone(), with(0x04)),
                "PIN without touch"
            );
            assert!(
                !security_key_presence_ok(sk, None),
                "a security key with no assertion"
            );
        }
        // Plain keys carry no FIDO flags; the rule does not apply to them.
        assert!(security_key_presence_ok(Algorithm::Ed25519, None));
    }

    #[test]
    fn only_keys_whose_signature_asserted_user_presence_are_auto_pin_candidates() {
        let sk = |flags| Some(SkAssertion { flags, counter: 1 });
        assert!(
            auto_pin_candidate(Algorithm::Ed25519, None),
            "a plain key's verified signature proves possession"
        );
        assert!(
            auto_pin_candidate(Algorithm::SkEd25519, sk(0x01)),
            "a touch-only security key, the usual FIDO2 setup"
        );
        assert!(
            auto_pin_candidate(Algorithm::SkEcdsaSha2NistP256, sk(0x05)),
            "a security key with a touch and a PIN"
        );
        assert!(
            !auto_pin_candidate(Algorithm::SkEd25519, sk(0x04)),
            "no touch: the authenticator answered on its own"
        );
        assert!(
            !auto_pin_candidate(Algorithm::SkEcdsaSha2NistP256, sk(0x00)),
            "no flags at all"
        );
        assert!(
            !auto_pin_candidate(Algorithm::SkEd25519, None),
            "a security key without an assertion"
        );
    }

    #[test]
    fn break_glass_requires_user_presence_and_user_verification() {
        let with = |flags| Some(SkAssertion { flags, counter: 1 });
        assert!(break_glass_assertion_accepted(with(0x05)));
        // Other authenticator-data bits (AT 0x40, ED 0x80) neither help nor hurt.
        assert!(break_glass_assertion_accepted(with(0xC5)));
        assert!(
            !break_glass_assertion_accepted(with(0x01)),
            "touch without PIN"
        );
        assert!(
            !break_glass_assertion_accepted(with(0x04)),
            "PIN without touch"
        );
        assert!(!break_glass_assertion_accepted(with(0x00)));
        assert!(
            !break_glass_assertion_accepted(with(0xFA)),
            "every other bit set"
        );
        assert!(
            !break_glass_assertion_accepted(None),
            "not a security-key signature"
        );
    }

    #[test]
    fn break_glass_resolution_requires_identity_and_token() {
        let resolved_id = ResolvedIdentity {
            resolved: true,
            identity: "bg-admin".into(),
            principals: vec!["root".into()],
            groups: Vec::new(),
        };
        let ok = crate::pb::BreakglassResolution {
            identity: Some(resolved_id.clone()),
            breakglass_token: "tok".into(),
        };
        assert!(break_glass_resolved(&ok));
        assert!(!break_glass_resolved(&crate::pb::BreakglassResolution {
            identity: Some(resolved_id),
            breakglass_token: String::new(),
        }));
        assert!(!break_glass_resolved(&crate::pb::BreakglassResolution {
            identity: Some(ResolvedIdentity::default()),
            breakglass_token: "tok".into(),
        }));
        assert!(!break_glass_resolved(&crate::pb::BreakglassResolution {
            identity: None,
            breakglass_token: "tok".into(),
        }));
    }

    fn authorized_with(capabilities: &[i32]) -> Authorized {
        Authorized {
            node: NodeTarget {
                node_id: "n".into(),
                principal: "p".into(),
            },
            dial: NodeDial::default(),
            trust: HostTrust::default(),
            grant: SessionGrant {
                session_token: String::new(),
                context: None,
            },
            capabilities: capabilities.to_vec(),
            recording_token: String::new(),
            context: DecisionContext::default(),
            verified_at: Instant::now(),
            bindings: LockBindings::for_agent("test", "test"),
        }
    }

    #[test]
    fn capability_gate_never_admits_scp_exec_or_unknown_subsystem() {
        let scp_only = authorized_with(&[Capability::Scp as i32, Capability::Sftp as i32]);
        let admits = |kind: &ChannelKind, authz: &Authorized| {
            capability_granted(required_capabilities(kind), authz)
        };

        for cmd in [
            "scp -S /bin/sh a b",
            "scp x y; id",
            "/usr/bin/scp -o ProxyCommand=id a b",
        ] {
            let kind = ChannelKind::Exec(cmd.as_bytes().to_vec());
            assert_eq!(required_capabilities(&kind), &[Capability::Exec]);
            assert!(
                !admits(&kind, &scp_only),
                "scp-only must not admit exec {cmd:?}"
            );
        }
        assert!(admits(
            &ChannelKind::Exec(b"id".to_vec()),
            &authorized_with(&[Capability::Exec as i32])
        ));

        let sftp = ChannelKind::Subsystem("sftp".into());
        assert!(admits(&sftp, &scp_only));
        assert!(admits(&sftp, &authorized_with(&[Capability::Sftp as i32])));
        assert!(!admits(&sftp, &authorized_with(&[Capability::Exec as i32])));

        let unknown = ChannelKind::Subsystem("netconf".into());
        assert!(required_capabilities(&unknown).is_empty());
        assert!(!admits(
            &unknown,
            &authorized_with(&[Capability::Unspecified as i32])
        ));
        assert!(!admits(
            &unknown,
            &authorized_with(&[Capability::Sftp as i32])
        ));
    }
}
