pub mod asciicast;
mod audit_list;
pub mod chain;
pub mod hedge;
pub mod hpke;
pub mod reader;
pub mod scp;
pub mod sftp;
pub mod slrec2;
pub mod spool;
pub mod upload;
pub mod writer;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::server::Handle;
use russh::ChannelId;
use zeroize::Zeroizing;

use crate::config::RecorderConfig;
use crate::cpauth::CpAuthClient;
use crate::pb::{
    BeginRecordingRequest, FileTransferAudit, FinalizeRecordingRequest, FinalizeRecordingResponse,
    KeySealAlgorithm, RecordingContext, RecordingStatus, TunnelAudit,
};
use crate::ssh::bridge::{
    RecChannelKind, RecorderError, RecorderFactory, RecorderTap, RecordingParams, SessionRecorder,
    TapDirection, TunnelCounters, TunnelDirection,
};
use crate::ssh::outcome::RECORDING_UNAVAILABLE;

use asciicast::{EventCode, Utf8Chunker};
use audit_list::BoundedAuditList;
use scp::ScpDecoder;
use sftp::SftpDecoder;
use slrec2::{HedgeSecret, STATUS_COMPLETE};
use spool::{AdmitRefusal, Reservation, SpoolCaps, SpoolPool, SpoolSink, SpoolWriters};
use upload::HttpUploader;
use writer::{Finished, GrantRefusal, Randomness, StopCause, Writer};

/// The writer every recording uses: the spool sink, and capacity from the spool pool.
type RecordingWriter = Writer<SpoolSink, Reservation>;

#[derive(Clone, Default)]
pub struct FinalizeTracker {
    inner: Arc<FinalizeInner>,
}

#[derive(Default)]
struct FinalizeInner {
    count: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl FinalizeTracker {
    pub fn spawn(&self, fut: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.inner.count.fetch_add(1, Ordering::SeqCst);
        let inner = self.inner.clone();
        tokio::spawn(async move {
            fut.await;
            if inner.count.fetch_sub(1, Ordering::SeqCst) == 1 {
                inner.notify.notify_waiters();
            }
        });
    }

    pub async fn drain(&self, grace: Duration) {
        let deadline = tokio::time::sleep(grace);
        tokio::pin!(deadline);
        loop {
            // Register the waiter BEFORE checking the count (no lost wakeup).
            let notified = self.inner.notify.notified();
            if self.inner.count.load(Ordering::SeqCst) == 0 {
                return;
            }
            tokio::select! {
                _ = &mut deadline => return,
                _ = notified => {}
            }
        }
    }
}

enum ChannelRec {
    Terminal {
        out: Utf8Chunker,
        inp: Utf8Chunker,
        scp: Option<ScpDecoder>,
    },
    Sftp(SftpDecoder),
    Tunnel {
        direction: TunnelDirection,
        target: String,
        counters: TunnelCounters,
        opened_at: Instant,
    },
}

struct Capture<K: Eq + std::hash::Hash + Copy> {
    started: Instant,
    started_unix: u64,
    header_written: bool,
    recording_id: String,
    session_id: String,
    writer: Option<RecordingWriter>,
    channels: HashMap<K, ChannelRec>,
    sftp_audit: BoundedAuditList<FileTransferAudit>,
    tunnel_audit: BoundedAuditList<TunnelAudit>,
    /// The writer's stop, once the recorder has acted on it.
    stop_reported: bool,
    finalized: bool,
}

struct PreparedObject {
    writer: Option<RecordingWriter>,
    audits: Vec<FileTransferAudit>,
    audits_omitted: u64,
    tunnel_audits: Vec<TunnelAudit>,
    tunnel_audits_omitted: u64,
}

impl<K: Eq + std::hash::Hash + Copy> Capture<K> {
    fn new(writer: RecordingWriter, recording_id: &str, session_id: &str) -> Self {
        let started_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            started: Instant::now(),
            started_unix,
            header_written: false,
            recording_id: recording_id.to_owned(),
            session_id: session_id.to_owned(),
            writer: Some(writer),
            channels: HashMap::new(),
            sftp_audit: BoundedAuditList::sftp(),
            tunnel_audit: BoundedAuditList::tunnel(),
            stop_reported: false,
            finalized: false,
        }
    }

    fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// The writer stopped since the last call: why. Reported once.
    fn take_new_stop(&mut self) -> Option<StopCause> {
        if self.stop_reported {
            return None;
        }
        let cause = self.writer.as_ref()?.stop_cause()?;
        self.stop_reported = true;
        Some(cause)
    }

    fn stopped(&self) -> bool {
        self.writer.as_ref().is_none_or(|w| w.is_stopped())
    }

    fn ensure_header(&mut self, cols: u16, rows: u16) {
        if self.header_written {
            return;
        }
        self.header_written = true;
        let w = if cols == 0 { 80 } else { cols };
        let h = if rows == 0 { 24 } else { rows };
        let line = asciicast::header_line(
            w,
            h,
            self.started_unix,
            &self.recording_id,
            &self.session_id,
        );
        self.push_asciicast(&line);
    }

    fn open_channel(&mut self, channel: K, kind: RecChannelKind) {
        match kind {
            RecChannelKind::Terminal {
                command,
                scp,
                cols,
                rows,
            } => {
                self.ensure_header(cols, rows);
                self.channels.insert(
                    channel,
                    ChannelRec::Terminal {
                        out: Utf8Chunker::default(),
                        inp: Utf8Chunker::default(),
                        scp: scp.map(|m| ScpDecoder::new(m.upload, m.target)),
                    },
                );
                if let Some(cmd) = command {
                    // Record the exec command line as an input event (ALWAYS - even
                    // for a legacy scp-over-exec, whose content is ALSO captured). The
                    // command may itself be sensitive, so the transient copy scrubs.
                    let text = Zeroizing::new(String::from_utf8_lossy(&cmd).into_owned());
                    let line = asciicast::event_line(self.elapsed(), EventCode::Input, &text);
                    self.push_asciicast(&line);
                }
            }
            RecChannelKind::Sftp => {
                self.ensure_header(0, 0);
                self.channels
                    .insert(channel, ChannelRec::Sftp(SftpDecoder::new()));
            }
            RecChannelKind::Tunnel {
                direction,
                target,
                counters,
            } => {
                // Metadata-only: emit a `<family>.opened` marker into the
                // sealed stream - target, direction, capability, correlation id - but
                // NEVER the forwarded bytes (arbitrary/binary, no universal decode).
                self.ensure_header(0, 0);
                let label = tunnel_marker_open(direction, &target);
                let line = asciicast::event_line(self.elapsed(), EventCode::Marker, &label);
                self.push_asciicast(&line);
                self.channels.insert(
                    channel,
                    ChannelRec::Tunnel {
                        direction,
                        target,
                        counters,
                        opened_at: Instant::now(),
                    },
                );
            }
        }
    }

    fn tap(&mut self, channel: K, direction: TapDirection, ext: Option<u32>, data: &[u8]) {
        let elapsed = self.elapsed();
        let (lines, audits) = match self.channels.get_mut(&channel) {
            Some(ChannelRec::Terminal { out, inp, scp }) => {
                let (chunker, code) = match direction {
                    TapDirection::Output => (out, EventCode::Output),
                    TapDirection::Input => (inp, EventCode::Input),
                };
                let text = chunker.push(data);
                let mut lines = Vec::new();
                if !text.is_empty() {
                    lines.push(asciicast::event_line(elapsed, code, &text));
                }
                drop(text); // scrub the transient chunk plaintext promptly
                let audits = match scp {
                    Some(d) if ext.is_none() => d.feed(direction, data),
                    _ => Vec::new(),
                };
                (lines, audits)
            }
            Some(ChannelRec::Sftp(d)) => {
                let audits = if ext.is_none() {
                    d.feed(direction, data)
                } else {
                    Vec::new()
                };
                (Vec::new(), audits)
            }
            Some(ChannelRec::Tunnel { .. }) => (Vec::new(), Vec::new()),
            None => (Vec::new(), Vec::new()),
        };
        for l in lines {
            self.push_asciicast(&l);
        }
        for a in audits {
            self.push_audit(a);
        }
    }

    fn resize(&mut self, channel: K, cols: u16, rows: u16) {
        if matches!(
            self.channels.get(&channel),
            Some(ChannelRec::Terminal { .. })
        ) {
            let data = format!("{cols}x{rows}");
            let line = asciicast::event_line(self.elapsed(), EventCode::Resize, &data);
            self.push_asciicast(&line);
        }
    }

    fn drain_channel(&mut self, ch: ChannelRec) {
        let elapsed = self.elapsed();
        match ch {
            ChannelRec::Terminal {
                mut out,
                mut inp,
                scp,
            } => {
                if let Some(t) = out.flush() {
                    self.push_asciicast(&asciicast::event_line(elapsed, EventCode::Output, &t));
                }
                if let Some(t) = inp.flush() {
                    self.push_asciicast(&asciicast::event_line(elapsed, EventCode::Input, &t));
                }
                if let Some(mut d) = scp {
                    for a in d.finish() {
                        self.push_audit(a);
                    }
                }
            }
            ChannelRec::Sftp(mut d) => {
                for a in d.finish() {
                    self.push_audit(a);
                }
            }
            ChannelRec::Tunnel {
                direction,
                target,
                counters,
                opened_at,
            } => {
                let bytes_in = counters.bytes_in.load(Ordering::Relaxed);
                let bytes_out = counters.bytes_out.load(Ordering::Relaxed);
                let duration = opened_at.elapsed().as_secs_f64();
                let label = tunnel_marker_close(direction, &target, bytes_in, bytes_out, duration);
                self.push_asciicast(&asciicast::event_line(elapsed, EventCode::Marker, &label));
                self.tunnel_audit.push(TunnelAudit {
                    capability: direction.capability_label().to_string(),
                    direction: direction.direction_label().to_string(),
                    target,
                    bytes_in: bytes_in as i64,
                    bytes_out: bytes_out as i64,
                    duration_seconds: duration as i64,
                });
            }
        }
    }

    fn close_channel(&mut self, channel: K) {
        if let Some(ch) = self.channels.remove(&channel) {
            self.drain_channel(ch);
        }
    }

    /// Ends capture: writes the header if no channel ever did, drains every channel,
    /// and hands the writer over to be finished off the executor.
    fn finalize_object(&mut self) -> PreparedObject {
        self.finalized = true;
        self.ensure_header(0, 0);
        let channels = std::mem::take(&mut self.channels);
        for (_id, ch) in channels {
            self.drain_channel(ch);
        }
        let (audits, audits_omitted) = self.sftp_audit.take();
        let (tunnel_audits, tunnel_audits_omitted) = self.tunnel_audit.take();
        PreparedObject {
            writer: self.writer.take(),
            audits,
            audits_omitted,
            tunnel_audits,
            tunnel_audits_omitted,
        }
    }

    fn push_asciicast(&mut self, line: &[u8]) {
        if let Some(w) = self.writer.as_mut() {
            w.push(line);
        }
    }

    fn push_audit(&mut self, a: FileTransferAudit) {
        let label = audit_marker_label(&a);
        let line = asciicast::event_line(self.elapsed(), EventCode::Marker, &label);
        self.push_asciicast(&line);
        self.sftp_audit.push(a);
    }

    fn timer_flush(&mut self) {
        if let Some(w) = self.writer.as_mut() {
            w.timer_flush();
        }
    }
}

/// The canonical marker label for a file-transfer audit (an asciicast `m` event
/// payload). A replay verifier reconstructs the file-transfer records from these,
/// and the hash-chain (over the sealed stream) commits to them.
fn audit_marker_label(a: &FileTransferAudit) -> Zeroizing<String> {
    Zeroizing::new(
        serde_json::to_string(&serde_json::json!({
            "type": "file-transfer",
            "operation": a.operation,
            "path": a.path,
            "direction": a.direction,
            "size": a.size,
            "sha256": a.sha256,
        }))
        .expect("audit marker serializes"),
    )
}

fn tunnel_marker_open(direction: TunnelDirection, target: &str) -> String {
    serde_json::to_string(&serde_json::json!({
        "type": format!("{}.opened", direction.audit_family()),
        "direction": direction.direction_label(),
        "capability": direction.capability_label(),
        "target": target,
    }))
    .expect("tunnel marker serializes")
}

fn tunnel_marker_close(
    direction: TunnelDirection,
    target: &str,
    bytes_in: u64,
    bytes_out: u64,
    duration_secs: f64,
) -> String {
    serde_json::to_string(&serde_json::json!({
        "type": format!("{}.closed", direction.audit_family()),
        "direction": direction.direction_label(),
        "capability": direction.capability_label(),
        "target": target,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "duration_secs": duration_secs,
    }))
    .expect("tunnel marker serializes")
}

/// Counts one occurrence of an operator alert on its own counter.
fn count_alert(
    cell: &'static std::sync::OnceLock<opentelemetry::metrics::Counter<u64>>,
    name: &'static str,
    description: &'static str,
    what: &'static str,
) {
    cell.get_or_init(|| {
        opentelemetry::global::meter(crate::telemetry::DEFAULT_SERVICE_NAME)
            .u64_counter(name)
            .with_description(description)
            .build()
    })
    .add(1, &[opentelemetry::KeyValue::new("what", what)]);
}

/// Raises the operator alert of spec 9.7: the spool is exhausted, by the aggregate cap
/// (which takes the combined use of several identities), the volume, or a quarantine
/// over its bound.
fn spool_exhausted_alert(session_id: &str, what: &'static str) {
    static ALERTS: std::sync::OnceLock<opentelemetry::metrics::Counter<u64>> =
        std::sync::OnceLock::new();
    count_alert(
        &ALERTS,
        "sessionlayer.gateway.recording_spool_exhausted",
        "Recordings refused or truncated because the recording spool is exhausted.",
        what,
    );
    tracing::error!(session_id = %session_id, alert = "recording_spool_exhausted", what, "the recording spool is exhausted (the aggregate cap, reached by several identities together; the spool volume; or a quarantine over ssh.recorder.spool_quarantine_bytes); recover and clear the quarantine, add spool space, or raise ssh.recorder.spool_capacity_bytes");
}

/// Raises the operator alert for a recording that could not be set up. In non-strict
/// mode the session then runs unrecorded, so this is the record that it did.
fn setup_failed_alert(session_id: &str, recording_id: Option<&str>, what: &'static str) {
    static ALERTS: std::sync::OnceLock<opentelemetry::metrics::Counter<u64>> =
        std::sync::OnceLock::new();
    count_alert(
        &ALERTS,
        "sessionlayer.gateway.recording_setup_failed",
        "Recorded sessions whose recording could not be set up.",
        what,
    );
    tracing::error!(session_id = %session_id, recording_id = ?recording_id, alert = "recording_setup_failed", what, "the session's recording could not be set up: strict mode refuses the session, non-strict mode lets it run unrecorded");
}

/// The longest recording ID accepted from the Control Plane. The format puts its length
/// in a `u16` (spec 6.2); IDs are far shorter in practice.
const MAX_RECORDING_ID_LEN: usize = 256;

pub struct Recorder {
    cap: Mutex<Capture<ChannelId>>,
    strict: bool,
    teardown: Option<Handle>,
    torn: AtomicBool,
    abort: Arc<AtomicBool>,
    session_id: String,
    recording_id: String,
    cpauth: Arc<CpAuthClient>,
    uploader: Arc<HttpUploader>,
    upload_max_attempts: u32,
    finalize_max_attempts: u32,
}

impl Recorder {
    /// Bounded retry with backoff on FinalizeRecordingRequest, matching upload_with_retry's
    /// shape. By this point the object is already durably uploaded (or the failure is
    /// recorded some other way); the only remaining risk is losing the metadata commit to a
    /// CP blip at exactly the wrong moment, which -- unlike NotifySessionEnd -- has no
    /// CP-side reaper to self-heal it, so it's worth retrying past a single attempt.
    async fn finalize_recording_with_retry(
        &self,
        req: FinalizeRecordingRequest,
    ) -> Result<FinalizeRecordingResponse, crate::cpauth::CpError> {
        let mut backoff = std::time::Duration::from_millis(200);
        for attempt in 1..=self.finalize_max_attempts {
            match self.cpauth.finalize_recording(req.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(e) if e.is_cp_down() && attempt < self.finalize_max_attempts => {
                    tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, attempt, error = %e, "FinalizeRecording failed; retrying");
                }
                Err(e) => return Err(e),
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(std::time::Duration::from_secs(5));
        }
        unreachable!("finalize_max_attempts is clamped to at least 1, and the loop's last iteration always returns")
    }

    async fn upload_with_retry(&self, source: &upload::UploadSource) -> (bool, Option<String>) {
        let mut backoff = std::time::Duration::from_millis(200);
        for attempt in 1..=self.upload_max_attempts {
            let cred = match self.cpauth.request_upload(&self.recording_id).await {
                Ok(resp) => resp.upload,
                Err(e) => {
                    tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, attempt, error = %e, "RequestUpload failed");
                    None
                }
            };
            if let Some(cred) = cred {
                let headers: BTreeMap<String, String> = cred.required_headers.into_iter().collect();
                match self.uploader.put(&cred.url, &headers, source).await {
                    Ok(version_id) => return (true, version_id),
                    Err(e) if e.is_retryable() && attempt < self.upload_max_attempts => {
                        tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, attempt, error = %e, "WORM upload failed; retrying");
                    }
                    Err(e) => {
                        tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, attempt, error = %e, "WORM upload failed; no more retries");
                        return (false, None);
                    }
                }
            } else if attempt >= self.upload_max_attempts {
                return (false, None);
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(std::time::Duration::from_secs(5));
        }
        (false, None)
    }

    fn on_capture_failure(&self) {
        tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, outcome = "recording_failed", "session recording continuation failed");
        if self.strict {
            self.trigger_teardown();
        } else {
            tracing::warn!(session_id = %self.session_id, "STRICT MODE OFF: session continues UNRECORDED (degraded)");
        }
    }

    /// Acts on the writer having stopped (spec 9.3, 9.7 "Degradation"). A limit the
    /// session's own user can reach at will ends the session even in non-strict mode;
    /// otherwise the user could switch recording off whenever they chose.
    fn on_stop(&self, cause: StopCause) {
        match cause {
            StopCause::Budget | StopCause::Spool(GrantRefusal::IdentityCap) => {
                let limit = if cause == StopCause::Budget {
                    "max_object_bytes"
                } else {
                    "spool_identity_cap_bytes"
                };
                tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, outcome = "recording_truncated", limit, "the recording reached a limit of this session's own identity; ending the session");
                self.trigger_teardown();
            }
            StopCause::Spool(GrantRefusal::AggregateCap) => {
                spool_exhausted_alert(&self.session_id, "truncated");
                self.on_capture_failure();
            }
            StopCause::SinkFailure | StopCause::CaptureFailure => self.on_capture_failure(),
        }
    }

    /// Runs `f` on the capture unless it is finalized or already stopped, then acts on
    /// a stop it caused.
    fn with_capture(&self, f: impl FnOnce(&mut Capture<ChannelId>)) {
        let stop = {
            let mut cap = self.cap.lock().unwrap();
            if cap.finalized || cap.stopped() {
                return;
            }
            f(&mut cap);
            cap.take_new_stop()
        };
        if let Some(cause) = stop {
            self.on_stop(cause);
        }
    }

    /// The timer flush (W13). Returns `false` once the recording is finalized.
    fn timer_flush(&self) -> bool {
        let stop = {
            let mut cap = self.cap.lock().unwrap();
            if cap.finalized {
                return false;
            }
            if cap.stopped() {
                return true;
            }
            cap.timer_flush();
            cap.take_new_stop()
        };
        if let Some(cause) = stop {
            self.on_stop(cause);
        }
        true
    }

    fn trigger_teardown(&self) {
        if self.torn.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(handle) = self.teardown.clone() {
            tokio::spawn(async move {
                let _ = handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        RECORDING_UNAVAILABLE.to_string(),
                        String::new(),
                    )
                    .await;
            });
        }
    }
}

impl RecorderTap for Recorder {
    fn tap(&self, channel: ChannelId, direction: TapDirection, ext: Option<u32>, data: &[u8]) {
        self.with_capture(|cap| cap.tap(channel, direction, ext, data));
    }

    fn ready(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let capacity = {
            let cap = self.cap.lock().unwrap();
            cap.writer.as_ref().and_then(|w| w.sink().capacity())
        };
        match capacity {
            Some(c) => Box::pin(c.wait()),
            None => Box::pin(std::future::ready(())),
        }
    }

    fn should_abort(&self) -> bool {
        self.torn.load(Ordering::SeqCst) || self.abort.load(Ordering::SeqCst)
    }

    fn resize(&self, channel: ChannelId, cols: u16, rows: u16) {
        self.with_capture(|cap| cap.resize(channel, cols, rows));
    }
}

impl SessionRecorder for Recorder {
    fn open_channel(&self, channel: ChannelId, kind: RecChannelKind) {
        self.with_capture(|cap| cap.open_channel(channel, kind));
    }

    fn close_channel(&self, channel: ChannelId) {
        let stop = {
            let mut cap = self.cap.lock().unwrap();
            if cap.finalized {
                return;
            }
            cap.close_channel(channel);
            cap.take_new_stop()
        };
        if let Some(cause) = stop {
            self.on_stop(cause);
        }
    }

    fn is_torn_down(&self) -> bool {
        self.torn.load(Ordering::SeqCst)
    }

    fn finalize(self: Arc<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let prepared = {
                let mut cap = self.cap.lock().unwrap();
                if cap.finalized {
                    return;
                }
                cap.finalize_object()
            };
            let Some(writer) = prepared.writer else {
                return;
            };

            // Finishing waits for the spool to settle and reads the object back, so it
            // runs off the executor (spec 9.5 `finish`).
            let closed = tokio::task::spawn_blocking(move || writer.finish()).await;
            let (finished, sink, reservation) = match closed {
                Ok(c) => c,
                Err(_) => {
                    tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, outcome = "recording_failed", "finishing the recording object panicked");
                    return;
                }
            };

            // Upload with a FRESH short-lived credential fetched now (at session end) -
            // a session-long begin-time credential would expire before a long session's
            // PUT. Bounded retry with backoff. Bytes never traverse the CP.
            let (status, outcome, req) = match finished {
                Finished::Object(obj) => {
                    let byte_len = obj.byte_len();
                    let trailer_complete = obj.status == STATUS_COMPLETE;
                    let chain_head = slrec2::format_sha256(&obj.chain_head);
                    let content_digest = slrec2::format_sha256(&obj.content_digest);
                    let source = upload::UploadSource::new(obj.body, &obj.fin, obj.content_digest);
                    let (upload_ok, version) = self.upload_with_retry(&source).await;
                    let status = match (upload_ok, trailer_complete) {
                        (true, true) => RecordingStatus::Finalized,
                        (true, false) => RecordingStatus::Truncated,
                        (false, _) => RecordingStatus::Failed,
                    };
                    let outcome = match status {
                        RecordingStatus::Finalized => "recording_finalized",
                        RecordingStatus::Truncated => "recording_truncated",
                        _ => "recording_upload_failed",
                    };
                    // A FAILED upload still reports the object it tried to store: a
                    // PUT whose response was lost may have landed (spec 9.6).
                    let req = FinalizeRecordingRequest {
                        recording_id: self.recording_id.clone(),
                        status: status as i32,
                        hash_chain_head: chain_head,
                        content_digest,
                        byte_len: byte_len as i64,
                        sftp_audit: prepared.audits,
                        tunnel_audit: prepared.tunnel_audits,
                        object_version_id: version.unwrap_or_default(),
                        sftp_audit_omitted: prepared.audits_omitted,
                        tunnel_audit_omitted: prepared.tunnel_audits_omitted,
                    };
                    (status, outcome, req)
                }
                Finished::Failed => {
                    tracing::warn!(session_id = %self.session_id, recording_id = %self.recording_id, outcome = "recording_failed", "no well-formed recording object could be produced; nothing uploaded");
                    let req = FinalizeRecordingRequest {
                        recording_id: self.recording_id.clone(),
                        status: RecordingStatus::Failed as i32,
                        hash_chain_head: String::new(),
                        content_digest: String::new(),
                        byte_len: 0,
                        sftp_audit: prepared.audits,
                        tunnel_audit: prepared.tunnel_audits,
                        object_version_id: String::new(),
                        sftp_audit_omitted: prepared.audits_omitted,
                        tunnel_audit_omitted: prepared.tunnel_audits_omitted,
                    };
                    (RecordingStatus::Failed, "recording_failed", req)
                }
            };
            // The spool file is deleted, and only then are its bytes returned to the
            // spool caps (spec 9.7 "Release").
            let _ = tokio::task::spawn_blocking(move || drop(sink)).await;
            drop(reservation);

            if req.sftp_audit_omitted > 0 || req.tunnel_audit_omitted > 0 {
                // The recording still has a marker for every operation; only the per-event
                // audit rows are incomplete, and the CP records these counts with the finalize.
                tracing::warn!(
                    session_id = %self.session_id,
                    recording_id = %self.recording_id,
                    sftp_audit_omitted = req.sftp_audit_omitted,
                    tunnel_audit_omitted = req.tunnel_audit_omitted,
                    outcome = "audit_list_truncated",
                    "audit lists reached their bound; the finalize carries the first entries and the omitted counts"
                );
            }
            let byte_len = req.byte_len;
            match self.finalize_recording_with_retry(req).await {
                Ok(_) if status == RecordingStatus::Finalized => tracing::info!(
                    session_id = %self.session_id,
                    recording_id = %self.recording_id,
                    outcome,
                    byte_len,
                    "recording finalized"
                ),
                Ok(_) => tracing::warn!(
                    session_id = %self.session_id,
                    recording_id = %self.recording_id,
                    outcome,
                    status = ?status,
                    "recording committed with a NON-FINAL status"
                ),
                Err(e) => tracing::warn!(
                    session_id = %self.session_id,
                    recording_id = %self.recording_id,
                    outcome,
                    error = %e,
                    "FinalizeRecording failed; recording metadata not committed"
                ),
            }
        })
    }
}

pub struct RecorderFactoryImpl {
    cpauth: Arc<CpAuthClient>,
    uploader: Arc<HttpUploader>,
    config: RecorderConfig,
    pool: Arc<SpoolPool>,
    writers: Arc<SpoolWriters>,
    hedge: Arc<HedgeSecret>,
    counter: AtomicU64,
}

impl RecorderFactoryImpl {
    /// Runs at startup, so a store the Gateway could never upload to fails the start instead
    /// of every recording at session end. There is no implicit root store: an https store is
    /// trusted only through `upload_ca_pem_path`. The spool limits are checked here too
    /// (spec 9.8), and spool files a previous process left behind are removed.
    pub fn new(cpauth: Arc<CpAuthClient>, config: RecorderConfig) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::other(format!("ssh.recorder: {e}")))?;
        let tls = match &config.upload_ca_pem_path {
            Some(path) => {
                let pem = std::fs::read(path).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "reading ssh.recorder.upload_ca_pem_path {}: {e}",
                            path.display()
                        ),
                    )
                })?;
                Some(upload::build_upload_tls(&pem).map_err(|e| {
                    io::Error::other(format!(
                        "ssh.recorder.upload_ca_pem_path {}: {e}",
                        path.display()
                    ))
                })?)
            }
            None if config.require_https => {
                return Err(io::Error::other(
                    "ssh.recorder.require_https is set but ssh.recorder.upload_ca_pem_path is not, so every recording upload would fail its TLS handshake; set upload_ca_pem_path to the PEM CA certificate(s) the object store's https certificate chains to",
                ));
            }
            None => {
                tracing::warn!("ssh.recorder.upload_ca_pem_path is unset: recordings upload to a plain-http object store only, and an https upload URL fails");
                None
            }
        };
        let uploader = Arc::new(HttpUploader::new(
            std::time::Duration::from_secs(config.upload_timeout_secs),
            config.require_https,
            tls,
        ));
        // Spool files a previous process left are kept, in quarantine: each is a
        // readable INCOMPLETE recording. Only a configured spool directory is looked at:
        // the fallback is the shared temporary directory, where other processes' files
        // may live.
        let spool_dir = config.spool_dir.clone().unwrap_or_else(std::env::temp_dir);
        let mut quarantine_now = 0;
        if let Some(dir) = &config.spool_dir {
            spool::check_spool_dir(dir).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("ssh.recorder spool_dir {}: {e}", dir.display()),
                )
            })?;
            static QUARANTINED: std::sync::OnceLock<opentelemetry::metrics::Counter<u64>> =
                std::sync::OnceLock::new();
            for q in spool::quarantine(dir) {
                count_alert(
                    &QUARANTINED,
                    "sessionlayer.gateway.recording_spool_quarantined",
                    "Recording spool files left by a previous process and kept in quarantine.",
                    "quarantined",
                );
                tracing::error!(
                    alert = "recording_spool_quarantined",
                    recording_id = ?q.recording_id,
                    session_id = ?q.session_id,
                    file = %q.path.display(),
                    bytes = q.bytes,
                    "a recording the previous process did not finish is kept in quarantine: the customer key reads it as an INCOMPLETE recording (decrypt_recording); recover it, then delete it"
                );
            }
            quarantine_now = spool::quarantine_bytes(dir);
        }
        // The caps also have to fit the volume the spool is on: a cap above its free
        // space would let recordings fill the disk (and whatever else lives on it, such
        // as the Gateway's identity) before any cap is reached (spec 9.7).
        let configured = SpoolCaps {
            aggregate: config.spool_capacity_bytes,
            per_identity: config.spool_identity_cap_bytes,
            guaranteed: config.spool_guaranteed_bytes,
        };
        let free = spool::free_bytes(&spool_dir);
        let volume_err = |e: String| {
            io::Error::other(format!("ssh.recorder spool {}: {e}", spool_dir.display()))
        };
        let (caps, quarantine_limit) = match spool::caps_for_volume(configured, free) {
            Ok(caps) => (caps, config.quarantine_limit()),
            Err(e) if quarantine_now > 0 => {
                // The quarantine is what leaves the volume short: admit nothing until it
                // is cleared, then run with the caps the cleared volume allows.
                let caps = spool::caps_for_volume(configured, free.map(|f| f + quarantine_now))
                    .map_err(volume_err)?;
                tracing::error!(alert = "recording_spool_exhausted", what = "quarantine_fills_volume", quarantine_bytes = quarantine_now, "{e}: the spool quarantine fills the volume, so no recorded session is admitted until it is recovered and cleared");
                (caps, 0)
            }
            Err(e) => return Err(volume_err(e)),
        };
        if quarantine_now > quarantine_limit {
            tracing::error!(alert = "recording_spool_exhausted", what = "quarantine_full", quarantine_bytes = quarantine_now, limit = quarantine_limit, "the spool quarantine is over its bound: no recorded session is admitted until it is recovered and cleared");
        }
        if caps != configured {
            tracing::warn!(
                spool_dir = %spool_dir.display(),
                spool_capacity_bytes = caps.aggregate,
                spool_identity_cap_bytes = caps.per_identity,
                "the recording spool caps are lowered to fit the free space of the spool volume; give the spool a larger volume to raise them"
            );
        }
        let free_dir = spool_dir.clone();
        let pool = SpoolPool::with_limits(
            caps,
            Some(Box::new(move || spool::free_bytes(&free_dir)) as spool::FreeSpace),
            config
                .spool_dir
                .clone()
                .map(|dir| (dir, quarantine_limit, quarantine_now)),
        );
        let writers = SpoolWriters::start(spool::SPOOL_THREADS)?;
        // Without a hedge key the hedge secret comes from the CSPRNG at start-up, the
        // weaker form spec 6.2 allows; the Gateway binary installs a hedge key.
        let hedge = HedgeSecret::random()
            .map_err(|e| io::Error::other(format!("the CSPRNG failed: {e}")))?;
        Ok(Self {
            cpauth,
            uploader,
            config,
            pool,
            writers,
            hedge: Arc::new(hedge),
            counter: AtomicU64::new(0),
        })
    }

    /// Uses `hedge` (derived from the Gateway's hedge key) for every recording.
    pub fn with_hedge_secret(mut self, hedge: HedgeSecret) -> Self {
        self.hedge = Arc::new(hedge);
        self
    }

    /// The spool capacity shared by every recording this factory begins.
    pub fn spool_pool(&self) -> &Arc<SpoolPool> {
        &self.pool
    }

    /// Opens the recording's writer after `BeginRecording`: checks the customer key,
    /// creates the spool file and hands it the header.
    async fn open_writer(
        &self,
        resp: &crate::pb::BeginRecordingResponse,
        params: &RecordingParams,
        reservation: Reservation,
    ) -> Result<RecordingWriter, (RecorderError, &'static str)> {
        let customer_key = resp
            .customer_key
            .as_ref()
            .filter(|k| !k.public_key.is_empty())
            .ok_or((RecorderError::NoCustomerKey, "customer_key"))?;
        if !matches!(
            KeySealAlgorithm::try_from(customer_key.algorithm),
            Ok(KeySealAlgorithm::EciesP256HkdfSha256Aes256gcm)
        ) {
            return Err((RecorderError::Setup, "customer_key"));
        }
        let customer_pk = slrec2::decode_customer_key(&customer_key.public_key)
            .map_err(|_| (RecorderError::Setup, "customer_key"))?;
        let kid = slrec2::hex_lower(&slrec2::kid(&customer_pk));

        let object = writer::Params {
            frame_pt_max: u32::try_from(self.config.frame_plaintext_bytes)
                .map_err(|_| (RecorderError::Setup, "config"))?,
            budget: self.config.max_object_bytes,
        };
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        let spool_dir = self.config.spool_dir.clone();
        let threshold = self.config.spool_memory_threshold_bytes;
        let writers = self.writers.clone();
        let hedge = self.hedge.clone();
        let recording_id = resp.recording_id.clone();
        let session_id = params.session_id.clone();
        // Creating the spool file and handing it the header touch the disk, so they
        // run off the executor, before the session starts.
        let writer = tokio::task::spawn_blocking(move || -> io::Result<RecordingWriter> {
            let (file, path) = spool::create_spool_file(spool_dir, &recording_id, &session_id)?;
            let sink = SpoolSink::new(file, path, threshold, writers);
            Writer::open(
                &customer_pk,
                &recording_id,
                object,
                &hedge,
                Randomness::Os,
                counter,
                sink,
                reservation,
                false,
            )
            .map_err(io::Error::other)
        })
        .await
        .map_err(|_| (RecorderError::Setup, "spool"))?
        .map_err(|e| {
            tracing::warn!(session_id = %params.session_id, error = %e, "recording setup failed");
            (RecorderError::Setup, "spool")
        })?;
        tracing::info!(session_id = %params.session_id, recording_id = %resp.recording_id, kid = %kid, "recording sealed to the customer key");
        Ok(writer)
    }

    /// Tells the Control Plane at once that a recording it began will have no object,
    /// so the audit trail says so (FAILED with empty values, spec 9.6) instead of the
    /// row waiting for the reaper.
    async fn finalize_unrecorded(&self, recording_id: &str, session_id: &str) {
        let req = FinalizeRecordingRequest {
            recording_id: recording_id.to_owned(),
            status: RecordingStatus::Failed as i32,
            hash_chain_head: String::new(),
            content_digest: String::new(),
            byte_len: 0,
            sftp_audit: Vec::new(),
            tunnel_audit: Vec::new(),
            object_version_id: String::new(),
            sftp_audit_omitted: 0,
            tunnel_audit_omitted: 0,
        };
        if let Err(e) = self.cpauth.finalize_recording(req).await {
            tracing::warn!(session_id = %session_id, recording_id = %recording_id, error = %e, "FinalizeRecording(FAILED) for a recording that could not be set up failed; the Control Plane's reaper fails it later");
        }
    }
}

impl RecorderFactory for RecorderFactoryImpl {
    fn begin(&self, params: RecordingParams) -> crate::ssh::bridge::BeginFuture<'_> {
        Box::pin(async move {
            // Admission first (spec 9.7): it fails closed, in strict and non-strict
            // mode alike, and it creates no Control Plane state when it refuses.
            let reservation = self.pool.admit(&params.identity).map_err(|r| {
                match r {
                    AdmitRefusal::IdentityCap => tracing::warn!(session_id = %params.session_id, outcome = "recording_unavailable", reason = "spool_identity_cap", "refusing the session: its identity's recordings already hold their share of the spool"),
                    AdmitRefusal::AggregateCap => spool_exhausted_alert(&params.session_id, "refused"),
                    AdmitRefusal::Volume => spool_exhausted_alert(&params.session_id, "volume_full"),
                    AdmitRefusal::Quarantine => spool_exhausted_alert(&params.session_id, "quarantine_full"),
                }
                RecorderError::SpoolAdmission
            })?;

            let request = BeginRecordingRequest {
                recording_token: params.recording_token.clone(),
                context: Some(RecordingContext {
                    session_id: params.session_id.clone(),
                    node_id: params.node_id.clone(),
                    principal: params.principal.clone(),
                }),
            };
            let resp = self.cpauth.begin_recording(request).await.map_err(|_| {
                setup_failed_alert(&params.session_id, None, "begin_recording");
                RecorderError::Begin
            })?;
            if resp.recording_id.is_empty() || resp.recording_id.len() > MAX_RECORDING_ID_LEN {
                // No FinalizeRecording for an ID this Gateway will not use; the Control
                // Plane's reaper fails the row.
                setup_failed_alert(&params.session_id, None, "recording_id");
                return Err(RecorderError::Setup);
            }
            let writer = match self.open_writer(&resp, &params, reservation).await {
                Ok(w) => w,
                Err((e, what)) => {
                    setup_failed_alert(&params.session_id, Some(&resp.recording_id), what);
                    self.finalize_unrecorded(&resp.recording_id, &params.session_id)
                        .await;
                    return Err(e);
                }
            };

            let recorder = Arc::new(Recorder {
                cap: Mutex::new(Capture::new(writer, &resp.recording_id, &params.session_id)),
                strict: self.config.strict || params.force_strict,
                teardown: params.teardown,
                torn: AtomicBool::new(false),
                abort: params.abort,
                session_id: params.session_id,
                recording_id: resp.recording_id,
                cpauth: self.cpauth.clone(),
                uploader: self.uploader.clone(),
                upload_max_attempts: self.config.upload_max_attempts.max(1),
                finalize_max_attempts: self.config.finalize_max_attempts.max(1),
            });
            if self.config.flush_interval_ms > 0 {
                spawn_flush_timer(
                    Arc::downgrade(&recorder),
                    Duration::from_millis(self.config.flush_interval_ms),
                );
            }
            Ok(recorder as Arc<dyn SessionRecorder>)
        })
    }
}

/// Seals buffered output at most once per `every` while the session produces it (W13),
/// until the recording is finalized or dropped.
fn spawn_flush_timer(recorder: Weak<Recorder>, every: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(r) = recorder.upgrade() else { return };
            if !r.timer_flush() {
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;
    use p256::pkcs8::EncodePublicKey;
    use reader::{Authenticity, CpRecord, Keyring, Structure};

    fn customer_keypair() -> (Vec<u8>, p256::SecretKey) {
        let secret = p256::SecretKey::generate();
        let der = secret.public_key().to_public_key_der().unwrap();
        (der.as_bytes().to_vec(), secret)
    }

    fn test_writers() -> Arc<SpoolWriters> {
        SpoolWriters::start(1).unwrap()
    }

    fn capture_with<K: Eq + std::hash::Hash + Copy>(
        config: &RecorderConfig,
        pub_der: &[u8],
        pool: &Arc<SpoolPool>,
        identity: &str,
    ) -> Capture<K> {
        let pk = slrec2::decode_customer_key(pub_der).unwrap();
        let (file, path) =
            spool::create_spool_file(config.spool_dir.clone(), "rec-1", "sess-1").unwrap();
        let sink = SpoolSink::new(
            file,
            path,
            config.spool_memory_threshold_bytes,
            test_writers(),
        );
        let w = Writer::open(
            &pk,
            "rec-1",
            writer::Params {
                frame_pt_max: config.frame_plaintext_bytes as u32,
                budget: config.max_object_bytes,
            },
            &HedgeSecret::from_bytes([3; 32]),
            Randomness::Os,
            0,
            sink,
            pool.admit(identity).unwrap(),
            false,
        )
        .unwrap();
        Capture::new(w, "rec-1", "sess-1")
    }

    fn test_pool() -> Arc<SpoolPool> {
        SpoolPool::new(SpoolCaps {
            aggregate: 1 << 34,
            per_identity: 1 << 33,
            guaranteed: 1 << 20,
        })
    }

    fn capture(config: &RecorderConfig, pub_der: &[u8]) -> Capture<u32> {
        capture_with(config, pub_der, &test_pool(), "alice")
    }

    struct Read {
        outcome: reader::Outcome,
        object: Vec<u8>,
        audits: Vec<FileTransferAudit>,
    }

    fn finish(cap: &mut Capture<u32>, secret: &p256::SecretKey) -> Read {
        let prepared = cap.finalize_object();
        let (finished, _sink, _res) = prepared.writer.unwrap().finish();
        let Finished::Object(o) = finished else {
            panic!("no object")
        };
        let mut object = o.body.to_vec().unwrap();
        object.extend_from_slice(&o.fin);
        let record = CpRecord {
            id: "rec-1".into(),
            status: if o.status == STATUS_COMPLETE {
                "finalized"
            } else {
                "truncated"
            }
            .into(),
            size_bytes: Some(o.byte_len()),
            content_digest: slrec2::format_sha256(&o.content_digest),
            hash_chain_head: slrec2::format_sha256(&o.chain_head),
            kid: String::new(),
            container_format: Some("slrec2".into()),
        };
        let mut ring = Keyring::new();
        ring.insert(secret.clone());
        Read {
            outcome: reader::read(&object, &ring, Some(&record)),
            object,
            audits: prepared.audits,
        }
    }

    fn parse_asciicast(plaintext: &[u8]) -> (serde_json::Value, Vec<(String, String)>) {
        let text = String::from_utf8(plaintext.to_vec()).unwrap();
        let mut lines = text.lines();
        let header = serde_json::from_str(lines.next().unwrap()).unwrap();
        let events = lines
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let arr = v.as_array().unwrap();
                (
                    arr[1].as_str().unwrap().to_string(),
                    arr[2].as_str().unwrap().to_string(),
                )
            })
            .collect();
        (header, events)
    }

    fn terminal() -> RecChannelKind {
        RecChannelKind::Terminal {
            command: None,
            scp: None,
            cols: 0,
            rows: 0,
        }
    }

    #[test]
    fn terminal_round_trips_through_seal_and_chain() {
        let (pub_der, secret) = customer_keypair();
        let mut cap = capture(&RecorderConfig::default(), &pub_der);
        cap.open_channel(1, terminal());
        cap.resize(1, 132, 43);
        cap.tap(1, TapDirection::Input, None, b"echo hi\r");
        cap.tap(1, TapDirection::Output, None, b"hi\r\n");
        cap.tap(1, TapDirection::Output, None, b"user@node:~$ ");
        cap.close_channel(1);

        let r = finish(&mut cap, &secret);
        assert_eq!(r.outcome.structure, Structure::Complete);
        assert_eq!(r.outcome.authenticity, Authenticity::Anchored);
        assert_eq!(&r.object[..6], b"SLREC2");
        let (hdr, events) = parse_asciicast(&r.outcome.payload);
        assert_eq!(hdr["version"], 2);
        assert_eq!(hdr["sessionlayer"]["recording_id"], "rec-1");
        assert_eq!(hdr["sessionlayer"]["session_id"], "sess-1");

        let out: String = events
            .iter()
            .filter(|(c, _)| c == "o")
            .map(|(_, d)| d.clone())
            .collect();
        let inp: String = events
            .iter()
            .filter(|(c, _)| c == "i")
            .map(|(_, d)| d.clone())
            .collect();
        assert_eq!(out, "hi\r\nuser@node:~$ ");
        assert_eq!(inp, "echo hi\r");
        assert!(
            events.iter().any(|(c, d)| c == "r" && d == "132x43"),
            "resize recorded"
        );
    }

    #[test]
    fn scp_classified_exec_still_records_asciicast() {
        let (pub_der, secret) = customer_keypair();
        let mut cap = capture(&RecorderConfig::default(), &pub_der);
        cap.open_channel(
            1,
            RecChannelKind::Terminal {
                command: Some(b"scp -t /x; echo pwned".to_vec()),
                scp: Some(crate::ssh::bridge::ScpMode {
                    upload: true,
                    target: b"/x".to_vec(),
                }),
                cols: 0,
                rows: 0,
            },
        );
        cap.tap(1, TapDirection::Output, None, b"pwned\n");
        cap.close_channel(1);

        let r = finish(&mut cap, &secret);
        let (_h, events) = parse_asciicast(&r.outcome.payload);
        let out: String = events
            .iter()
            .filter(|(c, _)| c == "o")
            .map(|(_, d)| d.clone())
            .collect();
        let inp: String = events
            .iter()
            .filter(|(c, _)| c == "i")
            .map(|(_, d)| d.clone())
            .collect();
        assert!(
            out.contains("pwned"),
            "post-; output MUST be recorded (no bypass)"
        );
        assert!(
            inp.contains("scp -t /x; echo pwned"),
            "exec command recorded"
        );
    }

    #[test]
    fn tunnel_channel_records_metadata_only() {
        let (pub_der, secret) = customer_keypair();
        let mut cap = capture(&RecorderConfig::default(), &pub_der);
        let counters = TunnelCounters::default();
        cap.open_channel(
            7,
            RecChannelKind::Tunnel {
                direction: TunnelDirection::Local,
                target: "db.internal:5432".to_string(),
                counters: counters.clone(),
            },
        );
        counters.bytes_in.store(4096, Ordering::Relaxed);
        counters.bytes_out.store(8192, Ordering::Relaxed);
        cap.tap(7, TapDirection::Input, None, b"\x00\x01\x02 binary payload");
        cap.tap(7, TapDirection::Output, None, b"more opaque bytes");
        cap.close_channel(7);

        let r = finish(&mut cap, &secret);
        let text = String::from_utf8(r.outcome.payload.to_vec()).unwrap();
        assert!(
            !text.contains("binary payload") && !text.contains("opaque bytes"),
            "forwarded bytes MUST NOT be captured"
        );
        let (_hdr, events) = parse_asciicast(text.as_bytes());
        assert_eq!(events.len(), 2, "one opened + one closed marker only");
        assert!(events.iter().all(|(c, _)| c == "m"), "markers only");
        assert!(events[0].1.contains("port_forward.opened"));
        assert!(events[0].1.contains("db.internal:5432"));
        assert!(events[0].1.contains("port_forward_local"));
        assert!(events[1].1.contains("port_forward.closed"));
        assert!(events[1].1.contains("4096") && events[1].1.contains("8192"));
    }

    #[test]
    fn altering_a_record_changes_the_chain_head() {
        let (pub_der, secret) = customer_keypair();
        let config = RecorderConfig::default();
        let head = |data: &[u8]| {
            let mut c = capture(&config, &pub_der);
            c.open_channel(1, terminal());
            c.tap(1, TapDirection::Output, None, data);
            finish(&mut c, &secret).outcome.chain_head
        };
        assert_ne!(
            head(b"secret output"),
            head(b"secret 0utput"),
            "a changed record must change the head"
        );
    }

    #[test]
    fn sftp_channel_produces_file_transfer_audit_only() {
        let (pub_der, secret) = customer_keypair();
        let mut cap = capture(&RecorderConfig::default(), &pub_der);
        cap.open_channel(2, RecChannelKind::Sftp);

        let content = b"payload-bytes";
        // OPEN(id1,"f") → HANDLE("h") → WRITE(content) → CLOSE.
        let mut open = 1u32.to_be_bytes().to_vec();
        open.extend_from_slice(&sftp_string(b"f"));
        open.extend_from_slice(&0u32.to_be_bytes());
        cap.tap(2, TapDirection::Input, None, &sftp_packet(3, &open));
        let mut handle = 1u32.to_be_bytes().to_vec();
        handle.extend_from_slice(&sftp_string(b"h"));
        cap.tap(2, TapDirection::Output, None, &sftp_packet(102, &handle));
        let mut write = 2u32.to_be_bytes().to_vec();
        write.extend_from_slice(&sftp_string(b"h"));
        write.extend_from_slice(&0u64.to_be_bytes());
        write.extend_from_slice(&sftp_string(content));
        cap.tap(2, TapDirection::Input, None, &sftp_packet(6, &write));
        let mut close = 3u32.to_be_bytes().to_vec();
        close.extend_from_slice(&sftp_string(b"h"));
        cap.tap(2, TapDirection::Input, None, &sftp_packet(4, &close));
        cap.close_channel(2);

        let r = finish(&mut cap, &secret);
        assert_eq!(r.audits.len(), 1);
        assert_eq!(r.audits[0].direction, "upload");
        assert_eq!(r.audits[0].size, content.len() as i64);
        assert_eq!(r.audits[0].sha256, chain::sha256_hex(content));
        assert_eq!(r.outcome.authenticity, Authenticity::Anchored);
        let (_hdr, events) = parse_asciicast(&r.outcome.payload);
        assert_eq!(events.len(), 1, "one file-transfer marker, no terminal I/O");
        assert_eq!(events[0].0, "m");
        assert!(events[0].1.contains("upload"), "marker carries the audit");
    }

    #[test]
    fn an_unusable_spool_dir_fails_before_the_session_starts() {
        let err = match spool::create_spool_file(
            Some(std::path::PathBuf::from("/nonexistent/sessionlayer-spill")),
            "r",
            "s",
        ) {
            Ok(_) => panic!("an unwritable spool dir must refuse setup"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn spilling_opens_no_file_because_the_byte_path_may_not_block() {
        let (pub_der, secret) = customer_keypair();
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("spool");
        std::fs::create_dir(&dir).unwrap();
        let config = RecorderConfig {
            spool_dir: Some(dir.clone()),
            spool_memory_threshold_bytes: 4096,
            ..RecorderConfig::default()
        };
        let mut cap = capture(&config, &pub_der);

        let moved = base.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        assert!(
            !dir.exists(),
            "no file can be created at the spool path now"
        );

        cap.open_channel(1, terminal());
        let payload = vec![b'x'; 200_000];
        cap.tap(1, TapDirection::Output, None, &payload);
        assert!(!cap.stopped(), "spilling must not need to open a file");
        assert!(
            cap.writer.as_ref().unwrap().sink().is_spilled(),
            "the payload must have crossed the threshold"
        );

        let r = finish(&mut cap, &secret);
        assert_eq!(r.outcome.structure, Structure::Complete);
        assert_eq!(r.outcome.authenticity, Authenticity::Anchored);
        let (_, events) = parse_asciicast(&r.outcome.payload);
        let recorded: String = events
            .iter()
            .filter(|(code, _)| code == "o")
            .map(|(_, text)| text.as_str())
            .collect();
        assert_eq!(
            recorded,
            String::from_utf8(payload).unwrap(),
            "every spilled byte survives, in order"
        );
    }

    #[test]
    fn one_identity_at_its_spool_cap_truncates_its_own_recording_only() {
        let (pub_der, secret) = customer_keypair();
        let pool = SpoolPool::new(SpoolCaps {
            aggregate: 8 << 20,
            per_identity: 2 << 20,
            guaranteed: 1 << 20,
        });
        let config = RecorderConfig::default();
        let mut hog = capture_with(&config, &pub_der, &pool, "mallory");
        hog.open_channel(1, terminal());
        for _ in 0..40 {
            hog.tap(1, TapDirection::Output, None, &[b'y'; 64 * 1024]);
        }
        assert_eq!(
            hog.take_new_stop(),
            Some(StopCause::Spool(GrantRefusal::IdentityCap))
        );
        let mut victim = capture_with(&config, &pub_der, &pool, "alice");
        victim.open_channel(1, terminal());
        for _ in 0..20 {
            victim.tap(1, TapDirection::Output, None, &[b'v'; 64 * 1024]);
        }
        assert_eq!(
            victim.take_new_stop(),
            None,
            "alice is not limited by mallory"
        );

        let h = finish(&mut hog, &secret);
        assert_eq!(h.outcome.structure, Structure::Truncated);
        assert_eq!(h.outcome.authenticity, Authenticity::Anchored);
        assert!(h.object.len() as u64 <= 2 << 20);
        let v = finish(&mut victim, &secret);
        assert_eq!(v.outcome.structure, Structure::Complete);
    }

    #[test]
    fn strict_flag_governs_teardown_on_failure() {
        let strict = recorder_for_test(true);
        strict.on_capture_failure();
        assert!(strict.is_torn_down(), "strict must flag teardown");

        let lax = recorder_for_test(false);
        lax.on_capture_failure();
        assert!(
            !lax.is_torn_down(),
            "non-strict must NOT tear down (degraded)"
        );
    }

    /// A limit the user can reach at will ends the session even in non-strict mode
    /// (spec 9.7); otherwise output could switch recording off.
    #[test]
    fn self_inflicted_limits_end_the_session_in_either_mode() {
        for strict in [true, false] {
            for cause in [
                StopCause::Budget,
                StopCause::Spool(GrantRefusal::IdentityCap),
            ] {
                let r = recorder_for_test(strict);
                r.on_stop(cause);
                assert!(r.is_torn_down(), "{cause:?} strict={strict}");
            }
            let r = recorder_for_test(strict);
            r.on_stop(StopCause::Spool(GrantRefusal::AggregateCap));
            assert_eq!(
                r.is_torn_down(),
                strict,
                "the aggregate cap follows the strict policy"
            );
        }
    }

    fn recorder_for_test(strict: bool) -> Recorder {
        let (pub_der, _s) = customer_keypair();
        let config = RecorderConfig {
            strict,
            ..RecorderConfig::default()
        };
        let cap: Capture<ChannelId> = capture_with(&config, &pub_der, &test_pool(), "alice");
        Recorder {
            cap: Mutex::new(cap),
            strict,
            teardown: None,
            torn: AtomicBool::new(false),
            abort: Arc::new(AtomicBool::new(false)),
            session_id: "s".into(),
            recording_id: "r".into(),
            cpauth: Arc::new(crate::cpauth::CpAuthClient::new(
                Arc::new(crate::cpauth::CpChannelFactory::fixed(
                    crate::mtls::ChannelParams {
                        endpoint: "https://127.0.0.1:1".into(),
                        server_name: "x".into(),
                        connect_timeout: std::time::Duration::from_millis(1),
                        rpc_timeout: std::time::Duration::from_millis(1),
                    },
                    dummy_identity(),
                    Vec::new(),
                )),
                std::time::Duration::from_millis(1),
            )),
            uploader: Arc::new(HttpUploader::new(
                std::time::Duration::from_secs(1),
                false,
                None,
            )),
            upload_max_attempts: 1,
            finalize_max_attempts: 3,
        }
    }

    #[tokio::test]
    async fn finalize_retries_with_backoff_instead_of_giving_up_on_the_first_cp_blip() {
        let recorder = recorder_for_test(false);
        let req = FinalizeRecordingRequest {
            recording_id: "r".into(),
            status: RecordingStatus::Finalized as i32,
            hash_chain_head: String::new(),
            content_digest: String::new(),
            byte_len: 0,
            sftp_audit: Vec::new(),
            tunnel_audit: Vec::new(),
            object_version_id: String::new(),
            sftp_audit_omitted: 0,
            tunnel_audit_omitted: 0,
        };
        let start = std::time::Instant::now();
        let result = recorder.finalize_recording_with_retry(req).await;
        let elapsed = start.elapsed();
        assert!(
            result.is_err(),
            "an unreachable Control Plane must still surface as an error once retries are exhausted"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(550),
            "expected the bounded retry loop's backoff sleeps to elapse (>=550ms), took {elapsed:?}"
        );
    }

    fn sftp_packet(ptype: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = ((payload.len() as u32) + 1).to_be_bytes().to_vec();
        p.push(ptype);
        p.extend_from_slice(payload);
        p
    }
    fn sftp_string(s: &[u8]) -> Vec<u8> {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(s);
        v
    }
    /// A temporary directory with the mode a spool directory needs: `tempfile` leaves
    /// it to the umask, which may let the group write.
    fn owner_only_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn factory(config: RecorderConfig) -> io::Result<RecorderFactoryImpl> {
        crate::tls::install_ring_provider();
        let cpauth = Arc::new(crate::cpauth::CpAuthClient::new(
            Arc::new(crate::cpauth::CpChannelFactory::fixed(
                crate::mtls::ChannelParams {
                    endpoint: "https://127.0.0.1:1".into(),
                    server_name: "x".into(),
                    connect_timeout: std::time::Duration::from_millis(1),
                    rpc_timeout: std::time::Duration::from_millis(1),
                },
                dummy_identity(),
                Vec::new(),
            )),
            std::time::Duration::from_millis(1),
        ));
        RecorderFactoryImpl::new(cpauth, config)
    }

    #[test]
    fn an_https_store_without_a_ca_fails_the_start() {
        let err = factory(RecorderConfig::default())
            .err()
            .expect("require_https with no upload CA must refuse to start");
        assert!(
            err.to_string().contains("upload_ca_pem_path"),
            "the refusal must name the missing key: {err}"
        );

        factory(RecorderConfig {
            require_https: false,
            ..RecorderConfig::default()
        })
        .expect("a plain-http development store needs no CA");
    }

    #[test]
    fn spool_limits_out_of_bounds_fail_the_start() {
        let bad = RecorderConfig {
            require_https: false,
            spool_identity_cap_bytes: 9 << 30,
            ..RecorderConfig::default()
        };
        let err = factory(bad).err().expect("P > S/2 must refuse to start");
        assert!(
            err.to_string().contains("spool_identity_cap_bytes"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_spool_dir_others_can_write_stops_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let config = RecorderConfig {
            require_https: false,
            spool_dir: Some(dir.path().to_path_buf()),
            ..RecorderConfig::default()
        };
        let err = factory(config.clone()).err().expect("refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        factory(config).unwrap();
    }

    #[test]
    fn the_start_quarantines_spool_files_a_previous_process_left() {
        let dir = owner_only_tempdir();
        let (f, left) =
            spool::create_spool_file(Some(dir.path().to_path_buf()), "rec-left", "s").unwrap();
        drop(f);
        factory(RecorderConfig {
            require_https: false,
            spool_dir: Some(dir.path().to_path_buf()),
            ..RecorderConfig::default()
        })
        .unwrap();
        assert!(!left.exists(), "moved out of the live spool");
        let kept = spool::quarantine_dir(dir.path()).join(left.file_name().unwrap());
        assert!(kept.exists(), "kept in quarantine, not deleted");
    }

    #[test]
    fn a_quarantine_over_its_bound_refuses_admission() {
        let dir = owner_only_tempdir();
        let (mut f, _) =
            spool::create_spool_file(Some(dir.path().to_path_buf()), "rec-left", "s").unwrap();
        std::io::Write::write_all(&mut f, &[0u8; 8192]).unwrap();
        drop(f);
        let f = factory(RecorderConfig {
            require_https: false,
            spool_dir: Some(dir.path().to_path_buf()),
            spool_guaranteed_bytes: 1024,
            spool_identity_cap_bytes: 2048,
            spool_capacity_bytes: 4096,
            spool_quarantine_bytes: Some(4096),
            ..RecorderConfig::default()
        })
        .unwrap();
        assert_eq!(
            f.spool_pool().admit("alice").err(),
            Some(AdmitRefusal::Quarantine)
        );
        std::fs::remove_dir_all(spool::quarantine_dir(dir.path())).unwrap();
        assert!(f.spool_pool().admit("alice").is_ok());
    }

    #[test]
    fn the_upload_ca_is_read_and_checked_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let with_ca = |path: std::path::PathBuf| {
            factory(RecorderConfig {
                upload_ca_pem_path: Some(path),
                ..RecorderConfig::default()
            })
        };

        let ca_path = dir.path().join("store-ca.pem");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        std::fs::write(&ca_path, params.self_signed(&key).unwrap().pem()).unwrap();
        with_ca(ca_path).expect("an https store with a readable CA starts");

        let garbage = dir.path().join("garbage.pem");
        std::fs::write(&garbage, b"not a certificate").unwrap();
        assert!(
            with_ca(garbage).is_err(),
            "a CA file with no certificate in it must fail the start"
        );

        let err = with_ca(dir.path().join("missing.pem"))
            .err()
            .expect("an unreadable CA file must fail the start");
        assert!(err.to_string().contains("missing.pem"), "{err}");
    }

    fn dummy_identity() -> crate::mtls::ClientIdentity {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["gw".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        crate::mtls::ClientIdentity {
            cert_pem: cert.pem().into_bytes(),
            key_pem: zeroize::Zeroizing::new(kp.serialize_pem()),
        }
    }
}
