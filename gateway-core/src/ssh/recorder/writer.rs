//! The SLREC2 writer (spec 9): committed state that advances only over confirmed
//! appends, restore or salvage on a sink error, a FINAL frame sealed exactly once and
//! retried with identical bytes, the RFC 8937 hedge, timer flushes inside the
//! frame-count bound, and spool capacity granted before every frame is sealed.
//!
//! The writer is independent of where its bytes go. A [`Sink`] may confirm each append
//! before `submit` returns (the in-memory sink of the tests and vectors), or later, from
//! a background thread (the spool). Either way a frame counts only once the sink has
//! confirmed it in full (W5, W11).

use std::collections::VecDeque;

use p256::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::slrec2::{
    frame_count_bound, open_object, ChainState, FrameSealer, HedgeSecret, Intermediates,
    Slrec2Error, Trailer, FINAL_FRAME_LEN, FRAME_HEADER_LEN, FRAME_PT_MAX_MAX, FRAME_PT_MAX_MIN,
    HEADER_LEN, MAX_OBJECT_LEN, MIN_OBJECT_LEN, STATUS_COMPLETE, STATUS_TRUNCATED, TAG_LEN,
    TYPE_DATA, TYPE_FINAL,
};

/// How many times the FINAL frame is offered to the spool, identical bytes each time,
/// before it goes to the upload stream instead (spec 9.4).
pub const FINAL_APPEND_ATTEMPTS: usize = 3;

/// What a sink has done with the frames handed to it so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Bytes appended in full and confirmed, counted from the start of the object.
    pub confirmed: u64,
    /// An append failed. Nothing submitted after it is written.
    pub failed: bool,
}

/// Where the writer's bytes go (spec 9.1: an append-only spool).
pub trait Sink {
    /// The committed bytes, handed back by [`Sink::read_back`] for the upload.
    type Body;

    /// Hands over the next frame. A synchronous sink appends it before returning; an
    /// asynchronous one queues it and reports through [`Sink::progress`].
    fn submit(&mut self, frame: Vec<u8>);

    /// Progress so far, without waiting.
    fn progress(&mut self) -> Progress;

    /// Waits until every submitted frame is confirmed or has failed.
    fn settle(&mut self) -> Progress;

    /// Appends synchronously. Used only after [`Sink::settle`], for the FINAL frame.
    fn append(&mut self, bytes: &[u8]) -> bool;

    /// Truncates the sink to `len`, checks the length and makes it durable (W8).
    fn restore(&mut self, len: u64) -> bool;

    /// Streams bytes `[0..len)` into `hasher` and returns them as the upload body, or
    /// `None` if they cannot be read (W8, W12).
    fn read_back(&mut self, len: u64, hasher: &mut Sha256) -> Option<Self::Body>;

    /// Asks the sink to make what it holds durable, after a timer flush (W13).
    fn make_durable(&mut self) {}
}

/// Why spool capacity was refused (spec 9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRefusal {
    /// The session's identity is at its own cap `P`.
    IdentityCap,
    /// The aggregate cap `S` is exhausted.
    AggregateCap,
}

/// Spool capacity beyond the share reserved at admission (spec 9.7).
pub trait Grants {
    /// Bytes already reserved for this object (the guaranteed share `G_min`).
    fn reserved(&self) -> u64;
    /// Reserves `bytes` more, or refuses.
    fn grant(&mut self, bytes: u64) -> Result<(), GrantRefusal>;
}

/// No capacity accounting: every grant succeeds.
pub struct Unlimited;

impl Grants for Unlimited {
    fn reserved(&self) -> u64 {
        0
    }
    fn grant(&mut self, _bytes: u64) -> Result<(), GrantRefusal> {
        Ok(())
    }
}

/// Why the writer stopped sealing DATA frames (spec 9.3). The trailer records only
/// that the object is a prefix; the Gateway uses the cause to decide what happens to
/// the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCause {
    /// The object reached its own budget `B` (W3).
    Budget,
    /// Spool capacity was refused.
    Spool(GrantRefusal),
    /// A spool append failed (W8, W11).
    SinkFailure,
    /// Capture of the session failed in some other way.
    CaptureFailure,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("the CSPRNG reported an error; refusing to record")]
    Rng,
    #[error("{0}")]
    Format(#[from] Slrec2Error),
    #[error("frame_pt_max or the object budget is out of range")]
    Params,
}

/// The per-object parameters (spec 9.1, 9.8).
#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub frame_pt_max: u32,
    pub budget: u64,
}

impl Params {
    pub fn validate(&self) -> bool {
        (FRAME_PT_MAX_MIN..=FRAME_PT_MAX_MAX).contains(&self.frame_pt_max)
            && (MIN_OBJECT_LEN..=MAX_OBJECT_LEN).contains(&self.budget)
    }
}

/// The 32 bytes `G` of spec 6.2: drawn from the CSPRNG, or injected by the vectors.
pub enum Randomness {
    Os,
    /// Only the conformance vectors inject `G`; every recording draws it.
    Injected([u8; 32]),
}

/// The writer's state after a given frame: what `committed` becomes once the sink
/// confirms that frame.
#[derive(Clone)]
struct State {
    len: u64,
    data_frames: u64,
    pt_len: u64,
    chain: ChainState,
    hash: Sha256,
}

impl State {
    fn empty() -> Self {
        Self {
            len: 0,
            data_frames: 0,
            pt_len: 0,
            chain: ChainState::new(),
            hash: Sha256::new(),
        }
    }
}

/// The outcome of [`Writer::finish`].
pub enum Finished<B> {
    /// A well-formed object: `body` (the committed bytes, read back and checked against
    /// the running digest) followed by `fin`.
    Object(FinishedObject<B>),
    /// No well-formed object exists (W2, or W8 when the read-back fails).
    Failed,
}

pub struct FinishedObject<B> {
    pub body: B,
    pub body_len: u64,
    pub fin: [u8; FINAL_FRAME_LEN],
    /// The FINAL frame is also in the spool, after `body`.
    pub fin_in_sink: bool,
    pub status: u8,
    pub pt_len: u64,
    pub chain_count: u64,
    pub chain_head: [u8; 32],
    /// SHA-256 over `body || fin`, the bytes that are uploaded (W12).
    pub content_digest: [u8; 32],
}

impl<B> FinishedObject<B> {
    pub fn byte_len(&self) -> u64 {
        self.body_len + FINAL_FRAME_LEN as u64
    }
}

pub struct Writer<S: Sink, G: Grants> {
    sink: S,
    grants: G,
    sealer: Option<FrameSealer>,
    frame_pt_max: usize,
    budget: u64,
    reserved: u64,
    committed: State,
    in_flight: VecDeque<State>,
    pending: Zeroizing<Vec<u8>>,
    stopped: Option<StopCause>,
    sink_failed: bool,
    intermediates: Option<Intermediates>,
}

impl<S: Sink, G: Grants> Writer<S, G> {
    /// `open` of spec 9.5. Draws `G` (or takes the injected value), derives the keys,
    /// and hands the header to the sink. The caller has already admitted the session to
    /// the spool; `grants` carries that reservation.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        customer_key: &PublicKey,
        recording_id: &str,
        params: Params,
        hedge: &HedgeSecret,
        randomness: Randomness,
        counter: u64,
        sink: S,
        grants: G,
        keep_intermediates: bool,
    ) -> Result<Self, OpenError> {
        if !params.validate() {
            return Err(OpenError::Params);
        }
        let mut g = Zeroizing::new([0u8; 32]);
        match randomness {
            Randomness::Os => getrandom::fill(&mut g[..]).map_err(|_| OpenError::Rng)?,
            Randomness::Injected(bytes) => g.copy_from_slice(&bytes),
        }
        let opened = open_object(
            customer_key,
            params.frame_pt_max,
            hedge,
            &g,
            recording_id,
            counter,
            keep_intermediates,
        )?;
        let reserved = grants.reserved();
        let mut w = Self {
            sink,
            grants,
            sealer: Some(opened.sealer),
            frame_pt_max: params.frame_pt_max as usize,
            budget: params.budget,
            reserved,
            committed: State::empty(),
            in_flight: VecDeque::new(),
            pending: Zeroizing::new(Vec::new()),
            stopped: None,
            sink_failed: false,
            intermediates: opened.intermediates,
        };
        // The header and the FINAL frame are covered by the admission share
        // (`G_min >= HEADER_LEN + FINAL_FRAME_LEN`); ask for anything beyond it.
        let header_need = (HEADER_LEN + FINAL_FRAME_LEN) as u64;
        if header_need > w.reserved {
            if let Err(r) = w.grants.grant(header_need - w.reserved) {
                // Nothing to write the object into: the sink never sees a header, and
                // `finish` reports no object.
                w.stopped = Some(StopCause::Spool(r));
                return Ok(w);
            }
            w.reserved = header_need;
        }
        let mut after = State::empty();
        after.len = HEADER_LEN as u64;
        after.hash.update(opened.header);
        w.in_flight.push_back(after);
        w.sink.submit(opened.header.to_vec());
        w.poll();
        Ok(w)
    }

    pub fn intermediates(&self) -> Option<&Intermediates> {
        self.intermediates.as_ref()
    }

    pub fn stop_cause(&self) -> Option<StopCause> {
        self.stopped
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    /// Plaintext buffered but not yet sealed.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// `push(record)` of spec 9.5: buffers one LF-terminated payload record and seals
    /// every full frame.
    pub fn push(&mut self, record: &[u8]) {
        self.poll();
        if self.stopped.is_some() {
            return;
        }
        self.pending.extend_from_slice(record);
        while self.pending.len() >= self.frame_pt_max && self.stopped.is_none() {
            let p = self.take(self.frame_pt_max);
            self.seal_data(&p);
        }
    }

    /// `timer_flush()` of spec 9.5 (W13): seals the buffered plaintext as a short frame
    /// if one frame of slack under the frame-count bound remains afterwards. Returns
    /// whether a frame was sealed.
    pub fn timer_flush(&mut self) -> bool {
        self.poll();
        let mut sealed = false;
        if self.stopped.is_none() && !self.pending.is_empty() {
            let tip = self.tip();
            if tip.data_frames + 2 <= frame_count_bound(tip.pt_len + self.pending.len() as u64) {
                let n = self.pending.len();
                let p = self.take(n);
                self.seal_data(&p);
                sealed = true;
            }
        }
        // What is committed so far goes to disk even when nothing new was sealed: the
        // sink makes durable whatever it has not yet.
        self.sink.make_durable();
        sealed
    }

    /// `capture_failed()` of spec 9.5: seals what was already captured, then stops.
    pub fn capture_failed(&mut self) {
        self.flush_pending();
        self.truncate(StopCause::CaptureFailure);
    }

    /// `finish()` of spec 9.5, from the end of the session to the bytes to upload. With
    /// an asynchronous sink this blocks until the spool has settled, so it runs off the
    /// async executor. The sink and the capacity grants come back too: the body may
    /// still be in the spool, and its bytes stay reserved until the spool is deleted.
    pub fn finish(mut self) -> (Finished<S::Body>, S, G) {
        let finished = self.finish_inner();
        let Writer { sink, grants, .. } = self;
        (finished, sink, grants)
    }

    fn finish_inner(&mut self) -> Finished<S::Body> {
        self.flush_pending();
        let settled = self.sink.settle();
        self.sync(settled);
        self.pending.zeroize();
        let Some(sealer) = self.sealer.take() else {
            return Finished::Failed;
        };
        if self.committed.len < HEADER_LEN as u64 {
            // W2: the header never reached the spool, so there is no object.
            return Finished::Failed;
        }
        // W8: back to the committed boundary, or salvage what is committed.
        let salvaging = self.sink_failed && !self.sink.restore(self.committed.len);
        let status = if self.stopped.is_some() {
            STATUS_TRUNCATED
        } else {
            STATUS_COMPLETE
        };
        let trailer = Trailer {
            status,
            pt_len: self.committed.pt_len,
            chain_count: self.committed.chain.count(),
            chain_head: self.committed.chain.head(),
        };
        let mut fin = [0u8; FINAL_FRAME_LEN];
        fin.copy_from_slice(&sealer.seal(
            self.committed.data_frames,
            TYPE_FINAL,
            &trailer.encode(),
        ));
        // W9: the data key is erased once the FINAL frame is sealed.
        drop(sealer);

        let mut fin_in_sink = false;
        if !salvaging {
            for _ in 0..FINAL_APPEND_ATTEMPTS {
                if self.sink.append(&fin) {
                    fin_in_sink = true;
                    break;
                }
                if !self.sink.restore(self.committed.len) {
                    // Unrestorable: salvage, with the FINAL frame in the upload only.
                    break;
                }
            }
        }
        let mut hasher = Sha256::new();
        let Some(body) = self.sink.read_back(self.committed.len, &mut hasher) else {
            return Finished::Failed;
        };
        if hasher.finalize() != self.committed.hash.clone().finalize() {
            return Finished::Failed;
        }
        let mut digest = self.committed.hash.clone();
        digest.update(fin);
        Finished::Object(FinishedObject {
            body,
            body_len: self.committed.len,
            fin,
            fin_in_sink,
            status,
            pt_len: trailer.pt_len,
            chain_count: trailer.chain_count,
            chain_head: trailer.chain_head,
            content_digest: digest.finalize().into(),
        })
    }

    fn tip(&self) -> &State {
        self.in_flight.back().unwrap_or(&self.committed)
    }

    fn take(&mut self, n: usize) -> Zeroizing<Vec<u8>> {
        let rest = Zeroizing::new(self.pending[n..].to_vec());
        let mut head = std::mem::replace(&mut self.pending, rest);
        head.truncate(n);
        head
    }

    fn flush_pending(&mut self) {
        self.poll();
        while !self.pending.is_empty() && self.stopped.is_none() {
            let n = self.pending.len().min(self.frame_pt_max);
            let p = self.take(n);
            self.seal_data(&p);
        }
    }

    fn truncate(&mut self, cause: StopCause) {
        self.stopped.get_or_insert(cause);
        self.pending.zeroize();
        self.pending.clear();
    }

    fn poll(&mut self) {
        let p = self.sink.progress();
        self.sync(p);
    }

    /// Commits every frame the sink has confirmed; on a sink failure discards the
    /// frames still in flight and truncates (W5, W11).
    fn sync(&mut self, p: Progress) {
        while self.in_flight.front().is_some_and(|s| s.len <= p.confirmed) {
            self.committed = self.in_flight.pop_front().expect("checked above");
        }
        if p.failed && !self.sink_failed {
            self.sink_failed = true;
            self.in_flight.clear();
            self.truncate(StopCause::SinkFailure);
        }
    }

    /// `seal_data(p)` of spec 9.5.
    fn seal_data(&mut self, p: &[u8]) {
        if self.stopped.is_some() || self.sealer.is_none() {
            return;
        }
        let tip_len = self.tip().len;
        let overhead = (FINAL_FRAME_LEN + FRAME_HEADER_LEN + TAG_LEN) as u64;
        let room = self.budget.saturating_sub(tip_len).saturating_sub(overhead);
        if p.len() as u64 > room {
            // W3: seal the longest prefix that fits, then stop.
            if room >= 1 {
                self.seal_data(&p[..room as usize]);
            }
            self.truncate(StopCause::Budget);
            return;
        }
        let frame_len = (FRAME_HEADER_LEN + p.len() + TAG_LEN) as u64;
        let need = (tip_len + frame_len + FINAL_FRAME_LEN as u64).saturating_sub(self.reserved);
        if need > 0 {
            if let Err(r) = self.grants.grant(need) {
                self.truncate(StopCause::Spool(r));
                return;
            }
            self.reserved += need;
        }
        let tip = self.tip().clone();
        let frame =
            self.sealer
                .as_ref()
                .expect("checked above")
                .seal(tip.data_frames, TYPE_DATA, p);
        let mut after = tip;
        after.len += frame.len() as u64;
        after.data_frames += 1;
        after.pt_len += p.len() as u64;
        after.chain.absorb(p);
        after.hash.update(&frame);
        self.in_flight.push_back(after);
        self.sink.submit(frame);
        self.poll();
    }
}

/// How a [`VecSink`] append fails (spec 16.2 `sink_failures`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureMode {
    /// The sink is left unchanged.
    Refused,
    /// Half the bytes are written; the restore succeeds.
    Partial,
    /// Half the bytes are written; the restore fails; the read-back succeeds.
    Unrestorable,
    /// As `Unrestorable`, and the read-back also fails.
    Unreadable,
}

/// Makes the `append`-th append (1-based, the header included) fail `count` times in a
/// row.
#[derive(Debug, Clone, Copy)]
pub struct InjectedFailure {
    pub append: usize,
    pub mode: FailureMode,
    pub count: usize,
}

/// An in-memory sink that confirms every append before returning, with optional
/// injected failures. The test vectors' writer runs on it.
#[derive(Default)]
pub struct VecSink {
    buf: Vec<u8>,
    confirmed: u64,
    appends: usize,
    failures: Vec<InjectedFailure>,
    failed: bool,
    broken: Option<FailureMode>,
}

impl VecSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_failures(failures: Vec<InjectedFailure>) -> Self {
        Self {
            failures,
            ..Self::default()
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    fn do_append(&mut self, bytes: &[u8]) -> bool {
        self.appends += 1;
        let n = self.appends;
        let hit = self
            .failures
            .iter()
            .find(|f| f.append <= n && n < f.append + f.count)
            .map(|f| f.mode);
        match hit {
            None => {
                self.buf.extend_from_slice(bytes);
                true
            }
            Some(mode) => {
                if mode != FailureMode::Refused {
                    self.buf.extend_from_slice(&bytes[..bytes.len() / 2]);
                }
                if matches!(mode, FailureMode::Unrestorable | FailureMode::Unreadable) {
                    self.broken = Some(mode);
                }
                false
            }
        }
    }
}

impl Sink for VecSink {
    type Body = Vec<u8>;

    fn submit(&mut self, frame: Vec<u8>) {
        if self.failed {
            return;
        }
        if self.do_append(&frame) {
            self.confirmed = self.buf.len() as u64;
        } else {
            self.failed = true;
        }
    }

    fn progress(&mut self) -> Progress {
        Progress {
            confirmed: self.confirmed,
            failed: self.failed,
        }
    }

    fn settle(&mut self) -> Progress {
        self.progress()
    }

    fn append(&mut self, bytes: &[u8]) -> bool {
        let ok = self.do_append(bytes);
        if ok {
            self.confirmed = self.buf.len() as u64;
        }
        ok
    }

    fn restore(&mut self, len: u64) -> bool {
        if self.broken.is_some() {
            return false;
        }
        self.buf.truncate(len as usize);
        self.confirmed = self.buf.len() as u64;
        self.buf.len() as u64 == len
    }

    fn read_back(&mut self, len: u64, hasher: &mut Sha256) -> Option<Vec<u8>> {
        if self.broken == Some(FailureMode::Unreadable) {
            return None;
        }
        let body = self.buf.get(..len as usize)?.to_vec();
        hasher.update(&body);
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::super::reader::{self, Authenticity, CpRecord, Keyring, Structure};
    use super::super::slrec2;
    use super::*;
    use p256::elliptic_curve::Generate;

    const RID: &str = "rec-1";

    fn records() -> Vec<Vec<u8>> {
        let mut r = vec![format!(
            "{{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1,\"sessionlayer\":{{\"recording_id\":\"{RID}\",\"session_id\":\"s\"}}}}\n"
        )
        .into_bytes()];
        for i in 0..60 {
            r.push(format!("[{i}.5,\"o\",\"line {i} {}\"]\n", "x".repeat(300)).into_bytes());
        }
        r
    }

    struct Run {
        key: p256::SecretKey,
        object: Option<Vec<u8>>,
        record: Option<CpRecord>,
        stop: Option<StopCause>,
    }

    fn run_with<S: Sink<Body = Vec<u8>>, G: Grants>(
        sink: S,
        grants: G,
        budget: u64,
        drive: impl FnOnce(&mut Writer<S, G>, &[Vec<u8>]),
    ) -> Run {
        let key = p256::SecretKey::generate();
        let mut w = Writer::open(
            &key.public_key(),
            RID,
            Params {
                frame_pt_max: 4096,
                budget,
            },
            &HedgeSecret::from_bytes([7; 32]),
            Randomness::Os,
            0,
            sink,
            grants,
            false,
        )
        .unwrap();
        drive(&mut w, &records());
        let stop = w.stop_cause();
        let (finished, _, _) = w.finish();
        match finished {
            Finished::Object(o) => {
                let mut object = o.body.clone();
                object.extend_from_slice(&o.fin);
                assert_eq!(o.byte_len(), object.len() as u64);
                assert_eq!(<[u8; 32]>::from(Sha256::digest(&object)), o.content_digest);
                let record = CpRecord {
                    id: RID.into(),
                    status: if o.status == STATUS_COMPLETE {
                        "finalized"
                    } else {
                        "truncated"
                    }
                    .into(),
                    size_bytes: Some(object.len() as u64),
                    content_digest: slrec2::format_sha256(&o.content_digest),
                    hash_chain_head: slrec2::format_sha256(&o.chain_head),
                    kid: slrec2::hex_lower(&slrec2::kid(&key.public_key())),
                    container_format: Some("slrec2".into()),
                };
                Run {
                    key,
                    object: Some(object),
                    record: Some(record),
                    stop,
                }
            }
            Finished::Failed => Run {
                key,
                object: None,
                record: None,
                stop,
            },
        }
    }

    fn run(sink: VecSink, budget: u64) -> Run {
        run_with(sink, Unlimited, budget, |w, recs| {
            for r in recs {
                w.push(r);
            }
        })
    }

    fn read(r: &Run) -> reader::Outcome {
        let mut ring = Keyring::new();
        ring.insert(r.key.clone());
        reader::read(r.object.as_ref().unwrap(), &ring, r.record.as_ref())
    }

    fn assert_anchored_prefix(r: &Run, what: &str) {
        let out = read(r);
        assert_eq!(out.authenticity, Authenticity::Anchored, "{what}");
        assert!(
            matches!(out.structure, Structure::Complete | Structure::Truncated),
            "{what}: {:?}",
            out.structure
        );
        let all = records().concat();
        assert!(
            all.starts_with(&out.payload),
            "{what}: P is a prefix of the session"
        );
    }

    #[test]
    fn an_unbroken_sink_yields_a_complete_anchored_object() {
        let r = run(VecSink::new(), 1 << 20);
        let out = read(&r);
        assert_eq!(out.structure, Structure::Complete);
        assert_eq!(out.authenticity, Authenticity::Anchored);
        assert_eq!(&out.payload[..], &records().concat()[..]);
        assert_eq!(out.chain_count, records().len() as u64);
        assert_eq!(r.stop, None);
    }

    /// The SLREC1 writer advanced its frame index before the append, so one failed
    /// write made every later frame undecryptable. Here a failure at any append, of
    /// any length, leaves a readable object that authenticates against its record.
    #[test]
    fn a_failed_append_at_any_position_leaves_an_anchored_prefix() {
        for mode in [FailureMode::Refused, FailureMode::Partial] {
            for append in 2..70 {
                for count in [1, 3, 99] {
                    let r = run(
                        VecSink::with_failures(vec![InjectedFailure {
                            append,
                            mode,
                            count,
                        }]),
                        1 << 20,
                    );
                    assert!(r.object.is_some(), "{mode:?} at {append} x{count}");
                    assert_anchored_prefix(&r, &format!("{mode:?} at {append} x{count}"));
                }
            }
        }
    }

    #[test]
    fn a_data_append_failure_truncates_at_the_committed_frame() {
        // Append 1 is the header, 2 is DATA frame 0, 3 is DATA frame 1.
        let r = run(
            VecSink::with_failures(vec![InjectedFailure {
                append: 3,
                mode: FailureMode::Partial,
                count: 1,
            }]),
            1 << 20,
        );
        let out = read(&r);
        assert_eq!(out.structure, Structure::Truncated);
        assert_eq!(out.data_frames, 1);
        assert_eq!(out.payload.len(), 4096);
        assert_eq!(r.stop, Some(StopCause::SinkFailure));
    }

    #[test]
    fn an_unrestorable_sink_is_salvaged_from_the_committed_prefix() {
        for append in 2..70 {
            let r = run(
                VecSink::with_failures(vec![InjectedFailure {
                    append,
                    mode: FailureMode::Unrestorable,
                    count: 1,
                }]),
                1 << 20,
            );
            assert_anchored_prefix(&r, &format!("unrestorable at {append}"));
        }
    }

    #[test]
    fn an_unreadable_prefix_or_a_lost_header_leaves_no_object() {
        let r = run(
            VecSink::with_failures(vec![InjectedFailure {
                append: 3,
                mode: FailureMode::Unreadable,
                count: 1,
            }]),
            1 << 20,
        );
        assert!(r.object.is_none());
        let r = run(
            VecSink::with_failures(vec![InjectedFailure {
                append: 1,
                mode: FailureMode::Refused,
                count: 1,
            }]),
            1 << 20,
        );
        assert!(r.object.is_none(), "no header, no object (W2)");
    }

    #[test]
    fn the_final_frame_is_retried_then_streamed_and_never_resealed() {
        let clean = run(VecSink::new(), 1 << 20);
        let n_appends = 2 + read(&clean).data_frames as usize;
        for count in [1, 2, 3, 10] {
            let r = run(
                VecSink::with_failures(vec![InjectedFailure {
                    append: n_appends,
                    mode: FailureMode::Refused,
                    count,
                }]),
                1 << 20,
            );
            let out = read(&r);
            assert_eq!(out.structure, Structure::Complete, "FINAL refused x{count}");
            assert_eq!(out.authenticity, Authenticity::Anchored);
        }
    }

    #[test]
    fn the_budget_is_never_exceeded_and_truncation_fills_it() {
        let budgets = (MIN_OBJECT_LEN..MIN_OBJECT_LEN + 300)
            .step_by(7)
            .chain((MIN_OBJECT_LEN + 4000..MIN_OBJECT_LEN + 13_000).step_by(389));
        for budget in budgets {
            let r = run(VecSink::new(), budget);
            let len = r.object.as_ref().unwrap().len() as u64;
            assert!(len <= budget, "budget {budget}: {len}");
            let out = read(&r);
            assert_eq!(out.authenticity, Authenticity::Anchored, "budget {budget}");
            if out.structure == Structure::Truncated {
                assert!(
                    len + 21 >= budget,
                    "budget {budget}: fill reaches within one frame overhead"
                );
                assert_eq!(r.stop, Some(StopCause::Budget));
            }
        }
    }

    #[test]
    fn timer_flushes_stop_at_the_frame_count_bound() {
        let mut flushes = 0u64;
        let r = run_with(VecSink::new(), Unlimited, 1 << 26, |w, _| {
            for _ in 0..70_000 {
                w.push(b"y");
                flushes += u64::from(w.timer_flush());
            }
            w.push(b"\n");
        });
        assert!(flushes <= 65_536 + 17, "{flushes}");
        let out = read(&r);
        assert_eq!(out.structure, Structure::Complete);
        assert_eq!(out.payload.len(), 70_001);
    }

    #[test]
    fn a_capture_failure_keeps_what_was_already_captured() {
        let recs = records();
        let r = run_with(VecSink::new(), Unlimited, 1 << 20, |w, recs| {
            for r in &recs[..5] {
                w.push(r);
            }
            w.capture_failed();
            for r in &recs[5..] {
                w.push(r);
            }
        });
        let out = read(&r);
        assert_eq!(out.structure, Structure::Truncated);
        assert_eq!(&out.payload[..], &recs[..5].concat()[..]);
        assert_eq!(r.stop, Some(StopCause::CaptureFailure));
    }

    struct Capped(u64, u64);

    impl Grants for Capped {
        fn reserved(&self) -> u64 {
            self.0
        }
        fn grant(&mut self, bytes: u64) -> Result<(), GrantRefusal> {
            if self.0 + bytes > self.1 {
                return Err(GrantRefusal::IdentityCap);
            }
            self.0 += bytes;
            Ok(())
        }
    }

    #[test]
    fn a_refused_grant_truncates_within_the_grant() {
        let cap = 10_000;
        let r = run_with(VecSink::new(), Capped(1024, cap), 1 << 20, |w, recs| {
            for r in recs {
                w.push(r);
            }
        });
        assert!(r.object.as_ref().unwrap().len() as u64 <= cap);
        let out = read(&r);
        assert_eq!(out.structure, Structure::Truncated);
        assert_eq!(out.authenticity, Authenticity::Anchored);
        assert_eq!(r.stop, Some(StopCause::Spool(GrantRefusal::IdentityCap)));
    }

    /// A sink that confirms appends only when told to, like the spool's writer thread,
    /// and fails the `fail_at`-th append.
    struct LateSink {
        inner: VecSink,
        queue: VecDeque<Vec<u8>>,
        fail_at: usize,
        seen: usize,
        failed: bool,
    }

    impl LateSink {
        fn release(&mut self, n: usize) {
            for _ in 0..n {
                let Some(f) = self.queue.pop_front() else {
                    return;
                };
                self.seen += 1;
                if self.failed {
                    continue;
                }
                if self.seen == self.fail_at {
                    self.failed = true;
                    let half = f.len() / 2;
                    self.inner.buf.extend_from_slice(&f[..half]);
                } else {
                    self.inner.buf.extend_from_slice(&f);
                    self.inner.confirmed = self.inner.buf.len() as u64;
                }
            }
        }
    }

    impl Sink for LateSink {
        type Body = Vec<u8>;
        fn submit(&mut self, frame: Vec<u8>) {
            self.queue.push_back(frame);
            if self.queue.len() > 4 {
                self.release(1);
            }
        }
        fn progress(&mut self) -> Progress {
            Progress {
                confirmed: self.inner.confirmed,
                failed: self.failed,
            }
        }
        fn settle(&mut self) -> Progress {
            self.release(usize::MAX);
            self.progress()
        }
        fn append(&mut self, bytes: &[u8]) -> bool {
            self.inner.append(bytes)
        }
        fn restore(&mut self, len: u64) -> bool {
            self.inner.restore(len)
        }
        fn read_back(&mut self, len: u64, hasher: &mut Sha256) -> Option<Vec<u8>> {
            self.inner.read_back(len, hasher)
        }
    }

    /// W11: frames sealed after the one that failed are discarded with it, and the
    /// FINAL frame lands at the committed count, never at a speculative one.
    #[test]
    fn an_asynchronous_failure_discards_the_frames_in_flight() {
        // The FINAL frame goes through the synchronous `append`; fail each queued one:
        // the header (append 1) and every DATA frame after it.
        let data_frames = read(&run(VecSink::new(), 1 << 20)).data_frames as usize;
        assert!(data_frames >= 4);
        for fail_at in 2..2 + data_frames {
            let sink = LateSink {
                inner: VecSink::new(),
                queue: VecDeque::new(),
                fail_at,
                seen: 0,
                failed: false,
            };
            let r = run_with(sink, Unlimited, 1 << 20, |w, recs| {
                for r in recs {
                    w.push(r);
                }
            });
            let out = read(&r);
            assert_eq!(
                out.authenticity,
                Authenticity::Anchored,
                "fail at {fail_at}"
            );
            assert_eq!(out.structure, Structure::Truncated, "fail at {fail_at}");
            assert_eq!(out.data_frames, (fail_at - 2) as u64, "fail at {fail_at}");
        }
    }

    #[test]
    fn out_of_range_params_are_refused_before_any_key_is_derived() {
        let key = p256::SecretKey::generate();
        let r = Writer::open(
            &key.public_key(),
            RID,
            Params {
                frame_pt_max: 4095,
                budget: 1 << 20,
            },
            &HedgeSecret::from_bytes([0; 32]),
            Randomness::Os,
            0,
            VecSink::new(),
            Unlimited,
            false,
        );
        assert_eq!(r.err(), Some(OpenError::Params));
    }
}
