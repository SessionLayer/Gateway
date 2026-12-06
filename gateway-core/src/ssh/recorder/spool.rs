//! The recording spool (spec 9.7): capacity accounting with a per-identity cap and an
//! aggregate cap, a small shared pool of writer threads fed through bounded queues,
//! the spool file itself, and the start-up sweep of files a previous process left.
//!
//! A recording starts in memory and moves to its spool file once it passes
//! `spool_memory_threshold_bytes`. The file is created before the session starts, so
//! nothing on the byte path ever opens a file, and its writes happen on a spool
//! thread, so nothing on the byte path waits for the disk unless that thread's queue
//! is full (back-pressure instead of unbounded memory).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use super::writer::{GrantRefusal, Grants, Progress, Sink};

/// Spool file names: `slrec2-<32 hex>.spool`. The sweep removes only names of this
/// form.
const SPOOL_PREFIX: &str = "slrec2-";
const SPOOL_SUFFIX: &str = ".spool";

/// Spool writer threads per Gateway, and queued jobs per thread.
pub const SPOOL_THREADS: usize = 2;
pub const SPOOL_QUEUE_JOBS: usize = 256;

/// The capacity limits of spec 9.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoolCaps {
    /// `S`: bytes all spooled objects together may occupy.
    pub aggregate: u64,
    /// `P`: bytes the live recordings of one identity may occupy.
    pub per_identity: u64,
    /// `G_min`: the share reserved for every recording at admission.
    pub guaranteed: u64,
}

/// A refused admission (spec 9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmitRefusal {
    /// The identity has used up its own cap.
    IdentityCap,
    /// The aggregate cap is exhausted, by the combined use of several identities.
    AggregateCap,
    /// The spool volume itself lacks the room for the new session's share and one more
    /// kept free.
    Volume,
}

/// Bytes an unprivileged writer can still use on the volume that holds `dir`, or
/// `None` where that cannot be read.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        let s = rustix::fs::statvfs(dir).ok()?;
        Some(s.f_bavail.saturating_mul(s.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// The caps in force on a spool volume with `free` bytes available (spec 9.7: `S`
/// SHOULD leave headroom below the free space). One guaranteed share always stays free
/// for everything else on the volume, such as the Gateway's identity, so `S` is at most
/// `free - G_min` and `P` at most half of that. Refuses a volume too small for two
/// shares plus the one kept free.
pub fn caps_for_volume(caps: SpoolCaps, free: Option<u64>) -> Result<SpoolCaps, String> {
    let Some(free) = free else {
        return Ok(caps);
    };
    let room = free.saturating_sub(caps.guaranteed);
    if room >= caps.aggregate {
        return Ok(caps);
    }
    let per_identity = caps.per_identity.min(room / 2);
    if per_identity < caps.guaranteed {
        return Err(format!(
            "the recording spool volume has {free} bytes free; it needs at least {} (three times spool_guaranteed_bytes)",
            caps.guaranteed.saturating_mul(3)
        ));
    }
    Ok(SpoolCaps {
        aggregate: room,
        per_identity,
        guaranteed: caps.guaranteed,
    })
}

type FreeSpace = Box<dyn Fn() -> Option<u64> + Send + Sync>;

#[derive(Default)]
struct PoolState {
    used: u64,
    by_identity: HashMap<String, u64>,
}

/// Spool capacity, shared by every recording on the Gateway.
pub struct SpoolPool {
    caps: SpoolCaps,
    state: Mutex<PoolState>,
    free_space: Option<FreeSpace>,
}

impl SpoolPool {
    pub fn new(caps: SpoolCaps) -> Arc<Self> {
        Arc::new(Self {
            caps,
            state: Mutex::new(PoolState::default()),
            free_space: None,
        })
    }

    /// As `new`, and admission also needs `free_space()` to show room on the volume for
    /// the new session's share plus one more kept free. Accounting alone cannot see
    /// what else uses the volume.
    pub fn with_free_space(
        caps: SpoolCaps,
        free_space: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            caps,
            state: Mutex::new(PoolState::default()),
            free_space: Some(Box::new(free_space)),
        })
    }

    pub fn caps(&self) -> SpoolCaps {
        self.caps
    }

    /// Bytes reserved in total, and by `identity`.
    pub fn usage(&self, identity: &str) -> (u64, u64) {
        let s = self.state.lock().expect("spool pool lock");
        (s.used, s.by_identity.get(identity).copied().unwrap_or(0))
    }

    /// Reserves the guaranteed share for a new recording of `identity`, or refuses.
    pub fn admit(self: &Arc<Self>, identity: &str) -> Result<Reservation, AdmitRefusal> {
        let g = self.caps.guaranteed;
        if let Some(free) = self.free_space.as_ref().and_then(|f| f()) {
            if free < g.saturating_mul(2) {
                return Err(AdmitRefusal::Volume);
            }
        }
        let mut s = self.state.lock().expect("spool pool lock");
        let mine = s.by_identity.get(identity).copied().unwrap_or(0);
        if mine + g > self.caps.per_identity {
            return Err(AdmitRefusal::IdentityCap);
        }
        if s.used + g > self.caps.aggregate {
            return Err(AdmitRefusal::AggregateCap);
        }
        s.used += g;
        *s.by_identity.entry(identity.to_owned()).or_insert(0) += g;
        Ok(Reservation {
            pool: self.clone(),
            identity: identity.to_owned(),
            bytes: g,
        })
    }

    fn grant(&self, identity: &str, n: u64) -> Result<(), GrantRefusal> {
        let mut s = self.state.lock().expect("spool pool lock");
        let mine = s.by_identity.get(identity).copied().unwrap_or(0);
        if mine + n > self.caps.per_identity {
            return Err(GrantRefusal::IdentityCap);
        }
        if s.used + n > self.caps.aggregate {
            return Err(GrantRefusal::AggregateCap);
        }
        s.used += n;
        *s.by_identity.entry(identity.to_owned()).or_insert(0) += n;
        Ok(())
    }

    fn release(&self, identity: &str, n: u64) {
        let mut s = self.state.lock().expect("spool pool lock");
        s.used = s.used.saturating_sub(n);
        if let Some(mine) = s.by_identity.get_mut(identity) {
            *mine = mine.saturating_sub(n);
            if *mine == 0 {
                s.by_identity.remove(identity);
            }
        }
    }
}

/// One recording's share of the spool. Its bytes return to the pool when it drops,
/// which the recorder arranges to happen once the spool file is deleted.
pub struct Reservation {
    pool: Arc<SpoolPool>,
    identity: String,
    bytes: u64,
}

impl Reservation {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Grants for Reservation {
    fn reserved(&self) -> u64 {
        self.bytes
    }

    fn grant(&mut self, bytes: u64) -> Result<(), GrantRefusal> {
        self.pool.grant(&self.identity, bytes)?;
        self.bytes += bytes;
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.pool.release(&self.identity, self.bytes);
    }
}

/// A spool file and what its writer thread has done with it.
struct SpoolFile {
    file: Mutex<File>,
    path: PathBuf,
    /// Bytes written in full, from offset 0.
    written: AtomicU64,
    failed: AtomicBool,
    #[cfg(any(test, feature = "fault-injection"))]
    appends: AtomicUsize,
}

impl SpoolFile {
    fn append_at_end(&self, bytes: &[u8]) {
        if self.failed.load(Ordering::SeqCst) {
            return;
        }
        let mut f = self.file.lock().expect("spool file lock");
        let at = self.written.load(Ordering::SeqCst);
        let r = (|| {
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(mode) = fault::on_append(&self.path, &self.appends) {
                f.seek(SeekFrom::Start(at))?;
                if mode != fault::Mode::Refused {
                    f.write_all(&bytes[..bytes.len() / 2])?;
                }
                return Err(io::Error::other("injected spool write failure"));
            }
            f.seek(SeekFrom::Start(at))?;
            f.write_all(bytes)
        })();
        match r {
            Ok(()) => {
                self.written
                    .store(at + bytes.len() as u64, Ordering::SeqCst);
            }
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "recording spool write failed");
                self.failed.store(true, Ordering::SeqCst);
            }
        }
    }

    fn sync(&self) {
        if self.failed.load(Ordering::SeqCst) {
            return;
        }
        let f = self.file.lock().expect("spool file lock");
        if let Err(e) = f.sync_data() {
            tracing::warn!(path = %self.path.display(), error = %e, "recording spool sync failed");
            self.failed.store(true, Ordering::SeqCst);
        }
    }
}

enum JobBytes {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl JobBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            JobBytes::Owned(v) => v,
            JobBytes::Shared(v) => v,
        }
    }
}

enum Job {
    Append {
        file: Arc<SpoolFile>,
        bytes: JobBytes,
    },
    Sync {
        file: Arc<SpoolFile>,
    },
    Barrier {
        reply: SyncSender<()>,
    },
}

/// The spool writer threads. A recording is pinned to one of them when it spills, so
/// its appends stay in order; each thread's queue is bounded, so a recording that
/// produces faster than the disk takes them waits instead of growing memory.
pub struct SpoolWriters {
    senders: Vec<SyncSender<Job>>,
    next: AtomicUsize,
}

impl SpoolWriters {
    pub fn start(threads: usize, queue_jobs: usize) -> io::Result<Arc<Self>> {
        let mut senders = Vec::with_capacity(threads.max(1));
        for i in 0..threads.max(1) {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(queue_jobs.max(1));
            std::thread::Builder::new()
                .name(format!("slrec-spool-{i}"))
                .spawn(move || run_writer(rx))?;
            senders.push(tx);
        }
        Ok(Arc::new(Self {
            senders,
            next: AtomicUsize::new(0),
        }))
    }

    fn assign(&self) -> SyncSender<Job> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.senders.len();
        self.senders[i].clone()
    }
}

fn run_writer(rx: Receiver<Job>) {
    while let Ok(job) = rx.recv() {
        match job {
            Job::Append { file, bytes } => file.append_at_end(bytes.as_slice()),
            Job::Sync { file } => file.sync(),
            Job::Barrier { reply } => {
                let _ = reply.send(());
            }
        }
    }
}

/// Creates a recording's spool file, before the session starts.
pub fn create_spool_file(spool_dir: Option<PathBuf>) -> io::Result<(File, PathBuf)> {
    let dir = spool_dir.unwrap_or_else(std::env::temp_dir);
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(format!("CSPRNG: {e}")))?;
    let path = dir.join(format!(
        "{SPOOL_PREFIX}{}{SPOOL_SUFFIX}",
        super::slrec2::hex_lower(&b)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    Ok((file, path))
}

/// Removes spool files a previous process left behind. Their recordings can no longer
/// be finished (the data key died with that process), and their bytes would otherwise
/// sit outside the accounting of this one. Only regular files named like spool files
/// are touched.
pub fn sweep(dir: &Path) -> usize {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(dir = %dir.display(), error = %e, "recording spool sweep could not read the spool directory");
            return 0;
        }
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let is_spool = name
            .strip_prefix(SPOOL_PREFIX)
            .and_then(|r| r.strip_suffix(SPOOL_SUFFIX))
            .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if !is_spool || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => {
                removed += 1;
                tracing::warn!(file = %entry.path().display(), "removed a recording spool file left by a previous process; that recording was not finalized");
            }
            Err(e) => {
                tracing::warn!(file = %entry.path().display(), error = %e, "could not remove a leftover recording spool file");
            }
        }
    }
    removed
}

/// The committed bytes of an object, for the upload.
pub enum SpoolBody {
    Mem(bytes::Bytes),
    /// The first `len` bytes of the spool file, through a handle on the file the
    /// writer wrote and read back, not its path: the upload reads the same inode.
    File {
        file: File,
        len: u64,
    },
}

impl SpoolBody {
    pub fn len(&self) -> u64 {
        match self {
            SpoolBody::Mem(b) => b.len() as u64,
            SpoolBody::File { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The body as one buffer.
    pub fn to_vec(&self) -> io::Result<Vec<u8>> {
        match self {
            SpoolBody::Mem(b) => Ok(b.to_vec()),
            SpoolBody::File { file, len } => {
                let mut f = file.try_clone()?;
                f.seek(SeekFrom::Start(0))?;
                let mut out = vec![0u8; usize::try_from(*len).map_err(io::Error::other)?];
                f.read_exact(&mut out)?;
                Ok(out)
            }
        }
    }
}

enum Mode {
    Mem(Vec<u8>),
    Spilled {
        worker: SyncSender<Job>,
        /// The in-memory bytes handed to the file at the spill, kept until the file
        /// confirms them, so a failed spill can still be salvaged from memory.
        retained: Option<Arc<Vec<u8>>>,
    },
}

/// A recording's spool: memory first, then its file (the [`Sink`] the writer uses).
pub struct SpoolSink {
    file: Arc<SpoolFile>,
    threshold: usize,
    writers: Arc<SpoolWriters>,
    mode: Mode,
    /// Bytes handed to the sink so far.
    submitted: u64,
    /// Set when a job could not be queued because the writer thread is gone.
    lost: bool,
}

impl SpoolSink {
    pub fn new(file: File, path: PathBuf, threshold: usize, writers: Arc<SpoolWriters>) -> Self {
        Self {
            file: Arc::new(SpoolFile {
                file: Mutex::new(file),
                path,
                written: AtomicU64::new(0),
                failed: AtomicBool::new(false),
                #[cfg(any(test, feature = "fault-injection"))]
                appends: AtomicUsize::new(0),
            }),
            threshold,
            writers,
            mode: Mode::Mem(Vec::new()),
            submitted: 0,
            lost: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.file.path
    }

    pub fn is_spilled(&self) -> bool {
        matches!(self.mode, Mode::Spilled { .. })
    }

    fn send(&mut self, job: Job) {
        if let Mode::Spilled { worker, .. } = &self.mode {
            if worker.send(job).is_err() {
                self.lost = true;
            }
        }
    }

    fn spill(&mut self) {
        let Mode::Mem(buf) = &mut self.mode else {
            return;
        };
        let buf = Arc::new(std::mem::take(buf));
        self.mode = Mode::Spilled {
            worker: self.writers.assign(),
            retained: Some(buf.clone()),
        };
        let file = self.file.clone();
        self.send(Job::Append {
            file,
            bytes: JobBytes::Shared(buf),
        });
    }
}

impl Sink for SpoolSink {
    type Body = SpoolBody;

    fn submit(&mut self, frame: Vec<u8>) {
        self.submitted += frame.len() as u64;
        match &mut self.mode {
            Mode::Mem(buf) => {
                buf.extend_from_slice(&frame);
                if buf.len() > self.threshold {
                    self.spill();
                }
            }
            Mode::Spilled { .. } => {
                let file = self.file.clone();
                self.send(Job::Append {
                    file,
                    bytes: JobBytes::Owned(frame),
                });
            }
        }
    }

    fn progress(&mut self) -> Progress {
        match &mut self.mode {
            Mode::Mem(_) => Progress {
                confirmed: self.submitted,
                failed: false,
            },
            Mode::Spilled { retained, .. } => {
                let written = self.file.written.load(Ordering::SeqCst);
                if retained.as_ref().is_some_and(|r| written >= r.len() as u64) {
                    *retained = None;
                }
                Progress {
                    confirmed: written,
                    failed: self.lost || self.file.failed.load(Ordering::SeqCst),
                }
            }
        }
    }

    fn settle(&mut self) -> Progress {
        if let Mode::Spilled { worker, .. } = &self.mode {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            if worker.send(Job::Barrier { reply: tx }).is_err() || rx.recv().is_err() {
                self.lost = true;
            }
        }
        self.progress()
    }

    fn append(&mut self, bytes: &[u8]) -> bool {
        match &mut self.mode {
            Mode::Mem(buf) => {
                buf.extend_from_slice(bytes);
                true
            }
            Mode::Spilled { .. } => {
                // Settled: no job for this file is queued, so this thread is its only
                // writer now.
                self.file.failed.store(false, Ordering::SeqCst);
                self.file.append_at_end(bytes);
                !self.file.failed.load(Ordering::SeqCst)
            }
        }
    }

    fn restore(&mut self, len: u64) -> bool {
        match &mut self.mode {
            Mode::Mem(buf) => {
                buf.truncate(len as usize);
                buf.len() as u64 == len
            }
            Mode::Spilled { .. } => {
                #[cfg(any(test, feature = "fault-injection"))]
                if fault::restore_fails(&self.file.path) {
                    return false;
                }
                let f = self.file.file.lock().expect("spool file lock");
                let ok = (|| -> io::Result<bool> {
                    // Restoring can only shorten the file: if it never held `len`
                    // bytes, the committed prefix is not on disk.
                    if f.metadata()?.len() < len {
                        return Ok(false);
                    }
                    f.set_len(len)?;
                    let now = f.metadata()?.len();
                    f.sync_data()?;
                    Ok(now == len)
                })()
                .unwrap_or(false);
                if ok {
                    self.file.written.store(len, Ordering::SeqCst);
                    self.file.failed.store(false, Ordering::SeqCst);
                }
                ok
            }
        }
    }

    fn read_back(&mut self, len: u64, hasher: &mut Sha256) -> Option<SpoolBody> {
        match &self.mode {
            Mode::Mem(buf) => {
                let body = buf.get(..usize::try_from(len).ok()?)?;
                hasher.update(body);
                Some(SpoolBody::Mem(bytes::Bytes::copy_from_slice(body)))
            }
            Mode::Spilled {
                retained: Some(r), ..
            } if len <= r.len() as u64 => {
                let body = &r[..len as usize];
                hasher.update(body);
                Some(SpoolBody::Mem(bytes::Bytes::copy_from_slice(body)))
            }
            Mode::Spilled { .. } => {
                #[cfg(any(test, feature = "fault-injection"))]
                if fault::read_back_fails(&self.file.path) {
                    return None;
                }
                let mut f = self.file.file.lock().expect("spool file lock");
                f.seek(SeekFrom::Start(0)).ok()?;
                let mut remaining = len;
                let mut buf = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = f.read(&mut buf[..want]).ok()?;
                    if n == 0 {
                        return None;
                    }
                    hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
                Some(SpoolBody::File {
                    file: f.try_clone().ok()?,
                    len,
                })
            }
        }
    }

    fn make_durable(&mut self) {
        if self.is_spilled() {
            let file = self.file.clone();
            self.send(Job::Sync { file });
        }
    }
}

impl Drop for SpoolSink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file.path);
    }
}

/// Spool write failures injected by directory, for the recorder's integration tests.
/// Compiled only with the `fault-injection` feature.
#[cfg(any(test, feature = "fault-injection"))]
pub mod fault {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        /// The write leaves the file unchanged.
        Refused,
        /// Half the bytes are written; restoring succeeds.
        Partial,
        /// Half the bytes are written and restoring fails.
        Unrestorable,
        /// As `Unrestorable`, and reading the committed bytes back fails too.
        Unreadable,
    }

    struct Plan {
        dir: PathBuf,
        append: usize,
        mode: Mode,
    }

    static PLANS: Mutex<Vec<Plan>> = Mutex::new(Vec::new());

    /// Makes the `append`-th file write (1-based) of every spool under `dir` fail.
    pub fn arm(dir: &Path, append: usize, mode: Mode) {
        PLANS.lock().unwrap().push(Plan {
            dir: dir.to_path_buf(),
            append,
            mode,
        });
    }

    fn plan_for(path: &Path) -> Option<(usize, Mode)> {
        PLANS
            .lock()
            .unwrap()
            .iter()
            .find(|p| path.starts_with(&p.dir))
            .map(|p| (p.append, p.mode))
    }

    pub(super) fn on_append(path: &Path, count: &AtomicUsize) -> Option<Mode> {
        let n = count.fetch_add(1, Ordering::SeqCst) + 1;
        plan_for(path).filter(|(k, _)| *k == n).map(|(_, m)| m)
    }

    pub(super) fn restore_fails(path: &Path) -> bool {
        plan_for(path).is_some_and(|(_, m)| matches!(m, Mode::Unrestorable | Mode::Unreadable))
    }

    pub(super) fn read_back_fails(path: &Path) -> bool {
        plan_for(path).is_some_and(|(_, m)| m == Mode::Unreadable)
    }
}

#[cfg(test)]
mod tests {
    use super::super::reader::{self, Authenticity, CpRecord, Keyring, Structure};
    use super::super::slrec2::{self, HedgeSecret};
    use super::super::writer::{Finished, Params, Randomness, Writer};
    use super::*;
    use p256::elliptic_curve::Generate;

    const MIB: u64 = 1 << 20;

    fn pool(s: u64, p: u64, g: u64) -> Arc<SpoolPool> {
        SpoolPool::new(SpoolCaps {
            aggregate: s,
            per_identity: p,
            guaranteed: g,
        })
    }

    #[test]
    fn admission_reserves_the_guaranteed_share_and_release_returns_it() {
        let pool = pool(8 * MIB, 4 * MIB, MIB);
        let a = pool.admit("alice").unwrap();
        assert_eq!(pool.usage("alice"), (MIB, MIB));
        drop(a);
        assert_eq!(pool.usage("alice"), (0, 0));
    }

    #[test]
    fn one_identity_cannot_take_more_than_its_cap() {
        let pool = pool(8 * MIB, 4 * MIB, MIB);
        let mut held: Vec<Reservation> = (0..4).map(|_| pool.admit("mallory").unwrap()).collect();
        assert_eq!(pool.admit("mallory").err(), Some(AdmitRefusal::IdentityCap));
        assert_eq!(
            held[0].grant(1).err(),
            Some(GrantRefusal::IdentityCap),
            "growth counts against the identity cap too"
        );
        // Everyone else still has the other half of the spool.
        let mut alice = pool.admit("alice").unwrap();
        alice.grant(3 * MIB).unwrap();
        assert_eq!(pool.usage("alice"), (8 * MIB, 4 * MIB));
        held.clear();
        assert_eq!(pool.usage("mallory"), (4 * MIB, 0));
    }

    #[test]
    fn several_identities_together_can_exhaust_the_aggregate() {
        let pool = pool(4 * MIB, 2 * MIB, MIB);
        let _a = pool.admit("a").unwrap();
        let _b = pool.admit("b").unwrap();
        let _c = pool.admit("c").unwrap();
        let mut d = pool.admit("d").unwrap();
        assert_eq!(pool.admit("e").err(), Some(AdmitRefusal::AggregateCap));
        assert_eq!(d.grant(1).err(), Some(GrantRefusal::AggregateCap));
    }

    #[test]
    fn the_caps_shrink_to_the_volume_and_keep_one_share_free() {
        let caps = SpoolCaps {
            aggregate: 16 << 30,
            per_identity: 4 << 30,
            guaranteed: MIB,
        };
        assert_eq!(
            caps_for_volume(caps, None),
            Ok(caps),
            "unknown: as configured"
        );
        assert_eq!(
            caps_for_volume(caps, Some(64 << 30)),
            Ok(caps),
            "room enough"
        );
        // The chart's 1 GiB volume: S = free - G_min, P = S / 2.
        let one_gib = caps_for_volume(caps, Some(1 << 30)).unwrap();
        assert_eq!(one_gib.aggregate, (1 << 30) - MIB);
        assert_eq!(one_gib.per_identity, ((1 << 30) - MIB) / 2);
        assert_eq!(one_gib.guaranteed, MIB);
        assert!(caps_for_volume(caps, Some(3 * MIB - 1)).is_err());
        let tight = caps_for_volume(caps, Some(3 * MIB)).unwrap();
        assert_eq!((tight.aggregate, tight.per_identity), (2 * MIB, MIB));
    }

    #[test]
    fn admission_fails_closed_without_room_on_the_volume() {
        let free = Arc::new(AtomicU64::new(2 * MIB));
        let seen = free.clone();
        let pool = SpoolPool::with_free_space(
            SpoolCaps {
                aggregate: 64 * MIB,
                per_identity: 32 * MIB,
                guaranteed: MIB,
            },
            move || Some(seen.load(Ordering::SeqCst)),
        );
        let held = pool.admit("alice").unwrap();
        free.store(2 * MIB - 1, Ordering::SeqCst);
        assert_eq!(pool.admit("bob").err(), Some(AdmitRefusal::Volume));
        assert_eq!(pool.usage("bob"), (MIB, 0), "a refusal reserves nothing");
        drop(held);
    }

    #[cfg(unix)]
    #[test]
    fn the_free_space_of_a_real_volume_is_read() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_bytes(dir.path()).is_some_and(|b| b > 0));
        assert_eq!(free_bytes(&dir.path().join("missing")), None);
    }

    #[test]
    fn the_sweep_removes_only_spool_files() {
        let dir = tempfile::tempdir().unwrap();
        let (f1, p1) = create_spool_file(Some(dir.path().to_path_buf())).unwrap();
        drop(f1);
        std::fs::write(dir.path().join("slrec2-not-hex.spool"), b"x").unwrap();
        std::fs::write(dir.path().join("recording-hedge.key"), b"x").unwrap();
        std::fs::create_dir(dir.path().join(format!("slrec2-{}.spool", "a".repeat(32)))).unwrap();
        assert_eq!(sweep(dir.path()), 1);
        assert!(!p1.exists());
        assert!(dir.path().join("slrec2-not-hex.spool").exists());
        assert!(dir.path().join("recording-hedge.key").exists());
    }

    struct Rec {
        key: p256::SecretKey,
        object: Option<Vec<u8>>,
        record: Option<CpRecord>,
        payload: Vec<u8>,
    }

    fn body_bytes(b: &SpoolBody) -> Vec<u8> {
        b.to_vec().unwrap()
    }

    fn record_through_spool(
        dir: &Path,
        threshold: usize,
        writers: &Arc<SpoolWriters>,
        lines: usize,
    ) -> Rec {
        let key = p256::SecretKey::generate();
        let (file, path) = create_spool_file(Some(dir.to_path_buf())).unwrap();
        let sink = SpoolSink::new(file, path.clone(), threshold, writers.clone());
        let mut w = Writer::open(
            &key.public_key(),
            "r1",
            Params {
                frame_pt_max: 4096,
                budget: 1 << 30,
            },
            &HedgeSecret::from_bytes([1; 32]),
            Randomness::Os,
            0,
            sink,
            super::super::writer::Unlimited,
            false,
        )
        .unwrap();
        let mut payload = b"{\"version\":2,\"sessionlayer\":{\"recording_id\":\"r1\"}}\n".to_vec();
        w.push(&payload.clone());
        for i in 0..lines {
            let line = format!("[{i}.0,\"o\",\"{}\"]\n", "z".repeat(500)).into_bytes();
            w.push(&line);
            payload.extend_from_slice(&line);
            if i % 50 == 0 {
                w.timer_flush();
            }
        }
        let (finished, sink, _) = w.finish();
        let rec = match finished {
            Finished::Object(o) => {
                let mut object = body_bytes(&o.body);
                object.extend_from_slice(&o.fin);
                let record = CpRecord {
                    id: "r1".into(),
                    status: if o.status == slrec2::STATUS_COMPLETE {
                        "finalized"
                    } else {
                        "truncated"
                    }
                    .into(),
                    size_bytes: Some(object.len() as u64),
                    content_digest: slrec2::format_sha256(&o.content_digest),
                    hash_chain_head: slrec2::format_sha256(&o.chain_head),
                    kid: String::new(),
                    container_format: Some("slrec2".into()),
                };
                Rec {
                    key,
                    object: Some(object),
                    record: Some(record),
                    payload,
                }
            }
            Finished::Failed => Rec {
                key,
                object: None,
                record: None,
                payload,
            },
        };
        assert!(path.exists(), "the spool lives until the sink is dropped");
        drop(sink);
        assert!(!path.exists(), "dropping the sink deletes the spool");
        rec
    }

    fn read(r: &Rec) -> reader::Outcome {
        let mut ring = Keyring::new();
        ring.insert(r.key.clone());
        reader::read(r.object.as_ref().unwrap(), &ring, r.record.as_ref())
    }

    #[test]
    fn a_spilled_recording_is_written_by_the_spool_threads_and_reads_back_complete() {
        let dir = tempfile::tempdir().unwrap();
        // One thread with a two-job queue: the recording waits for the disk instead of
        // queueing without bound.
        let writers = SpoolWriters::start(1, 2).unwrap();
        for threshold in [0, 4096, 1 << 20] {
            let r = record_through_spool(dir.path(), threshold, &writers, 2000);
            let out = read(&r);
            assert_eq!(out.structure, Structure::Complete, "threshold {threshold}");
            assert_eq!(out.authenticity, Authenticity::Anchored);
            assert_eq!(&out.payload[..], &r.payload[..]);
        }
    }

    #[test]
    fn a_spool_write_failure_truncates_to_an_anchored_prefix() {
        let writers = SpoolWriters::start(1, 4).unwrap();
        for (mode, append) in [
            (fault::Mode::Refused, 5),
            (fault::Mode::Partial, 9),
            (fault::Mode::Partial, 1),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fault::arm(dir.path(), append, mode);
            let r = record_through_spool(dir.path(), 0, &writers, 200);
            if append == 1 {
                assert!(
                    r.object.is_none(),
                    "the header never reached the spool: no object"
                );
                continue;
            }
            let out = read(&r);
            assert_eq!(out.structure, Structure::Truncated, "{mode:?} at {append}");
            assert_eq!(out.authenticity, Authenticity::Anchored);
            assert!(r.payload.starts_with(&out.payload));
        }
    }

    #[test]
    fn an_unrestorable_spool_is_salvaged_and_an_unreadable_one_fails() {
        let writers = SpoolWriters::start(1, 4).unwrap();
        let dir = tempfile::tempdir().unwrap();
        fault::arm(dir.path(), 6, fault::Mode::Unrestorable);
        let r = record_through_spool(dir.path(), 0, &writers, 200);
        let out = read(&r);
        assert_eq!(out.structure, Structure::Truncated);
        assert_eq!(out.authenticity, Authenticity::Anchored);

        let dir = tempfile::tempdir().unwrap();
        fault::arm(dir.path(), 6, fault::Mode::Unreadable);
        let r = record_through_spool(dir.path(), 0, &writers, 200);
        assert!(r.object.is_none());
    }
}
