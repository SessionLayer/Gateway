//! The recording spool (spec 9.7): capacity accounting with a per-identity cap and an
//! aggregate cap, a small shared pool of writer threads draining per-recording queues,
//! the spool file itself, and the start-up quarantine of files a previous process left.
//!
//! A recording starts in a small memory buffer and moves to its spool file once the
//! buffer passes `spool_memory_threshold_bytes` or at its first timer flush, whichever
//! comes first. The file is created before the session starts, so nothing on the byte
//! path ever opens a file. Its writes happen on a spool thread, so nothing on the byte
//! path waits for the disk: a recording whose queue outruns the disk makes only its
//! own data path wait ([`Capacity`]), instead of growing memory or blocking a runtime
//! worker.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use sha2::{Digest, Sha256};

use super::writer::{GrantRefusal, Grants, Progress, Sink};

/// Spool file names: `slrec2-<32 hex>.spool`, with a `.meta` sidecar naming the
/// recording. The start-up quarantine moves only names of this form.
const SPOOL_PREFIX: &str = "slrec2-";
const SPOOL_SUFFIX: &str = ".spool";
const META_SUFFIX: &str = ".meta";

/// Spool writer threads per Gateway.
pub const SPOOL_THREADS: usize = 2;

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
    /// Spool files a previous process left hold more than the quarantine allows; an
    /// operator has to recover and clear them first.
    Quarantine,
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

pub type FreeSpace = Box<dyn Fn() -> Option<u64> + Send + Sync>;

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
    quarantine: Option<QuarantineLimit>,
}

/// The quarantine's bound: its bytes are outside the caps, but while they exceed the
/// bound no session is admitted (fail closed).
struct QuarantineLimit {
    dir: PathBuf,
    limit: u64,
    bytes: AtomicU64,
}

impl QuarantineLimit {
    fn full(&self) -> bool {
        if self.bytes.load(Ordering::SeqCst) <= self.limit {
            return false;
        }
        // Over the bound: look again, an operator may have cleared it since.
        let now = quarantine_bytes(&self.dir);
        self.bytes.store(now, Ordering::SeqCst);
        now > self.limit
    }
}

impl SpoolPool {
    pub fn new(caps: SpoolCaps) -> Arc<Self> {
        Arc::new(Self {
            caps,
            state: Mutex::new(PoolState::default()),
            free_space: None,
            quarantine: None,
        })
    }

    /// As `new`, and admission also needs `free_space()` to show room on the volume for
    /// the new session's share plus one more kept free. Accounting alone cannot see
    /// what else uses the volume.
    pub fn with_free_space(
        caps: SpoolCaps,
        free_space: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::with_limits(caps, Some(Box::new(free_space) as FreeSpace), None)
    }

    /// As `with_free_space`, and admission is also refused while the quarantine under
    /// `spool_dir` holds more than `quarantine_limit` bytes (`quarantine_now` now).
    pub fn with_limits(
        caps: SpoolCaps,
        free_space: Option<FreeSpace>,
        quarantine: Option<(PathBuf, u64, u64)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            caps,
            state: Mutex::new(PoolState::default()),
            free_space,
            quarantine: quarantine.map(|(spool_dir, limit, now)| QuarantineLimit {
                dir: spool_dir,
                limit,
                bytes: AtomicU64::new(now),
            }),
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
        if self.quarantine.as_ref().is_some_and(QuarantineLimit::full) {
            return Err(AdmitRefusal::Quarantine);
        }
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

/// Bytes a recording may have queued for the spool threads before its data path waits
/// for them ([`Capacity`]); it waits until the queue is back down to
/// `QUEUE_LOW_BYTES`. This bounds a recording's memory, not its disk.
pub const QUEUE_HIGH_BYTES: u64 = 256 * 1024;
pub const QUEUE_LOW_BYTES: u64 = 64 * 1024;
/// Jobs a spool thread runs for one recording before it turns to the next, so one
/// recording's backlog delays another's writes by at most this many.
const TURN_JOBS: usize = 4;

enum Job {
    Append(JobBytes),
    Sync,
}

impl Job {
    fn len(&self) -> u64 {
        match self {
            Job::Append(b) => b.as_slice().len() as u64,
            Job::Sync => 0,
        }
    }
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Bytes of the queued appends, including one a thread is running.
    bytes: u64,
    /// The file is on the ready list or a thread is running its jobs.
    scheduled: bool,
    /// A thread is running one of its jobs now.
    busy: bool,
    sync_queued: bool,
}

/// A spool file, its queue of writes, and what the spool threads have done with it.
struct SpoolFile {
    file: Mutex<File>,
    path: PathBuf,
    meta: PathBuf,
    /// Bytes written in full, from offset 0.
    written: AtomicU64,
    failed: AtomicBool,
    queue: Mutex<Queue>,
    /// Signalled after every job.
    changed: Condvar,
    /// Woken when the queue drains to `QUEUE_LOW_BYTES`, or the file fails.
    drained: tokio::sync::Notify,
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
            {
                fault::delay(&self.path);
                if let Some(mode) = fault::on_append(&self.path, &self.appends) {
                    f.seek(SeekFrom::Start(at))?;
                    if mode != fault::Mode::Refused {
                        f.write_all(&bytes[..bytes.len() / 2])?;
                    }
                    return Err(io::Error::other("injected spool write failure"));
                }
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

    fn queued_bytes(&self) -> u64 {
        self.queue.lock().expect("spool queue lock").bytes
    }

    fn below_low(&self) -> bool {
        self.failed.load(Ordering::SeqCst) || self.queued_bytes() <= QUEUE_LOW_BYTES
    }
}

/// Lets a recording's data path wait for its own spool queue, never a runtime worker
/// or another recording.
pub struct Capacity(Arc<SpoolFile>);

impl Capacity {
    /// Resolves once the queue has drained to `QUEUE_LOW_BYTES`, or the spool failed.
    pub async fn wait(self) {
        loop {
            let notified = self.0.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.below_low() {
                return;
            }
            notified.await;
        }
    }

    /// As `wait`, for a thread outside the runtime.
    pub fn wait_blocking(&self) {
        let mut q = self.0.queue.lock().expect("spool queue lock");
        while q.bytes > QUEUE_LOW_BYTES && !self.0.failed.load(Ordering::SeqCst) {
            q = self.0.changed.wait(q).expect("spool queue lock");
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

#[derive(Default)]
struct Ready {
    files: Mutex<VecDeque<Arc<SpoolFile>>>,
    wake: Condvar,
    closed: AtomicBool,
}

impl Ready {
    fn push(&self, file: Arc<SpoolFile>) {
        self.files.lock().expect("spool ready lock").push_back(file);
        self.wake.notify_one();
    }

    fn pop(&self) -> Option<Arc<SpoolFile>> {
        let mut files = self.files.lock().expect("spool ready lock");
        loop {
            if let Some(f) = files.pop_front() {
                return Some(f);
            }
            if self.closed.load(Ordering::SeqCst) {
                return None;
            }
            files = self.wake.wait(files).expect("spool ready lock");
        }
    }
}

/// The spool writer threads. Every recording has its own queue; a thread takes a
/// recording that has work, runs up to `TURN_JOBS` of its jobs, and puts it back at
/// the end of the line if more remain. A recording that writes faster than the disk
/// therefore fills only its own queue, and its data path waits on that queue
/// ([`Capacity`]); nothing here blocks the producer.
pub struct SpoolWriters {
    ready: Arc<Ready>,
}

impl SpoolWriters {
    pub fn start(threads: usize) -> io::Result<Arc<Self>> {
        let ready = Arc::new(Ready::default());
        for i in 0..threads.max(1) {
            let ready = ready.clone();
            std::thread::Builder::new()
                .name(format!("slrec-spool-{i}"))
                .spawn(move || run_writer(&ready))?;
        }
        Ok(Arc::new(Self { ready }))
    }

    fn enqueue(&self, file: &Arc<SpoolFile>, job: Job) {
        let schedule = {
            let mut q = file.queue.lock().expect("spool queue lock");
            if matches!(job, Job::Sync) {
                if q.sync_queued {
                    return;
                }
                q.sync_queued = true;
            }
            q.bytes += job.len();
            q.jobs.push_back(job);
            !std::mem::replace(&mut q.scheduled, true)
        };
        if schedule {
            self.ready.push(file.clone());
        }
    }
}

impl Drop for SpoolWriters {
    fn drop(&mut self) {
        self.ready.closed.store(true, Ordering::SeqCst);
        self.ready.wake.notify_all();
    }
}

fn run_writer(ready: &Ready) {
    while let Some(file) = ready.pop() {
        for _ in 0..TURN_JOBS {
            let job = {
                let mut q = file.queue.lock().expect("spool queue lock");
                let Some(job) = q.jobs.pop_front() else { break };
                q.busy = true;
                job
            };
            let len = job.len();
            let sync = matches!(job, Job::Sync);
            match job {
                Job::Append(bytes) => file.append_at_end(bytes.as_slice()),
                Job::Sync => file.sync(),
            }
            let mut q = file.queue.lock().expect("spool queue lock");
            q.busy = false;
            q.bytes -= len;
            if sync {
                q.sync_queued = false;
            }
            let low = q.bytes <= QUEUE_LOW_BYTES || file.failed.load(Ordering::SeqCst);
            drop(q);
            file.changed.notify_all();
            if low {
                file.drained.notify_waiters();
            }
        }
        let more = {
            let mut q = file.queue.lock().expect("spool queue lock");
            if q.jobs.is_empty() {
                q.scheduled = false;
            }
            q.scheduled
        };
        if more {
            ready.push(file);
        } else {
            file.changed.notify_all();
            file.drained.notify_waiters();
        }
    }
}

/// What a recording's spool file is for, in its `.meta` sidecar, so a file that
/// outlives its process names the recording it holds.
#[derive(serde::Serialize, serde::Deserialize)]
struct SpoolMeta {
    recording_id: String,
    session_id: String,
}

/// Creates a recording's spool file and its sidecar, before the session starts.
pub fn create_spool_file(
    spool_dir: Option<PathBuf>,
    recording_id: &str,
    session_id: &str,
) -> io::Result<(File, PathBuf)> {
    let dir = spool_dir.unwrap_or_else(std::env::temp_dir);
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(format!("CSPRNG: {e}")))?;
    let stem = format!("{SPOOL_PREFIX}{}", super::slrec2::hex_lower(&b));
    let path = dir.join(format!("{stem}{SPOOL_SUFFIX}"));
    let meta = serde_json::to_vec(&SpoolMeta {
        recording_id: recording_id.to_owned(),
        session_id: session_id.to_owned(),
    })
    .map_err(io::Error::other)?;
    let mut sidecar = owner_only_new(&dir.join(format!("{stem}{META_SUFFIX}")))?;
    sidecar.write_all(&meta)?;
    let file = owner_only_new(&path)?;
    Ok((file, path))
}

fn owner_only_new(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// The largest sidecar read back. One this Gateway wrote is two IDs in JSON.
const META_MAX_BYTES: u64 = 4096;

/// Reads a spool file's sidecar. It is read only at start-up, from a directory a
/// previous process left, so it is opened without following a link and without waiting
/// on a FIFO or device, and only a small regular file is read.
fn read_meta(path: &Path) -> Option<SpoolMeta> {
    use std::io::Read;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = File::open(path).ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || m.len() > META_MAX_BYTES {
        return None;
    }
    let mut b = Vec::new();
    file.take(META_MAX_BYTES + 1).read_to_end(&mut b).ok()?;
    if b.len() as u64 > META_MAX_BYTES {
        return None;
    }
    serde_json::from_slice(&b).ok()
}

/// Refuses a spool directory that anyone but its owner can write: another user could
/// plant or swap the files the start-up quarantine reads and moves.
pub fn check_spool_dir(dir: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the recording spool {} is not a directory", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the recording spool {} has mode {:o}; it must be writable by its owner only (chmod go-w)",
                    dir.display(),
                    mode & 0o7777
                ),
            ));
        }
    }
    Ok(())
}

fn meta_path(spool: &Path) -> PathBuf {
    spool.with_extension(META_SUFFIX.trim_start_matches('.'))
}

fn is_spool_name(name: &str) -> bool {
    name.strip_prefix(SPOOL_PREFIX)
        .and_then(|r| r.strip_suffix(SPOOL_SUFFIX))
        .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The quarantine directory of a spool directory.
pub fn quarantine_dir(spool_dir: &Path) -> PathBuf {
    spool_dir.join("quarantine")
}

/// A spool file a previous process left behind, now in quarantine.
pub struct Quarantined {
    pub recording_id: Option<String>,
    pub session_id: Option<String>,
    pub path: PathBuf,
    pub bytes: u64,
}

/// Moves the spool files a previous process left behind into `<dir>/quarantine/`,
/// with their sidecars. Each is a readable INCOMPLETE SLREC2 object (the data key is
/// sealed in its own header) holding what that recording committed, so it is kept for
/// an operator to recover with the customer key, never deleted. Only regular files
/// named like spool files are moved.
pub fn quarantine(dir: &Path) -> Vec<Quarantined> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(dir = %dir.display(), error = %e, "the recording spool directory could not be read for leftover spool files");
            return Vec::new();
        }
    };
    let qdir = quarantine_dir(dir);
    // A `quarantine` that is a link (or anything but a directory) would send the
    // recordings somewhere else.
    if std::fs::symlink_metadata(&qdir).is_ok_and(|m| !m.is_dir()) {
        tracing::error!(dir = %qdir.display(), alert = "recording_spool_quarantine_failed", "the recording spool quarantine is not a directory; leftover spool files stay where they are");
        return Vec::new();
    }
    let mut moved = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_spool_name(name) || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let made = {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&qdir)
        };
        if let Err(e) = made {
            tracing::error!(dir = %qdir.display(), error = %e, alert = "recording_spool_quarantine_failed", "could not create the recording spool quarantine; leftover spool files stay where they are");
            return moved;
        }
        let src = entry.path();
        let meta = read_meta(&meta_path(&src));
        let dst = qdir.join(name);
        if let Err(e) = std::fs::rename(&src, &dst) {
            tracing::error!(file = %src.display(), error = %e, alert = "recording_spool_quarantine_failed", "could not move a leftover recording spool file into quarantine");
            continue;
        }
        let _ = std::fs::rename(meta_path(&src), meta_path(&dst));
        let bytes = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        moved.push(Quarantined {
            recording_id: meta.as_ref().map(|m| m.recording_id.clone()),
            session_id: meta.map(|m| m.session_id),
            path: dst,
            bytes,
        });
    }
    moved
}

/// Bytes held in the quarantine directory.
pub fn quarantine_bytes(spool_dir: &Path) -> u64 {
    std::fs::read_dir(quarantine_dir(spool_dir))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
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
        /// The in-memory bytes handed to the file at the spill, kept until the file
        /// confirms them, so a failed spill can still be salvaged from memory.
        retained: Option<Arc<Vec<u8>>>,
    },
}

/// A recording's spool: a small buffer in memory, then its file (the [`Sink`] the
/// writer uses). It moves to the file once the buffer passes the threshold or at the
/// first timer flush, whichever is first, so a recording's bytes live in the capped,
/// durable spool rather than in memory.
pub struct SpoolSink {
    file: Arc<SpoolFile>,
    threshold: usize,
    writers: Arc<SpoolWriters>,
    mode: Mode,
    /// Bytes handed to the sink so far.
    submitted: u64,
    /// Bytes submitted since the spool was last made durable.
    dirty: bool,
}

impl SpoolSink {
    pub fn new(file: File, path: PathBuf, threshold: usize, writers: Arc<SpoolWriters>) -> Self {
        Self {
            file: Arc::new(SpoolFile {
                file: Mutex::new(file),
                meta: meta_path(&path),
                path,
                written: AtomicU64::new(0),
                failed: AtomicBool::new(false),
                queue: Mutex::new(Queue::default()),
                changed: Condvar::new(),
                drained: tokio::sync::Notify::new(),
                #[cfg(any(test, feature = "fault-injection"))]
                appends: AtomicUsize::new(0),
            }),
            threshold,
            writers,
            mode: Mode::Mem(Vec::new()),
            submitted: 0,
            dirty: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.file.path
    }

    pub fn is_spilled(&self) -> bool {
        matches!(self.mode, Mode::Spilled { .. })
    }

    /// Bytes this recording holds in memory: its buffer, a spilled buffer not yet
    /// confirmed on disk, and its queued writes.
    pub fn memory_bytes(&self) -> u64 {
        match &self.mode {
            Mode::Mem(buf) => buf.len() as u64,
            Mode::Spilled { retained } => {
                retained.as_ref().map_or(0, |r| r.len() as u64) + self.file.queued_bytes()
            }
        }
    }

    /// `Some` while this recording's queue is above `QUEUE_HIGH_BYTES`: its data path
    /// should wait on it before taking more input.
    pub fn capacity(&self) -> Option<Capacity> {
        (self.is_spilled()
            && !self.file.failed.load(Ordering::SeqCst)
            && self.file.queued_bytes() > QUEUE_HIGH_BYTES)
            .then(|| Capacity(self.file.clone()))
    }

    fn spill(&mut self) {
        let Mode::Mem(buf) = &mut self.mode else {
            return;
        };
        let buf = Arc::new(std::mem::take(buf));
        self.mode = Mode::Spilled {
            retained: Some(buf.clone()),
        };
        self.writers
            .enqueue(&self.file, Job::Append(JobBytes::Shared(buf)));
    }
}

impl Sink for SpoolSink {
    type Body = SpoolBody;

    fn submit(&mut self, frame: Vec<u8>) {
        self.submitted += frame.len() as u64;
        self.dirty = true;
        match &mut self.mode {
            Mode::Mem(buf) => {
                buf.extend_from_slice(&frame);
                if buf.len() > self.threshold {
                    self.spill();
                }
            }
            Mode::Spilled { .. } => {
                self.writers
                    .enqueue(&self.file, Job::Append(JobBytes::Owned(frame)));
            }
        }
    }

    fn progress(&mut self) -> Progress {
        match &mut self.mode {
            Mode::Mem(_) => Progress {
                confirmed: self.submitted,
                failed: false,
            },
            Mode::Spilled { retained } => {
                let written = self.file.written.load(Ordering::SeqCst);
                if retained.as_ref().is_some_and(|r| written >= r.len() as u64) {
                    *retained = None;
                }
                Progress {
                    confirmed: written,
                    failed: self.file.failed.load(Ordering::SeqCst),
                }
            }
        }
    }

    fn settle(&mut self) -> Progress {
        {
            let mut q = self.file.queue.lock().expect("spool queue lock");
            while q.scheduled || q.busy || !q.jobs.is_empty() {
                q = self.file.changed.wait(q).expect("spool queue lock");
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
        if !self.dirty {
            return;
        }
        self.dirty = false;
        // The first flush moves the recording to its file, so what it has captured
        // survives a crash of this process (W13).
        self.spill();
        self.writers.enqueue(&self.file, Job::Sync);
    }
}

impl Drop for SpoolSink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file.path);
        let _ = std::fs::remove_file(&self.file.meta);
    }
}

/// Spool write failures and slow writes injected by directory, for the recorder's
/// tests. Compiled only for tests and with the `fault-injection` feature.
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
    static SLOW: Mutex<Vec<(PathBuf, std::time::Duration)>> = Mutex::new(Vec::new());

    /// Makes every write to a spool under `dir` take `delay` first, like a slow disk.
    pub fn slow(dir: &Path, delay: std::time::Duration) {
        SLOW.lock().unwrap().push((dir.to_path_buf(), delay));
    }

    pub(super) fn delay(path: &Path) {
        let d = SLOW
            .lock()
            .unwrap()
            .iter()
            .find(|(dir, _)| path.starts_with(dir))
            .map(|(_, d)| *d);
        if let Some(d) = d {
            std::thread::sleep(d);
        }
    }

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
    use std::time::Duration;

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

    #[test]
    fn a_full_quarantine_refuses_admission_until_it_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let qdir = quarantine_dir(dir.path());
        std::fs::create_dir(&qdir).unwrap();
        std::fs::write(qdir.join("left.spool"), vec![0u8; 4096]).unwrap();
        let caps = SpoolCaps {
            aggregate: 64 * MIB,
            per_identity: 32 * MIB,
            guaranteed: MIB,
        };
        let pool = SpoolPool::with_limits(
            caps,
            None,
            Some((dir.path().to_path_buf(), 1024, quarantine_bytes(dir.path()))),
        );
        assert_eq!(pool.admit("alice").err(), Some(AdmitRefusal::Quarantine));
        std::fs::remove_file(qdir.join("left.spool")).unwrap();
        assert!(
            pool.admit("alice").is_ok(),
            "clearing it re-opens admission"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_free_space_of_a_real_volume_is_read() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_bytes(dir.path()).is_some_and(|b| b > 0));
        assert_eq!(free_bytes(&dir.path().join("missing")), None);
    }

    #[test]
    fn leftover_spools_are_quarantined_with_their_recording_id_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let (mut f1, p1) =
            create_spool_file(Some(dir.path().to_path_buf()), "rec-42", "s-1").unwrap();
        f1.write_all(b"spooled").unwrap();
        drop(f1);
        std::fs::write(dir.path().join("slrec2-not-hex.spool"), b"x").unwrap();
        std::fs::write(dir.path().join("recording-hedge.key"), b"x").unwrap();
        std::fs::create_dir(dir.path().join(format!("slrec2-{}.spool", "a".repeat(32)))).unwrap();

        let q = quarantine(dir.path());
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].recording_id.as_deref(), Some("rec-42"));
        assert_eq!(q[0].session_id.as_deref(), Some("s-1"));
        assert_eq!(q[0].bytes, 7);
        assert!(!p1.exists(), "moved out of the live spool directory");
        assert_eq!(
            std::fs::read(&q[0].path).unwrap(),
            b"spooled",
            "kept, not deleted"
        );
        assert!(
            meta_path(&q[0].path).exists(),
            "the sidecar travels with it"
        );
        assert!(quarantine_bytes(dir.path()) >= 7);
        assert!(dir.path().join("slrec2-not-hex.spool").exists());
        assert!(dir.path().join("recording-hedge.key").exists());
        assert!(
            quarantine(dir.path()).is_empty(),
            "the quarantine is not re-quarantined"
        );
    }

    /// Quarantines `dir` on another thread, failing the test if it does not return.
    fn quarantine_within(dir: &Path, limit: Duration) -> Vec<Quarantined> {
        let dir = dir.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(quarantine(&dir));
        });
        rx.recv_timeout(limit)
            .expect("the start-up quarantine must not block on a sidecar")
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_sidecar_neither_hangs_the_start_nor_names_the_recording() {
        let dir = tempfile::tempdir().unwrap();
        let (f, p) = create_spool_file(Some(dir.path().to_path_buf()), "rec-1", "s").unwrap();
        drop(f);
        std::fs::remove_file(meta_path(&p)).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(meta_path(&p))
            .status()
            .unwrap();
        assert!(made.success());
        let q = quarantine_within(dir.path(), Duration::from_secs(10));
        assert_eq!(q.len(), 1, "the spool file itself is still kept");
        assert_eq!(q[0].recording_id, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_sidecar_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let planted = elsewhere.path().join("meta");
        std::fs::write(&planted, br#"{"recording_id":"planted","session_id":"s"}"#).unwrap();
        let (f, p) = create_spool_file(Some(dir.path().to_path_buf()), "rec-1", "s").unwrap();
        drop(f);
        std::fs::remove_file(meta_path(&p)).unwrap();
        std::os::unix::fs::symlink(&planted, meta_path(&p)).unwrap();
        let q = quarantine_within(dir.path(), Duration::from_secs(10));
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].recording_id, None, "a linked sidecar is not read");
        assert!(planted.exists(), "and its target is left alone");
    }

    #[test]
    fn an_oversized_sidecar_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let (f, p) = create_spool_file(Some(dir.path().to_path_buf()), "rec-1", "s").unwrap();
        drop(f);
        let big = serde_json::to_vec(&SpoolMeta {
            recording_id: "r".repeat(META_MAX_BYTES as usize),
            session_id: "s".into(),
        })
        .unwrap();
        std::fs::write(meta_path(&p), big).unwrap();
        let q = quarantine_within(dir.path(), Duration::from_secs(10));
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].recording_id, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_quarantine_directory_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), quarantine_dir(dir.path())).unwrap();
        let (f, p) = create_spool_file(Some(dir.path().to_path_buf()), "rec-1", "s").unwrap();
        drop(f);
        assert!(quarantine(dir.path()).is_empty());
        assert!(p.exists(), "left where it is");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_spool_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let set = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        for ok in [0o700, 0o750, 0o755, 0o2750] {
            set(ok);
            check_spool_dir(dir.path()).unwrap();
        }
        for bad in [0o770, 0o2770, 0o707, 0o777, 0o1777] {
            set(bad);
            let err = check_spool_dir(dir.path()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "mode {bad:o}");
        }
        set(0o700);
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        assert!(check_spool_dir(&file).is_err(), "not a directory");
    }

    /// A crash of the Gateway costs at most one flush interval: the first timer flush
    /// moves the recording to its file and makes it durable, and the leftover file is
    /// quarantined at the next start as a readable INCOMPLETE object.
    #[test]
    fn a_crashed_recording_survives_its_first_flush_and_reads_incomplete_from_quarantine() {
        let dir = tempfile::tempdir().unwrap();
        let writers = SpoolWriters::start(1).unwrap();
        let key = p256::SecretKey::generate();
        let (file, path) =
            create_spool_file(Some(dir.path().to_path_buf()), "r-crash", "s").unwrap();
        // The default threshold: without the flush nothing would reach the disk.
        let sink = SpoolSink::new(file, path, 64 * 1024, writers.clone());
        let mut w = Writer::open(
            &key.public_key(),
            "r-crash",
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
        let typed = b"{\"version\":2}\n[0.1,\"i\",\"secret command\\r\"]\n".to_vec();
        w.push(&typed);
        w.timer_flush();
        w.sink_mut().settle();
        // The process dies here: no FINAL frame, no cleanup.
        std::mem::forget(w);

        let q = quarantine(dir.path());
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].recording_id.as_deref(), Some("r-crash"));
        let object = std::fs::read(&q[0].path).unwrap();
        let mut ring = Keyring::new();
        ring.insert(key);
        let out = reader::read(&object, &ring, None);
        assert_eq!(
            out.structure,
            Structure::Incomplete(reader::IncompleteReason::MissingFinal)
        );
        assert_eq!(
            &out.payload[..],
            &typed[..],
            "what was flushed is recoverable"
        );
    }

    /// The forensic view of a quarantined spool file (spec 10.5): the records that were
    /// whole when the Gateway died, from frames that verify. The record the crash cut,
    /// and the start of a frame that was being written, never reach it.
    #[test]
    fn a_quarantined_spool_shows_only_its_whole_verified_records() {
        let dir = tempfile::tempdir().unwrap();
        let writers = SpoolWriters::start(1).unwrap();
        let key = p256::SecretKey::generate();
        let (file, path) =
            create_spool_file(Some(dir.path().to_path_buf()), "r-forensic", "s").unwrap();
        let sink = SpoolSink::new(file, path, 64 * 1024, writers.clone());
        let mut w = Writer::open(
            &key.public_key(),
            "r-forensic",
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
        let whole = b"{\"version\":2}\n[0.1,\"o\",\"captured\"]\n".to_vec();
        w.push(&whole);
        w.push(b"[0.2,\"o\",\"cut by the cra");
        w.timer_flush();
        w.sink_mut().settle();
        std::mem::forget(w);

        let q = quarantine(dir.path());
        assert_eq!(q.len(), 1);
        // The crash also cut the next frame's header short.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&q[0].path)
            .unwrap()
            .write_all(&[0x00, 0x00, 0x01])
            .unwrap();
        let object = std::fs::read(&q[0].path).unwrap();
        let mut ring = Keyring::new();
        ring.insert(key);
        let out = reader::read(&object, &ring, None);
        assert_eq!(
            out.structure,
            Structure::Incomplete(reader::IncompleteReason::PartialFrame)
        );
        assert!(!out.authenticated());
        assert_eq!(out.incomplete_prefix(), Some(&whole[..]));
    }

    /// Recording bytes live in the capped spool, not in memory: many recordings of one
    /// identity, each pushing megabytes and pacing on its own queue as the data path
    /// does, hold a small, bounded amount of memory each.
    #[test]
    fn memory_stays_bounded_under_many_recordings_of_one_identity() {
        const RECORDINGS: usize = 40;
        const CHUNK: usize = 32 * 1024;
        const PER_RECORDING: usize = 2 * 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let writers = SpoolWriters::start(SPOOL_THREADS).unwrap();
        let pool = SpoolPool::new(SpoolCaps {
            aggregate: 16 << 30,
            per_identity: 4 << 30,
            guaranteed: MIB,
        });
        let key = p256::SecretKey::generate();
        let rss_before = rss_bytes();
        let mut writers_open = Vec::new();
        for i in 0..RECORDINGS {
            let rid = format!("r-{i}");
            let (file, path) =
                create_spool_file(Some(dir.path().to_path_buf()), &rid, "s").unwrap();
            let sink = SpoolSink::new(file, path, 64 * 1024, writers.clone());
            let w = Writer::open(
                &key.public_key(),
                &rid,
                Params {
                    frame_pt_max: 16 * 1024,
                    budget: 1 << 30,
                },
                &HedgeSecret::from_bytes([1; 32]),
                Randomness::Os,
                0,
                sink,
                pool.admit("mallory").unwrap(),
                false,
            )
            .unwrap();
            writers_open.push(w);
        }
        let chunk = vec![b'y'; CHUNK];
        let mut peak = 0u64;
        for _ in 0..PER_RECORDING / CHUNK {
            for w in writers_open.iter_mut() {
                w.push(&chunk);
                peak = peak.max(w.sink().memory_bytes());
                if let Some(c) = w.sink().capacity() {
                    c.wait_blocking();
                }
            }
        }
        // A recording holds at most its buffer, or its queue up to the high mark plus
        // what one push adds.
        assert!(
            peak <= QUEUE_HIGH_BYTES + 2 * CHUNK as u64 + 64 * 1024,
            "peak per-recording memory {peak}"
        );
        assert!(
            pool.usage("mallory").1 > 40 * MIB,
            "the bytes are on the capped spool"
        );
        // RSS is per process; only under nextest does this test have one to itself.
        let own_process = std::env::var_os("NEXTEST_RUN_ID").is_some();
        if let (true, Some(before), Some(after)) = (own_process, rss_before, rss_bytes()) {
            let grown = after.saturating_sub(before);
            assert!(
                grown < 48 * MIB,
                "{RECORDINGS} recordings x {} MiB grew RSS by {} MiB",
                PER_RECORDING >> 20,
                grown >> 20
            );
        }
        for w in writers_open {
            let (finished, _, _) = w.finish();
            assert!(matches!(finished, Finished::Object(_)));
        }
    }

    fn rss_bytes() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let kb: u64 = status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()?;
        Some(kb * 1024)
    }

    /// One recording writing faster than its disk slows only itself: its own data
    /// path waits on its queue, and the spool threads keep taking turns, so another
    /// recording's writes go through.
    #[test]
    fn a_slow_recording_does_not_hold_up_another() {
        let writers = SpoolWriters::start(1).unwrap();
        let slow_dir = tempfile::tempdir().unwrap();
        let fast_dir = tempfile::tempdir().unwrap();
        fault::slow(slow_dir.path(), std::time::Duration::from_millis(40));
        let open = |dir: &Path, rid: &str| {
            let (file, path) = create_spool_file(Some(dir.to_path_buf()), rid, "s").unwrap();
            let sink = SpoolSink::new(file, path, 0, writers.clone());
            Writer::open(
                &p256::SecretKey::generate().public_key(),
                rid,
                Params {
                    frame_pt_max: 16 * 1024,
                    budget: 1 << 30,
                },
                &HedgeSecret::from_bytes([1; 32]),
                Randomness::Os,
                0,
                sink,
                super::super::writer::Unlimited,
                false,
            )
            .unwrap()
        };
        let mut slow = open(slow_dir.path(), "r-slow");
        let hog = std::thread::spawn(move || {
            // About 200 writes of 40 ms each: eight seconds of disk time.
            let chunk = vec![b'h'; 16 * 1024];
            let mut peak = 0;
            for _ in 0..200 {
                slow.push(&chunk);
                peak = peak.max(slow.sink().memory_bytes());
                if let Some(c) = slow.sink().capacity() {
                    c.wait_blocking();
                }
            }
            (slow, peak)
        });
        std::thread::sleep(std::time::Duration::from_millis(200));

        let started = std::time::Instant::now();
        let mut fast = open(fast_dir.path(), "r-fast");
        for _ in 0..8 {
            fast.push(&[b'f'; 8 * 1024]);
        }
        let (finished, _, _) = fast.finish();
        let took = started.elapsed();
        assert!(matches!(finished, Finished::Object(_)));
        assert!(
            took < std::time::Duration::from_secs(3),
            "the other recording waited {took:?} behind the slow one"
        );

        let (slow, peak) = hog.join().unwrap();
        assert!(
            peak <= QUEUE_HIGH_BYTES + 2 * 16 * 1024 + 1024,
            "the slow recording's queue stayed bounded: {peak}"
        );
        drop(slow);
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
        let (file, path) = create_spool_file(Some(dir.to_path_buf()), "r1", "s1").unwrap();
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
        assert!(meta_path(&path).exists());
        drop(sink);
        assert!(!path.exists(), "dropping the sink deletes the spool");
        assert!(!meta_path(&path).exists(), "and its sidecar");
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
        let writers = SpoolWriters::start(1).unwrap();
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
        let writers = SpoolWriters::start(1).unwrap();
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
        let writers = SpoolWriters::start(1).unwrap();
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
