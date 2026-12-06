//! The pre-authentication envelope of the outer leg.
//!
//! A connection that has not authenticated costs an attacker one TCP handshake, so nothing it
//! holds may be held for long or in bulk. Three bounds apply:
//!
//! * **Time.** The PROXY header, the SSH version exchange and the key exchange must all be done
//!   within `handshake_timeout_secs` of accept, and authentication within `login_grace_secs`
//!   (`device_flow_login_grace_secs` once a device flow has started). The deadlines are enforced
//!   by cutting the socket through [`Severable`], because russh bounds the version exchange only
//!   by its inactivity timeout, does not service a disconnect request during key exchange, and
//!   after a disconnect waits for the peer to close.
//! * **Per source.** At most `per_source_max_startups` unauthenticated connections per source
//!   netblock (OpenSSH `PerSourceMaxStartups` / `PerSourceNetBlockSize`); the excess is dropped.
//! * **In total.** OpenSSH `MaxStartups` random early drop over all unauthenticated connections,
//!   with `full` below `max_connections`, so the connections an attacker can open without a
//!   credential never fill the slots authenticated sessions use.
//!
//! A connection gives its [`PreAuthSlot`] back the moment it authenticates, or when it ends.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{MaxStartupsConfig, NetblockSizeConfig};

pub struct PreAuthLimiter {
    max_startups: MaxStartupsConfig,
    per_source_max: usize,
    netblock: NetblockSizeConfig,
    in_flight: AtomicUsize,
    per_source: Mutex<HashMap<IpAddr, usize>>,
    drops: DropLog,
}

/// Why an unauthenticated connection was turned away at the door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    MaxStartups,
    PerSource,
}

impl Refusal {
    pub fn outcome(self) -> &'static str {
        match self {
            Refusal::MaxStartups => "preauth_max_startups",
            Refusal::PerSource => "preauth_per_source",
        }
    }
}

impl PreAuthLimiter {
    pub fn new(
        max_startups: MaxStartupsConfig,
        per_source_max: usize,
        netblock: NetblockSizeConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_startups,
            per_source_max,
            netblock,
            in_flight: AtomicUsize::new(0),
            per_source: Mutex::new(HashMap::new()),
            drops: DropLog::default(),
        })
    }

    /// Admit a freshly accepted connection against `max_startups`, before anything is read
    /// from it.
    pub fn admit(self: &Arc<Self>) -> Result<PreAuthSlot, Refusal> {
        use rand_core::RngCore;
        let mut rng = rand_core::OsRng;
        self.in_flight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                let roll = rng.next_u32() % 100;
                (!should_drop(&self.max_startups, n, roll)).then_some(n + 1)
            })
            .map_err(|_| Refusal::MaxStartups)?;
        Ok(PreAuthSlot {
            limiter: self.clone(),
            source: None,
        })
    }

    /// Charge the slot to its source netblock, once the real client address is known (after
    /// any PROXY header).
    pub fn admit_source(&self, slot: &mut PreAuthSlot, source: IpAddr) -> Result<(), Refusal> {
        debug_assert!(slot.source.is_none(), "a slot is charged to one source");
        let block = netblock(source, self.netblock);
        let mut per_source = self.per_source.lock().unwrap();
        let count = per_source.get(&block).copied().unwrap_or(0);
        if count >= self.per_source_max {
            return Err(Refusal::PerSource);
        }
        per_source.insert(block, count + 1);
        slot.source = Some(block);
        Ok(())
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    pub fn note_refused(&self, refusal: &'static str, peer: IpAddr) {
        self.drops.note(refusal, peer);
    }

    fn release(&self, source: Option<IpAddr>) {
        if let Some(block) = source {
            let mut per_source = self.per_source.lock().unwrap();
            if let Some(count) = per_source.get_mut(&block) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    per_source.remove(&block);
                }
            }
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        self.per_source.lock().unwrap().len()
    }
}

/// One unauthenticated connection's place in the [`PreAuthLimiter`]. Dropping it gives the
/// place back.
pub struct PreAuthSlot {
    limiter: Arc<PreAuthLimiter>,
    source: Option<IpAddr>,
}

impl Drop for PreAuthSlot {
    fn drop(&mut self) {
        self.limiter.release(self.source);
    }
}

/// OpenSSH's `should_drop_connection`, with the random roll (0..100) passed in.
fn should_drop(cfg: &MaxStartupsConfig, in_flight: usize, roll: u32) -> bool {
    if in_flight < cfg.begin {
        return false;
    }
    if in_flight >= cfg.full || cfg.rate >= 100 {
        return true;
    }
    let rate = cfg.rate as usize;
    let p = rate + (100 - rate) * (in_flight - cfg.begin) / (cfg.full - cfg.begin);
    (roll as usize) < p
}

fn netblock(ip: IpAddr, size: NetblockSizeConfig) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = u32::MAX
                .checked_shl(32 - u32::from(size.ipv4.min(32)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = u128::MAX
                .checked_shl(128 - u32::from(size.ipv6.min(128)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Refusals happen at accept rate, which an attacker chooses; one line per second carries the
/// count of the ones in between, so the log cannot be flooded through the front door.
#[derive(Default)]
struct DropLog {
    since_last: AtomicU64,
    last: Mutex<Option<Instant>>,
}

impl DropLog {
    fn note(&self, outcome: &'static str, peer: IpAddr) {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap();
        if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(1)) {
            self.since_last.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *last = Some(now);
        drop(last);
        let suppressed = self.since_last.swap(0, Ordering::Relaxed);
        tracing::warn!(peer = %peer, outcome, suppressed, "unauthenticated connection refused at accept");
    }
}

/// A stream the Gateway can cut from outside the task serving it: once severed, every read and
/// write fails, the serving task wakes and ends, and its socket closes with it.
pub struct Severable<S> {
    inner: S,
    switch: Arc<SeverSwitch>,
}

#[derive(Default)]
struct SeverSwitch {
    severed: AtomicBool,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

#[derive(Clone)]
pub struct Severer(Arc<SeverSwitch>);

impl Severer {
    pub fn sever(&self) {
        self.0.severed.store(true, Ordering::SeqCst);
        self.0.reader.wake();
        self.0.writer.wake();
    }
}

impl<S> Severable<S> {
    pub fn new(inner: S) -> (Self, Severer) {
        let switch = Arc::new(SeverSwitch::default());
        (
            Self {
                inner,
                switch: switch.clone(),
            },
            Severer(switch),
        )
    }

    /// Register before checking, so a sever between the two still wakes this task.
    fn severed(&self, waker: &AtomicWaker, cx: &Context<'_>) -> bool {
        waker.register(cx.waker());
        self.switch.severed.load(Ordering::SeqCst)
    }
}

fn severed_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "connection severed by the Gateway")
}

impl<S: AsyncRead + Unpin> AsyncRead for Severable<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.severed(&this.switch.reader, cx) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Severable<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.severed(&this.switch.writer, cx) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.severed(&this.switch.writer, cx) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.severed(&this.switch.writer, cx) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.severed(&this.switch.writer, cx) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn startups(begin: usize, rate: u8, full: usize) -> MaxStartupsConfig {
        MaxStartupsConfig { begin, rate, full }
    }

    #[test]
    fn max_startups_follows_the_openssh_drop_curve() {
        let cfg = startups(10, 30, 100);
        for roll in 0..100 {
            assert!(!should_drop(&cfg, 9, roll), "below begin nothing drops");
            assert!(should_drop(&cfg, 100, roll), "at full everything drops");
            assert!(should_drop(&cfg, 250, roll));
        }
        // At begin the drop probability is `rate`; halfway to full it is 65%.
        assert!(should_drop(&cfg, 10, 29));
        assert!(!should_drop(&cfg, 10, 30));
        assert!(should_drop(&cfg, 55, 64));
        assert!(!should_drop(&cfg, 55, 65));
        assert!(should_drop(&cfg, 99, 98));
        assert!(!should_drop(&cfg, 99, 99));

        let hard = startups(5, 30, 5);
        assert!(!should_drop(&hard, 4, 0));
        assert!(should_drop(&hard, 5, 99), "begin == full is a hard cap");
        assert!(should_drop(&startups(5, 100, 50), 5, 99));
    }

    #[test]
    fn netblocks_group_v4_by_address_and_v6_by_slash_64() {
        let size = NetblockSizeConfig::default();
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.8".parse().unwrap();
        assert_ne!(netblock(a, size), netblock(b, size));
        assert_eq!(
            netblock("::ffff:203.0.113.7".parse().unwrap(), size),
            netblock(a, size),
            "a v4-mapped address is the v4 address"
        );
        assert_eq!(
            netblock("2001:db8:1:2:aaaa::1".parse().unwrap(), size),
            netblock("2001:db8:1:2:bbbb::2".parse().unwrap(), size),
            "one /64 is one source"
        );
        assert_ne!(
            netblock("2001:db8:1:2::1".parse().unwrap(), size),
            netblock("2001:db8:1:3::1".parse().unwrap(), size)
        );
        let wide = NetblockSizeConfig { ipv4: 24, ipv6: 0 };
        assert_eq!(netblock(a, wide), netblock(b, wide));
        assert_eq!(
            netblock("2001:db8::1".parse().unwrap(), wide),
            netblock("fe80::1".parse().unwrap(), wide)
        );
    }

    #[test]
    fn slots_are_counted_per_source_and_given_back_on_drop() {
        let limiter = PreAuthLimiter::new(startups(4, 30, 4), 2, NetblockSizeConfig::default());
        let src: IpAddr = "198.51.100.1".parse().unwrap();
        let other: IpAddr = "198.51.100.2".parse().unwrap();

        let mut s1 = limiter.admit().unwrap();
        limiter.admit_source(&mut s1, src).unwrap();
        let mut s2 = limiter.admit().unwrap();
        limiter.admit_source(&mut s2, src).unwrap();
        let mut s3 = limiter.admit().unwrap();
        assert_eq!(
            limiter.admit_source(&mut s3, src),
            Err(Refusal::PerSource),
            "a third from the same source is over its cap"
        );
        limiter.admit_source(&mut s3, other).unwrap();
        let s4 = limiter.admit().unwrap();
        assert_eq!(limiter.in_flight(), 4);
        assert_eq!(
            limiter.admit().err(),
            Some(Refusal::MaxStartups),
            "full is a hard ceiling"
        );

        drop(s1);
        let mut s5 = limiter.admit().unwrap();
        limiter.admit_source(&mut s5, src).unwrap();
        drop((s2, s3, s4, s5));
        assert_eq!(limiter.in_flight(), 0);
        assert_eq!(
            limiter.tracked_sources(),
            0,
            "no per-source entry outlives its slots"
        );
    }

    #[tokio::test]
    async fn severing_wakes_a_parked_reader_and_fails_every_later_io() {
        let (client, server) = tokio::io::duplex(64);
        let (mut stream, severer) = Severable::new(server);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            let read = stream.read(&mut buf).await;
            let write = stream.write_all(b"x").await;
            (read, write)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reader.is_finished(), "the read is parked on a silent peer");
        severer.sever();
        let (read, write) = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("severing wakes the parked read")
            .unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(write.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(client);
    }
}
