use gateway_core::config::HardeningConfig;
use std::path::Path;

mod coredump;
#[cfg(target_os = "linux")]
mod handover;
#[cfg(target_os = "linux")]
mod landlock_fs;
#[cfg(target_os = "linux")]
mod privdrop;
#[cfg(target_os = "linux")]
mod seccomp;

/// Must run before any listener binds or any secret is in memory.
pub fn disable_coredumps(cfg: &HardeningConfig) -> anyhow::Result<()> {
    if cfg.disable_coredumps {
        coredump::disable()?;
    }
    Ok(())
}

/// The user and group the privilege drop left the process running as.
pub struct DropReport {
    pub uid: u32,
    pub gid: u32,
}

/// The privilege drop `hardening.run_as_user` asks for.
///
/// A Gateway that drops starts as root, and root does only what needs root: it binds
/// the listening sockets, and [`hand_over`](Self::hand_over) gives the data directory
/// to `run_as_user`. Then [`drop_privileges`](Self::drop_privileges) drops, before
/// the runtime starts, so the identity, the recording spool, the keys and every
/// Control Plane call are handled as `run_as_user` from the first start on.
pub struct PrivilegeDrop {
    #[cfg(target_os = "linux")]
    target: privdrop::Target,
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}

impl PrivilegeDrop {
    /// `None` when `run_as_user` is unset. Fails when the drop cannot happen: an
    /// unknown user, a process that is not root, or a user that is root.
    #[cfg(target_os = "linux")]
    pub fn configured(cfg: &HardeningConfig) -> anyhow::Result<Option<Self>> {
        if cfg.run_as_user.is_empty() {
            return Ok(None);
        }
        let target = privdrop::resolve(&cfg.run_as_user, &cfg.run_as_group)?;
        Ok(Some(Self { target }))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn configured(cfg: &HardeningConfig) -> anyhow::Result<Option<Self>> {
        if !cfg.run_as_user.is_empty() {
            anyhow::bail!(
                "hardening.run_as_user is configured but the privilege drop is only \
                 implemented on Linux; refusing to start without it (fail closed)"
            );
        }
        Ok(None)
    }

    /// Makes `dir` and everything in it `run_as_user`'s, if it is still root's.
    /// Returns how many paths changed owner, 0 on every start after the first.
    pub fn hand_over(&self, dir: &Path) -> anyhow::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            handover::hand_over(dir, self.target).map_err(|e| {
                e.context(format!(
                    "handing {} to hardening.run_as_user before the privilege drop",
                    dir.display()
                ))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = dir;
            match self.never {}
        }
    }

    /// Drops to `run_as_user` for good. Call it before any other thread exists.
    pub fn drop_privileges(self) -> anyhow::Result<DropReport> {
        #[cfg(target_os = "linux")]
        {
            privdrop::drop_to(self.target)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }
}

/// Landlock on the calling thread and the seccomp filter: the confinement the
/// Gateway takes on before it serves anything, after any privilege drop.
pub fn confine(cfg: &HardeningConfig, io_uring_active: bool) -> anyhow::Result<()> {
    confine_inner(cfg, io_uring_active)
}

#[cfg(target_os = "linux")]
pub fn confine_thread_for_landlock(cfg: &gateway_core::config::LandlockConfig) {
    if !cfg.enabled {
        return;
    }
    if let Err(e) = landlock_fs::confine(cfg, false) {
        eprintln!("FATAL: Landlock confinement failed on a runtime thread: {e:#}");
        std::process::abort();
    }
}

#[cfg(not(target_os = "linux"))]
pub fn confine_thread_for_landlock(_cfg: &gateway_core::config::LandlockConfig) {}

#[cfg(target_os = "linux")]
fn confine_inner(cfg: &HardeningConfig, io_uring_active: bool) -> anyhow::Result<()> {
    if cfg.landlock.enabled {
        landlock_fs::confine(&cfg.landlock, true)?;
    }

    seccomp::install(cfg.seccomp.mode, io_uring_active)?;

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn confine_inner(cfg: &HardeningConfig, _io_uring_active: bool) -> anyhow::Result<()> {
    use gateway_core::config::SeccompMode;
    if cfg.landlock.enabled || cfg.seccomp.mode != SeccompMode::Off {
        anyhow::bail!(
            "hardening (Landlock / seccomp) is configured but is only implemented on \
             Linux; refusing to start without the requested posture (fail closed)"
        );
    }
    Ok(())
}
