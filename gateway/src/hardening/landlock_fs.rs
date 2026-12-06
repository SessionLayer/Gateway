use anyhow::Context;
use gateway_core::config::LandlockConfig;
use landlock::{
    Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, PathFdError, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
};
use std::path::Path;

const LANDLOCK_ABI: ABI = ABI::V1;

pub fn confine(cfg: &LandlockConfig, log_status: bool) -> anyhow::Result<()> {
    let read_access = AccessFs::from_read(LANDLOCK_ABI);
    let all_access = AccessFs::from_all(LANDLOCK_ABI);

    let mut created = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(all_access)
        .context("landlock: handle_access")?
        .create()
        .context("landlock: create ruleset")?;

    for path in &cfg.read_only_paths {
        if let Some(fd) = open_rule_path(path)? {
            created = created
                .add_rule(PathBeneath::new(fd, rule_access(path, read_access)))
                .with_context(|| format!("landlock: add read rule for {}", path.display()))?;
        }
    }
    for path in &cfg.read_write_paths {
        if let Some(fd) = open_rule_path(path)? {
            created = created
                .add_rule(PathBeneath::new(fd, rule_access(path, all_access)))
                .with_context(|| format!("landlock: add read-write rule for {}", path.display()))?;
        }
    }

    let status = created.restrict_self().context("landlock: restrict_self")?;
    if log_status {
        match status.ruleset {
            RulesetStatus::FullyEnforced => {
                tracing::info!(
                    read_only = cfg.read_only_paths.len(),
                    read_write = cfg.read_write_paths.len(),
                    "Landlock filesystem confinement fully enforced"
                );
            }
            // Deliberately does not name a cause. A regular file in the lists
            // no longer causes this (`rule_access` asks only the rights a file
            // can hold), but best-effort compatibility may still downgrade for
            // reasons other than an old kernel, and blaming the kernel sends the
            // reader to check a kernel version and stop.
            RulesetStatus::PartiallyEnforced => {
                tracing::warn!(
                    read_only = cfg.read_only_paths.len(),
                    read_write = cfg.read_write_paths.len(),
                    abi_target = ?LANDLOCK_ABI,
                    "Landlock partially enforced: some requested access rights were downgraded. \
                     Filesystem confinement is active but narrower than configured - check both \
                     the kernel's Landlock ABI and whether any configured path is a regular file \
                     rather than a directory"
                );
            }
            RulesetStatus::NotEnforced => {
                tracing::warn!(
                    "Landlock is unavailable on this kernel (no LSM support); filesystem confinement DISABLED (Accepted-Risk) - rely on the container read-only rootfs + dropped capabilities"
                );
            }
        }
    }
    enforce_required(cfg.required, status.ruleset)
}

/// The rights a rule on `path` asks for. Landlock grants the directory rights
/// (`ReadDir`, and the make/remove rights of the read-write set) only beneath a
/// directory. Asked of a regular file, best-effort compatibility drops them and
/// reports the whole ruleset as partially enforced, though nothing a file can
/// hold was withheld - and `required` then refuses to start. A file therefore
/// asks for the file rights of `access` only, which is exactly what it gets.
fn rule_access(path: &Path, access: BitFlags<AccessFs>) -> BitFlags<AccessFs> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => access & AccessFs::from_file(LANDLOCK_ABI),
        _ => access,
    }
}

fn enforce_required(required: bool, ruleset: RulesetStatus) -> anyhow::Result<()> {
    if required && !matches!(ruleset, RulesetStatus::FullyEnforced) {
        anyhow::bail!(
            "landlock.required is set but Landlock is only {ruleset:?} on this kernel - refusing \
             to start a Tier-0 Gateway without full filesystem confinement (fail closed)"
        );
    }
    Ok(())
}

fn open_rule_path(path: &Path) -> anyhow::Result<Option<PathFd>> {
    match PathFd::new(path) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) => {
            if let PathFdError::OpenCall { source, .. } = &e {
                if source.kind() == std::io::ErrorKind::NotFound {
                    tracing::warn!(path = %path.display(), "Landlock allow-path does not exist; skipping");
                    return Ok(None);
                }
            }
            Err(anyhow::Error::new(e).context(format!("landlock: opening {}", path.display())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_rule_asks_only_for_the_rights_a_file_can_hold() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("resolv.conf");
        std::fs::write(&file, b"nameserver 10.96.0.10\n").unwrap();
        let read = AccessFs::from_read(LANDLOCK_ABI);
        let all = AccessFs::from_all(LANDLOCK_ABI);

        assert_eq!(
            rule_access(dir.path(), read),
            read,
            "a directory keeps every right"
        );
        assert_eq!(rule_access(dir.path(), all), all);
        assert_eq!(
            rule_access(&file, read),
            read & AccessFs::from_file(LANDLOCK_ABI)
        );
        assert!(!rule_access(&file, read).contains(AccessFs::ReadDir));
        assert!(rule_access(&file, read).contains(AccessFs::ReadFile));
        assert_eq!(rule_access(&file, all), AccessFs::from_file(LANDLOCK_ABI));
    }

    #[test]
    fn required_fails_closed_unless_fully_enforced() {
        assert!(enforce_required(true, RulesetStatus::NotEnforced).is_err());
        assert!(enforce_required(true, RulesetStatus::PartiallyEnforced).is_err());
        assert!(enforce_required(true, RulesetStatus::FullyEnforced).is_ok());
        assert!(enforce_required(false, RulesetStatus::NotEnforced).is_ok());
        assert!(enforce_required(false, RulesetStatus::PartiallyEnforced).is_ok());
    }
}
