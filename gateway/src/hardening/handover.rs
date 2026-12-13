//! Handing the Gateway's state directories to `run_as_user` before the privilege drop.
//!
//! After the drop the Gateway writes its data directory as `run_as_user`: the
//! identity it renews, the recording spool, the keys it creates on a first start.
//! So the directory has to be that user's. The systemd unit gives root no
//! `CAP_DAC_OVERRIDE`, and a root without it cannot open a 0700 directory it does
//! not own, so the Gateway never works in the directory as root either: it does all
//! of that after the drop. Before the drop root does only this: if the directory is
//! still root's (a fresh install, or a Gateway that ran as root before), it makes the
//! directory and everything in it `run_as_user`'s, with `CAP_CHOWN`.
//!
//! Every start after the first finds the directory already the user's and changes
//! nothing. A directory changes owner only after everything in it, so a start that
//! stops half way leaves a directory that is still root's, and the next start
//! finishes the walk.
//!
//! Root follows the configured path only along a route nobody else controls
//! ([`trusted_route`]): every directory on the way is root's and writable by nobody
//! else (or sticky), and every symbolic link on the way is root's. Otherwise someone
//! who could write a directory on that route could point it, or swap it during the
//! walk, at a root-owned tree of their choosing, and root would hand that tree over.

use anyhow::{bail, Context};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use super::privdrop::Target;

/// How deep the walk goes before it refuses. The Gateway's own tree is three levels
/// deep (`recording-spool/quarantine/<file>`).
const MAX_DEPTH: usize = 16;

/// How many symbolic links the route may follow, as the kernel's `ELOOP` bound.
const MAX_LINKS: usize = 40;

/// Makes `dir`, and everything root left in it, owned by `target`'s user and group.
/// Returns how many paths changed owner: 0 when the directory is already the
/// user's. A missing `dir` is created first, with mode 0700, in a parent that has to
/// exist.
pub fn hand_over(dir: &Path, target: Target) -> anyhow::Result<usize> {
    let (uid, gid) = (target.uid.as_raw(), target.gid.as_raw());
    hand_over_with(dir, 0, uid, &mut |path: &Path| {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
    })
}

/// [`hand_over`] for a directory that `from_uid` owns, changing owners through
/// `chown` (tests record the calls instead of making them).
fn hand_over_with(
    dir: &Path,
    from_uid: u32,
    to_uid: u32,
    chown: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) -> anyhow::Result<usize> {
    let dir = std::path::absolute(dir).with_context(|| format!("resolving {}", dir.display()))?;
    let dir = match std::fs::symlink_metadata(&dir) {
        Ok(_) => trusted_route(&dir, from_uid)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
                bail!("{} names no directory to create", dir.display());
            };
            let parent = trusted_route(parent, from_uid)?;
            check_passage(&parent, from_uid)?;
            let created = parent.join(name);
            DirBuilder::new()
                .mode(0o700)
                .create(&created)
                .with_context(|| format!("creating {}", created.display()))?;
            created
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    // `dir` now names the directory itself, reached by no link, so every change
    // below names it directly.
    let meta =
        std::fs::symlink_metadata(&dir).with_context(|| format!("reading {}", dir.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    if meta.uid() == to_uid {
        return Ok(0);
    }
    if meta.uid() != from_uid {
        bail!(
            "{} belongs to uid {}, neither root nor run_as_user (uid {to_uid}); \
             chown -R it to run_as_user",
            dir.display(),
            meta.uid()
        );
    }
    // Only a directory nobody else can reach into is handed over: then nothing in it
    // can have been put there, or swapped during the walk, by anyone but root. A
    // shared directory (data_dir set to /var/lib, say) is refused, not given away.
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!(
            "{} is root's with mode {mode:o}; only a directory private to its owner is handed \
             to run_as_user: chmod 700 it, or chown -R it to run_as_user yourself",
            dir.display()
        );
    }
    let mut changed = 0;
    walk(&dir, 1, from_uid, to_uid, chown, &mut changed)?;
    chown(&dir).with_context(|| format!("handing {} to run_as_user", dir.display()))?;
    Ok(changed + 1)
}

/// Resolves `path` as the kernel would, one component at a time, and refuses a
/// route that someone other than root could change. Every directory the route
/// passes through has to pass [`check_passage`], and every symbolic link it follows
/// has to be root's: a link anyone else owns, at any component, the last one
/// included, is refused before it is followed. Returns the resolved path, which
/// contains no link; the last component itself is left to the caller.
///
/// `from_uid` stands in for root, so tests can run as their own user.
fn trusted_route(path: &Path, from_uid: u32) -> anyhow::Result<PathBuf> {
    enum Step {
        Root,
        Up,
        Name(OsString),
    }
    fn steps(path: &Path) -> Vec<Step> {
        path.components()
            .filter_map(|c| match c {
                Component::RootDir => Some(Step::Root),
                Component::ParentDir => Some(Step::Up),
                Component::Normal(name) => Some(Step::Name(name.to_owned())),
                Component::CurDir | Component::Prefix(_) => None,
            })
            .collect()
    }

    let absolute =
        std::path::absolute(path).with_context(|| format!("resolving {}", path.display()))?;
    let mut todo: VecDeque<Step> = steps(&absolute).into();
    let mut at = PathBuf::from("/");
    let mut links = 0;
    while let Some(step) = todo.pop_front() {
        match step {
            Step::Root => at = PathBuf::from("/"),
            // `at` holds no link, so its parent is the lexical one.
            Step::Up => {
                at.pop();
            }
            Step::Name(name) => {
                check_passage(&at, from_uid)?;
                let next = at.join(&name);
                let meta = std::fs::symlink_metadata(&next)
                    .with_context(|| format!("reading {}", next.display()))?;
                if !meta.file_type().is_symlink() {
                    at = next;
                    continue;
                }
                if meta.uid() != 0 && meta.uid() != from_uid {
                    bail!(
                        "{} is a symbolic link owned by uid {}, not root; refusing to follow \
                         it to hand its target to run_as_user (a link someone else planted \
                         could point the change of owner anywhere)",
                        next.display(),
                        meta.uid()
                    );
                }
                links += 1;
                if links > MAX_LINKS {
                    bail!(
                        "{} follows more than {MAX_LINKS} symbolic links",
                        path.display()
                    );
                }
                let target = std::fs::read_link(&next)
                    .with_context(|| format!("reading the link {}", next.display()))?;
                // A relative target continues from the link's own directory, `at`.
                for step in steps(&target).into_iter().rev() {
                    todo.push_front(step);
                }
            }
        }
    }
    Ok(at)
}

/// A directory the route passes through: root's, and writable by nobody else unless
/// it is sticky. In a sticky directory only an entry's owner can rename or remove it,
/// and the route checks the owner of every entry it takes from there.
fn check_passage(dir: &Path, from_uid: u32) -> anyhow::Result<()> {
    let meta =
        std::fs::symlink_metadata(dir).with_context(|| format!("reading {}", dir.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    if meta.uid() != 0 && meta.uid() != from_uid {
        bail!(
            "{} belongs to uid {}, not root; refusing to hand over a directory reached \
             through it",
            dir.display(),
            meta.uid()
        );
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        bail!(
            "{} has mode {mode:o}: others can write it, so they could swap what root is about \
             to hand over; refusing to hand over a directory reached through it",
            dir.display()
        );
    }
    Ok(())
}

fn walk(
    dir: &Path,
    depth: usize,
    from_uid: u32,
    to_uid: u32,
    chown: &mut dyn FnMut(&Path) -> std::io::Result<()>,
    changed: &mut usize,
) -> anyhow::Result<()> {
    if depth > MAX_DEPTH {
        bail!(
            "{} is nested more than {MAX_DEPTH} levels deep; refusing to hand it over",
            dir.display()
        );
    }
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry
            .with_context(|| format!("reading {}", dir.display()))?
            .path();
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        // Already the user's, by an earlier start that stopped half way. A directory
        // changes owner only after its contents, so its subtree is the user's too.
        if meta.uid() == to_uid {
            continue;
        }
        if meta.uid() != from_uid {
            bail!(
                "{} belongs to uid {}, neither root nor run_as_user (uid {to_uid}); \
                 chown -R the data directory to run_as_user",
                path.display(),
                meta.uid()
            );
        }
        let kind = meta.file_type();
        if kind.is_dir() {
            walk(&path, depth + 1, from_uid, to_uid, chown, changed)?;
        } else if kind.is_file() {
            // A second link may name a file outside this directory, which the user
            // must not be given.
            if meta.nlink() > 1 {
                bail!(
                    "{} has {} hard links; refusing to change the owner of a file that \
                     is also linked from elsewhere",
                    path.display(),
                    meta.nlink()
                );
            }
        } else if !kind.is_symlink() {
            // A device node, socket or FIFO: nothing the Gateway creates, and a
            // device node handed to the user would give it the device.
            bail!(
                "{} is not a regular file, a directory or a symbolic link; refusing to \
                 hand it to run_as_user",
                path.display()
            );
        }
        // `lchown`: a symbolic link changes owner itself; what it points to does not.
        chown(&path).with_context(|| format!("handing {} to run_as_user", path.display()))?;
        *changed += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn me() -> u32 {
        nix::unistd::Uid::current().as_raw()
    }

    /// Hands `dir` over from the test's own uid to a uid nobody uses, recording the
    /// paths it would change, relative to `dir`.
    fn record(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
        let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let mut seen = Vec::new();
        let n = hand_over_with(dir, me(), me() + 7, &mut |p: &Path| {
            seen.push(p.strip_prefix(&root).unwrap().to_path_buf());
            Ok(())
        })?;
        assert_eq!(n, seen.len(), "the count is the number of paths changed");
        Ok(seen)
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn position(seen: &[PathBuf], path: &str) -> usize {
        seen.iter()
            .position(|p| p == Path::new(path))
            .unwrap_or_else(|| panic!("{path} was not handed over: {seen:?}"))
    }

    #[test]
    fn everything_in_the_directory_changes_owner_contents_before_their_directory() {
        let dir = private_dir();
        let d = dir.path();
        std::fs::write(d.join("identity.json"), b"{}").unwrap();
        std::fs::create_dir_all(d.join("recording-spool/quarantine")).unwrap();
        std::fs::write(d.join("recording-spool/quarantine/old.spool"), b"x").unwrap();
        std::fs::write(d.join("recording-spool/live.spool"), b"x").unwrap();

        let seen = record(d).unwrap();
        assert_eq!(seen.len(), 6, "{seen:?}");
        assert_eq!(
            seen.last().unwrap(),
            Path::new(""),
            "the directory itself goes last"
        );
        assert!(
            position(&seen, "recording-spool/quarantine/old.spool")
                < position(&seen, "recording-spool/quarantine")
        );
        assert!(position(&seen, "recording-spool/quarantine") < position(&seen, "recording-spool"));
        assert!(position(&seen, "recording-spool/live.spool") < position(&seen, "recording-spool"));
        position(&seen, "identity.json");
    }

    #[test]
    fn a_symbolic_link_changes_owner_itself_and_is_not_followed() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"x").unwrap();
        let dir = private_dir();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();

        let seen = record(dir.path()).unwrap();
        assert_eq!(seen, [PathBuf::from("link"), PathBuf::new()]);
    }

    #[test]
    fn a_directory_already_the_users_changes_nothing() {
        // Every start after the first: the test's own directory, handed to itself.
        let dir = private_dir();
        std::fs::write(dir.path().join("identity.json"), b"{}").unwrap();
        let mut calls = 0;
        let n = hand_over_with(dir.path(), 0, me(), &mut |_: &Path| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((n, calls), (0, 0));
    }

    #[test]
    fn a_directory_others_can_reach_into_is_refused() {
        for mode in [0o750, 0o705, 0o755, 0o777] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            let err = record(dir.path()).unwrap_err().to_string();
            assert!(err.contains("chmod 700"), "mode {mode:o}: {err}");
        }
    }

    #[test]
    fn a_directory_of_another_user_is_refused() {
        let dir = private_dir();
        let err = hand_over_with(dir.path(), me() + 1, me() + 2, &mut |_: &Path| Ok(()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("neither root nor run_as_user"), "{err}");
    }

    #[test]
    fn a_file_with_a_second_hard_link_is_refused() {
        let dir = private_dir();
        std::fs::write(dir.path().join("identity.json"), b"{}").unwrap();
        std::fs::hard_link(
            dir.path().join("identity.json"),
            dir.path().join("elsewhere"),
        )
        .unwrap();
        let err = record(dir.path()).unwrap_err().to_string();
        assert!(err.contains("hard links"), "{err}");
    }

    #[test]
    fn a_socket_in_the_directory_is_refused() {
        let dir = private_dir();
        let _listener = std::os::unix::net::UnixListener::bind(dir.path().join("sock")).unwrap();
        let err = record(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("not a regular file, a directory or a symbolic link"),
            "{err}"
        );
    }

    #[test]
    fn a_missing_directory_is_created_private_then_handed_over() {
        let parent = private_dir();
        let dir = parent.path().join("data");
        let seen = record(&dir).unwrap();
        assert_eq!(seen, [PathBuf::new()]);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_tree_deeper_than_the_bound_is_refused() {
        let dir = private_dir();
        let mut deep = dir.path().to_path_buf();
        for _ in 0..=MAX_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let err = record(dir.path()).unwrap_err().to_string();
        assert!(err.contains("levels deep"), "{err}");
    }

    /// A link root itself made at the configured path (data_dir moved to another
    /// volume, say) is followed, and its target is handed over.
    #[test]
    fn a_link_root_owns_at_the_configured_path_is_followed() {
        let target = private_dir();
        std::fs::write(target.path().join("identity.json"), b"{}").unwrap();
        let staging = private_dir();
        let link = staging.path().join("data");
        std::os::unix::fs::symlink(target.path(), &link).unwrap();

        let seen = record(&link).unwrap();
        assert_eq!(seen, [PathBuf::from("identity.json"), PathBuf::new()]);
    }

    /// A symbolic link the test plants straight in /tmp, which is root's and sticky,
    /// so a route to it passes every directory check and reaches the link itself.
    /// The link is removed when the guard drops.
    struct PlantedLink(PathBuf);

    impl PlantedLink {
        fn to(target: &Path, name: &str) -> Self {
            let path = PathBuf::from(format!("/tmp/sl-handover-{}-{name}", std::process::id()));
            std::os::unix::fs::symlink(target, &path).unwrap();
            Self(path)
        }
    }

    impl Drop for PlantedLink {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Security review of #139: the configured path was canonicalised, so a link at
    /// it was followed whoever owned it, and a link planted under a parent someone
    /// else can write pointed root's change of owner at a tree of their choosing.
    /// Here the link belongs to the test's own uid, which `from_uid` does not match.
    #[test]
    fn regression_a_non_root_top_level_symlink_is_refused_before_it_is_followed() {
        let victim = private_dir();
        let planted = PlantedLink::to(victim.path(), "spool");

        let err = hand_over_with(&planted.0, me() + 1, me() + 7, &mut |_: &Path| Ok(()))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("symbolic link owned by uid"),
            "the symlink guard must fire first: {err}"
        );
    }

    /// The same, one component up: a link someone else owns anywhere on the route
    /// is refused, not only at its last component.
    #[test]
    fn a_link_someone_else_owns_earlier_on_the_route_is_refused() {
        let victim = private_dir();
        std::fs::create_dir(victim.path().join("data")).unwrap();
        let planted = PlantedLink::to(victim.path(), "lib");

        let err = hand_over_with(
            &planted.0.join("data"),
            me() + 1,
            me() + 7,
            &mut |_: &Path| Ok(()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("symbolic link owned by uid"), "{err}");
    }

    /// A directory on the route that others can write would let them swap the data
    /// directory between the checks and the walk. Sticky ones, like /tmp, are fine:
    /// every test here runs under /tmp.
    #[test]
    fn a_route_through_a_directory_others_can_write_is_refused() {
        let shared = tempfile::tempdir().unwrap();
        std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let data = shared.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = record(&data).unwrap_err().to_string();
        assert!(err.contains("others can write it"), "{err}");

        // The same directory made sticky: only an entry's owner can move it.
        std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(record(&data).unwrap(), [PathBuf::new()]);
    }

    #[test]
    fn a_route_through_a_directory_of_another_user_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        std::fs::create_dir(&data).unwrap();
        // The parent belongs to the test's uid, which is neither "root" (0) nor `from_uid`.
        let err = hand_over_with(&data, me() + 1, me() + 7, &mut |_: &Path| Ok(()))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not root; refusing to hand over a directory reached"),
            "{err}"
        );
    }

    #[test]
    fn a_missing_directory_needs_its_parent() {
        let parent = private_dir();
        let err = record(&parent.path().join("missing/data"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn a_file_is_not_a_directory_to_hand_over() {
        let dir = private_dir();
        let file = dir.path().join("data");
        std::fs::write(&file, b"x").unwrap();
        let err = record(&file).unwrap_err().to_string();
        assert!(err.contains("is not a directory"), "{err}");
    }
}
