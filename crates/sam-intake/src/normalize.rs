//! Payload normalization.
//!
//! * directories become 0755, files 0755 (if any exec bit) or 0644
//! * setuid/setgid/sticky and world-writable bits are dropped
//! * relative symlinks that lead out of the AppDir, or round in a loop,
//!   are removed; each is followed link by link inside the AppDir
//!   ([`sam_detect::inside`]), so a chain of links is judged as a whole,
//!   and only once every folder is open, so a folder the image locked
//!   hides no link on the way
//! * device nodes, FIFOs and sockets are removed
//! * file count / total size limits are enforced

use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_files: u64,
    pub max_bytes: u64,
    pub max_seconds: u64,
    /// How much memory (bytes) an unpacking may use: the memory cgroup's
    /// limit where the system offers one ([`crate::memory_limit`]); each
    /// program's address space is at least 8 GiB, or this when higher. 0
    /// asks for no cgroup.
    pub max_memory: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_files: 200_000,
            max_bytes: 8 * 1024 * 1024 * 1024,
            max_seconds: 600,
            max_memory: 4 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct NormalizeReport {
    pub file_count: u64,
    pub total_size: u64,
    pub setid_removed: Vec<String>,
    pub removed_symlinks: Vec<String>,
    pub removed_special: Vec<String>,
    pub absolute_symlinks: u64,
    pub suspicious: Vec<String>,
}

impl NormalizeReport {
    pub fn all_suspicious(&self) -> Vec<String> {
        let mut v = Vec::new();
        v.extend(
            self.setid_removed
                .iter()
                .map(|p| sam_core::i18n::trf("setuid/setgid bit removed: {path}", &[("path", &p)])),
        );
        v.extend(self.removed_symlinks.iter().map(|p| {
            sam_core::i18n::trf(
                "link leading out of the app or round in a loop removed: {path}",
                &[("path", &p)],
            )
        }));
        v.extend(
            self.removed_special
                .iter()
                .map(|p| sam_core::i18n::trf("special file removed: {path}", &[("path", &p)])),
        );
        v.extend(self.suspicious.iter().cloned());
        v
    }
}

/// A relative link the walk met, judged once every folder is open.
struct Link {
    /// The link itself.
    path: PathBuf,
    /// The folder it lies in, relative to the AppDir.
    dir: PathBuf,
    target: PathBuf,
    /// The link relative to the AppDir, for the report.
    display: String,
}

pub fn normalize(root: &Path, limits: &Limits, started: Instant) -> Result<NormalizeReport> {
    let mut r = NormalizeReport::default();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("permissions of {}", root.display()))?;
    let mut links = Vec::new();
    walk(root, Path::new(""), limits, started, &mut r, &mut links)?;
    // The links are judged only now that the walk has opened every folder:
    // a folder the image locked would hide the links in it from a link
    // judged before it, so a chain through it could lead out unseen. And
    // every link is judged before any is removed, so the result does not
    // depend on the order the folders are listed in (review of PR 222, M1).
    let mut out = Vec::new();
    for l in links {
        within_time(limits, started)?;
        if escapes(root, &l.dir, &l.target) {
            out.push(l);
        }
    }
    for l in out {
        fs::remove_file(&l.path)?;
        r.removed_symlinks
            .push(format!("{} -> {}", l.display, l.target.display()));
    }
    Ok(r)
}

/// Fails once the unpacking has taken longer than its time limit.
fn within_time(limits: &Limits, started: Instant) -> Result<()> {
    if started.elapsed().as_secs() > limits.max_seconds {
        return Err(crate::extract::limit_error(sam_core::i18n::trf(
            "unpacking limit exceeded: it took longer than {seconds} seconds",
            &[("seconds", &limits.max_seconds)],
        )));
    }
    Ok(())
}

fn walk(
    root: &Path,
    rel: &Path,
    limits: &Limits,
    started: Instant,
    r: &mut NormalizeReport,
    links: &mut Vec<Link>,
) -> Result<()> {
    let dir = root.join(rel);
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let rel_path = rel.join(&name);
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        let ft = meta.file_type();

        r.file_count += 1;
        if r.file_count > limits.max_files {
            return Err(crate::extract::limit_error(sam_core::i18n::trf(
                "unpacking limit exceeded: more than {count} files",
                &[("count", &limits.max_files)],
            )));
        }
        within_time(limits, started)?;

        let display = rel_path.display().to_string();
        if ft.is_symlink() {
            let target = fs::read_link(&path)?;
            if target.is_absolute() {
                // Only meaningful inside the sandbox; SAM never follows it host-side.
                r.absolute_symlinks += 1;
            } else {
                links.push(Link {
                    path,
                    dir: rel.to_path_buf(),
                    target,
                    display,
                });
            }
        } else if ft.is_dir() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("permissions of {}", path.display()))?;
            walk(root, &rel_path, limits, started, r, links)?;
        } else if ft.is_file() {
            let mode = meta.permissions().mode();
            if mode & 0o6000 != 0 {
                r.setid_removed.push(display.clone());
            }
            let new_mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
            if mode & 0o7777 != new_mode {
                fs::set_permissions(&path, fs::Permissions::from_mode(new_mode))
                    .with_context(|| format!("permissions of {}", path.display()))?;
            }
            r.total_size += meta.len();
            if r.total_size > limits.max_bytes {
                return Err(crate::extract::limit_error(sam_core::i18n::trf(
                    "unpacking limit exceeded: more than {size} unpacked",
                    &[("size", &sam_core::util::human_size(limits.max_bytes))],
                )));
            }
            let lname = name.to_string_lossy().to_lowercase();
            if lname.ends_with(".ko") || lname.ends_with(".ko.xz") || lname.ends_with(".ko.zst") {
                r.suspicious.push(format!("kernel module: {display}"));
            }
        } else {
            let kind = if ft.is_fifo() {
                "fifo"
            } else if ft.is_socket() {
                "socket"
            } else if ft.is_char_device() {
                "character device"
            } else if ft.is_block_device() {
                "block device"
            } else {
                "unknown"
            };
            fs::remove_file(&path)?;
            r.removed_special.push(format!("{display} ({kind})"));
        }
    }
    Ok(())
}

/// Does a relative symlink with `target`, lying in folder `link_dir` of the
/// AppDir `root` (relative to it), lead out of `root`, or round in a loop?
/// The target is followed link by link inside `root`
/// ([`sam_detect::inside::follow`]): a link it passes on the way counts
/// where it leads, not by its text. A walk that reaches a link to an
/// absolute path does not escape: that link is meaningful only inside the
/// sandbox, and SAM never follows it outside one.
pub fn escapes(root: &Path, link_dir: &Path, target: &Path) -> bool {
    if target.is_absolute() {
        return false;
    }
    sam_detect::inside::follow(root, &link_dir.join(target)) == sam_detect::inside::Walked::Outside
}

/// Resolve `rel` inside `root`, refusing anything that ends up outside it
/// (absolute symlinks to host paths, `..` tricks). Used for every host-side
/// read of payload files (icons, desktop entries).
pub fn safe_resolve(root: &Path, rel: &Path) -> Option<PathBuf> {
    let root = fs::canonicalize(root).ok()?;
    let p = fs::canonicalize(root.join(rel)).ok()?;
    p.starts_with(&root).then_some(p)
}

/// Turn an archive path into a safe relative path, or `None` if it is the
/// root or tries to traverse upwards.
pub fn sanitize_archive_path(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(n) => out.push(n),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Unpacking stops with a clear error when it takes longer than the time
    /// limit, so a huge or hostile AppImage cannot keep SAM busy forever.
    #[test]
    fn unpacking_stops_at_the_time_limit() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), b"").unwrap();
        let lim = Limits {
            max_seconds: 0,
            ..Default::default()
        };
        let started = Instant::now() - std::time::Duration::from_secs(2);
        let err = normalize(d.path(), &lim, started).unwrap_err().to_string();
        assert!(err.contains("took longer than 0 seconds"), "{err}");
    }

    /// A symlink that points outside the unpacked app is recognized.
    #[test]
    fn symlinks_pointing_outside_the_app_are_recognized() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        assert!(!escapes(
            root,
            Path::new("usr/lib"),
            Path::new("libfoo.so.1")
        ));
        assert!(!escapes(
            root,
            Path::new("usr/lib"),
            Path::new("../../AppRun")
        ));
        assert!(escapes(
            root,
            Path::new("usr/lib"),
            Path::new("../../../etc/passwd")
        ));
        assert!(escapes(root, Path::new(""), Path::new("../x")));
        assert!(!escapes(root, Path::new("a"), Path::new("./b/../c")));
    }

    /// A chain of links is judged where it leads, link by link, not by the
    /// text of its last link: `a/up -> ..` stays inside the app, but
    /// `esc -> a/up/..` passes through it to one folder above the app and
    /// is removed, and so are links that go round in a loop. A relative
    /// link that reaches a link to an absolute path stays: both mean
    /// something only inside the sandbox, and SAM never follows them
    /// outside one (review S5-2).
    #[test]
    fn a_link_chain_out_of_the_app_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("AppDir");
        fs::create_dir_all(root.join("a")).unwrap();
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        fs::write(root.join("AppRun"), b"#!/bin/sh\n").unwrap();
        fs::write(root.join("usr/lib/libfoo.so.1"), b"x").unwrap();
        symlink("..", root.join("a/up")).unwrap();
        symlink("a/up/..", root.join("esc")).unwrap();
        // Two steps through the chain, each of which reads as inside.
        symlink("../a/up/a/up/..", root.join("usr/deep")).unwrap();
        // Loops: each of these links leads back to itself.
        symlink("a/../round", root.join("round")).unwrap();
        symlink("self", root.join("self")).unwrap();
        // Through a kept absolute link: meaningful only in the sandbox.
        symlink("/usr", root.join("abs")).unwrap();
        symlink("abs/../..", root.join("through-abs")).unwrap();
        // Chains that stay inside are kept.
        symlink("a/up/AppRun", root.join("start")).unwrap();
        symlink("libfoo.so.1", root.join("usr/lib/libfoo.so")).unwrap();
        symlink("../../a/up/usr/lib/libfoo.so", root.join("usr/lib/again")).unwrap();

        let r = normalize(&root, &Limits::default(), Instant::now()).unwrap();
        let gone = |p: &str| fs::symlink_metadata(root.join(p)).is_err();
        for p in ["esc", "usr/deep", "round", "self"] {
            assert!(gone(p), "{p} leads out of the app or loops: {r:?}");
        }
        for p in [
            "a/up",
            "abs",
            "through-abs",
            "start",
            "usr/lib/libfoo.so",
            "usr/lib/again",
        ] {
            assert!(!gone(p), "{p} stays inside the app or the sandbox: {r:?}");
        }
        assert_eq!(r.removed_symlinks.len(), 4, "{r:?}");
        assert!(
            r.removed_symlinks.iter().any(|l| l == "esc -> a/up/.."),
            "{r:?}"
        );
    }

    /// A chain through folders the image locked is judged as the finished
    /// folder leads, whichever folder is listed first: `p/l1` passes
    /// `q/u1 -> ..` and `q/l2` passes `p/u2 -> ..`, so each climbs one
    /// folder above the app, although a link judged before the other
    /// folder was opened would take `u1` or `u2` for a plain name and keep
    /// it (review of PR 222, M1). `u1` and `u2` lead to the app's top and
    /// stay.
    #[test]
    fn a_link_chain_through_a_locked_folder_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("AppDir");
        let (p, q) = (root.join("p"), root.join("q"));
        fs::create_dir_all(&p).unwrap();
        fs::create_dir_all(&q).unwrap();
        symlink("../q/u1/..", p.join("l1")).unwrap();
        symlink("..", p.join("u2")).unwrap();
        symlink("../p/u2/..", q.join("l2")).unwrap();
        symlink("..", q.join("u1")).unwrap();
        for dir in [&p, &q] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let locked = fs::symlink_metadata(q.join("u1")).is_err();
        let r = normalize(&root, &Limits::default(), Instant::now());
        for dir in [&p, &q] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(
            locked,
            "mode 000 must lock the folder: run as a normal user"
        );
        let r = r.unwrap();
        let gone = |p: &str| fs::symlink_metadata(root.join(p)).is_err();
        for l in ["p/l1", "q/l2"] {
            assert!(gone(l), "{l} leads out of the app: {r:?}");
        }
        for l in ["p/u2", "q/u1"] {
            assert!(!gone(l), "{l} leads to the app's top: {r:?}");
        }
        assert_eq!(r.removed_symlinks.len(), 2, "{r:?}");
    }

    /// Paths from the AppImage image are made relative, and paths that climb out with .. are refused.
    #[test]
    fn paths_climbing_out_of_the_image_are_refused() {
        assert_eq!(
            sanitize_archive_path(Path::new("/usr/bin/x")),
            Some(PathBuf::from("usr/bin/x"))
        );
        assert_eq!(sanitize_archive_path(Path::new("/")), None);
        assert_eq!(sanitize_archive_path(Path::new("a/../../b")), None);
    }

    /// Unpacking removes setuid bits and makes files read-only for others.
    #[test]
    fn unpacking_removes_setuid_bits() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        fs::write(root.join("AppRun"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(root.join("AppRun"), fs::Permissions::from_mode(0o4777)).unwrap();
        fs::write(root.join("data.txt"), b"x").unwrap();
        fs::set_permissions(root.join("data.txt"), fs::Permissions::from_mode(0o666)).unwrap();
        symlink("../../../../etc/shadow", root.join("usr/lib/evil")).unwrap();
        symlink("../../AppRun", root.join("usr/lib/ok")).unwrap();
        symlink("/usr/share/icons/x.png", root.join(".DirIcon")).unwrap();
        // Special files: a FIFO and a socket (device nodes need root).
        assert!(std::process::Command::new("mkfifo")
            .arg(root.join("usr/lib/pipe"))
            .status()
            .unwrap()
            .success());
        let _sock = std::os::unix::net::UnixListener::bind(root.join("usr/lib/sock")).unwrap();
        let r = normalize(root, &Limits::default(), Instant::now()).unwrap();
        assert!(
            fs::symlink_metadata(root.join("usr/lib/pipe")).is_err(),
            "FIFO removed"
        );
        assert!(
            fs::symlink_metadata(root.join("usr/lib/sock")).is_err(),
            "socket removed"
        );
        assert_eq!(
            fs::metadata(root.join("AppRun"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::metadata(root.join("data.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
        assert_eq!(r.setid_removed, vec!["AppRun"]);
        assert!(
            !root.join("usr/lib/evil").exists()
                && fs::symlink_metadata(root.join("usr/lib/evil")).is_err()
        );
        assert!(fs::symlink_metadata(root.join("usr/lib/ok")).is_ok());
        assert_eq!(r.absolute_symlinks, 1);
        // Host-side reads refuse the absolute link.
        assert!(safe_resolve(root, Path::new(".DirIcon")).is_none());
        assert!(safe_resolve(root, Path::new("usr/lib/ok")).is_some());
    }

    /// Unpacking stops when the AppImage contains more files than the limit.
    #[test]
    fn unpacking_stops_at_the_file_limit() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..5 {
            fs::write(d.path().join(format!("f{i}")), b"").unwrap();
        }
        let lim = Limits {
            max_files: 3,
            ..Default::default()
        };
        assert!(normalize(d.path(), &lim, Instant::now()).is_err());
    }
}
