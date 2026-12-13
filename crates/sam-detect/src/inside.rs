//! Where a path inside an unpacked AppImage leads, and how SAM opens a file
//! there. One walk decides it for the unpacking, which removes links that
//! lead out of the app, and for the analysis, which reads start scripts,
//! programs and Qt plugins (review S5-2, audit re-check I-F9). Other parts
//! of SAM judge the app's files by rules of their own (`real_place_walk` in
//! sam-sandbox, `safe_resolve` in sam-intake).
//!
//! The walk follows the path by hand, one name at a time, and each link on
//! the way as it meets it, so a chain of links is judged as the kernel
//! would follow it, not by the text of its last link alone: `a/up -> ..`
//! together with `esc -> a/up/..` leads one folder above the app, although
//! `a/up/..` alone reads as a place inside it. Nothing is opened; the walk
//! only looks at names (`lstat`) and reads link texts. A name it cannot
//! look up, because a folder on the way may not be searched, ends the walk
//! as outside: what lies behind it is unknown.
//!
//! The walk assumes that nothing changes the app's folder while SAM uses
//! its answer. The app cannot: its folder is bound read-only into its
//! sandbox, or under an overlay that writes its changes elsewhere, and the
//! unpacking tools have ended before the folder is judged. SAM itself can:
//! *Unpack Again* swaps the whole folder by its name. So a read does not
//! look the place up by its whole path again: [`open_file`] opens the
//! app's folder by its name, and then each name below it one at a time,
//! following no link on the way, so a link that appears there after the
//! walk is refused, never followed. After a swap, a read may land in the
//! new folder, which is SAM's own unpacked output too.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// How many links one walk follows at most: the kernel's own limit
/// (`MAXSYMLINKS`). A walk that meets more goes round in a loop, or is
/// built to look like one.
pub const MAX_LINKS: usize = 40;

/// Where a path inside an app's folder leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Walked {
    /// To this place inside the app's folder, every link on the way
    /// followed. The place itself may not exist (a name that does not exist
    /// is walked by its text); nothing on the way to it is a link.
    Inside(PathBuf),
    /// To a link whose target is an absolute path. Such a link means
    /// something only inside the app's sandbox, so it is kept there, and
    /// SAM never follows it outside one.
    Absolute,
    /// Out of the app's folder (a `..` above its top), round in a loop
    /// (more than [`MAX_LINKS`] links), through a link that could not be
    /// read, or past a name that could not be looked up.
    Outside,
}

/// One step still to walk.
enum Step {
    Up,
    Name(OsString),
}

/// The steps of `path` in the order they are walked, last step first (a
/// stack). An absolute path gives `None`.
fn steps(path: &Path) -> Option<Vec<Step>> {
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => out.push(Step::Up),
            Component::Normal(n) => out.push(Step::Name(n.to_owned())),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    out.reverse();
    Some(out)
}

/// Where `rel`, a path relative to the app's folder `root`, leads: walked
/// name by name from `root`, each link on the way followed where it lies.
/// A relative link is followed from the folder it lies in; one whose
/// target is absolute ends the walk ([`Walked::Absolute`]). A `..` above
/// `root`, more than [`MAX_LINKS`] links, a link that cannot be read, or a
/// name that cannot be looked up for any reason but its absence ends it as
/// [`Walked::Outside`]. A name that does not exist, or that lies below a
/// file, is walked as a plain name, so a `..` after it counts by its text,
/// as the kernel stops there too.
pub fn follow(root: &Path, rel: &Path) -> Walked {
    let Some(mut todo) = steps(rel) else {
        return Walked::Absolute;
    };
    let mut here = root.to_path_buf();
    let mut depth = 0usize;
    let mut links = 0usize;
    while let Some(step) = todo.pop() {
        match step {
            Step::Up => {
                if depth == 0 {
                    return Walked::Outside;
                }
                here.pop();
                depth -= 1;
            }
            Step::Name(name) => {
                let next = here.join(&name);
                let is_link = match fs::symlink_metadata(&next) {
                    Ok(m) => m.file_type().is_symlink(),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        false
                    }
                    // A folder on the way that may not be searched: whether
                    // the name is a link, and where it leads, is unknown.
                    Err(_) => return Walked::Outside,
                };
                if !is_link {
                    here = next;
                    depth += 1;
                    continue;
                }
                links += 1;
                if links > MAX_LINKS {
                    return Walked::Outside;
                }
                let Ok(target) = fs::read_link(&next) else {
                    return Walked::Outside;
                };
                let Some(more) = steps(&target) else {
                    return Walked::Absolute;
                };
                // The link's target is walked from the folder the link lies
                // in, before the rest of the path (`more` is a stack too).
                todo.extend(more);
            }
        }
    }
    Walked::Inside(here)
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

/// Opens `name` in the folder `dir` without reading it and without
/// following a link (`O_PATH`, `O_NOFOLLOW`): a link is opened as itself.
fn open_at(dir: &OwnedFd, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let name = CString::new(name.as_bytes()).map_err(|_| refused("a name with a NUL byte"))?;
    // SAFETY: `dir` is an open descriptor and `name` a NUL-terminated
    // string that lives until the call returns; openat only reads it.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by openat, so it is open and owned by
    // nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens the regular file `path`, a place inside the app's folder `root`
/// that a walk ([`Walked::Inside`]) or a listing of the folder found, for
/// reading, following no link: each folder on the way is opened from the
/// one before it, without following a link (`openat` with `O_NOFOLLOW`),
/// and the file is opened for reading only after its type, read through a
/// handle that cannot read (`O_PATH`), shows a regular file, and then
/// through that handle, never by its name again. A link anywhere on the
/// way, a named pipe, a device or a folder is refused unopened, so it has
/// no side effect and makes nothing wait. A path not below `root`, or with
/// `..` in it, is refused too.
pub fn open_file(root: &Path, path: &Path) -> io::Result<File> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| refused("not inside the app's folder"))?;
    let mut names = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(n) => names.push(n),
            Component::CurDir => {}
            _ => return Err(refused("not a plain path inside the app's folder")),
        }
    }
    let Some((last, folders)) = names.split_last() else {
        return Err(refused("the app's folder itself"));
    };
    let mut at: OwnedFd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(root)?
        .into();
    for name in folders {
        let next = open_at(&at, name, libc::O_DIRECTORY)?;
        if !File::from(next.try_clone()?).metadata()?.is_dir() {
            return Err(refused("not a folder"));
        }
        at = next;
    }
    let found = File::from(open_at(&at, last, 0)?);
    let meta = found.metadata()?;
    if !meta.is_file() {
        return Err(refused("not a regular file"));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(Path::new("/proc/self/fd").join(found.as_raw_fd().to_string()))?;
    let opened = f.metadata()?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err(refused("not a regular file"));
    }
    Ok(f)
}

/// Reads at most `limit` bytes of the regular file `path` inside the app's
/// folder `root`, opened as [`open_file`] does: a file there is the
/// AppImage's choice, and a huge one must not fill SAM's memory.
pub fn read_file(root: &Path, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let f = open_file(root, path)?;
    let len = f.metadata()?.len();
    let mut data = Vec::with_capacity(len.min(limit) as usize);
    f.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A chain of exactly [`MAX_LINKS`] links is followed to its end, and
    /// one link more ends the walk as outside, as the kernel refuses it.
    /// The count includes the first link of the path walked: `escapes` in
    /// the unpacking walks only a link's target, so there a link whose
    /// target starts a chain of 40 is kept, although the kernel would
    /// refuse it (harmless: it leads nowhere).
    #[test]
    fn a_walk_follows_forty_links_and_no_more() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::write(root.join("end"), b"x").unwrap();
        for (prefix, count) in [("a", MAX_LINKS), ("b", MAX_LINKS + 1)] {
            for i in 1..=count {
                let next = if i == count {
                    "end".to_string()
                } else {
                    format!("{prefix}{}", i + 1)
                };
                symlink(&next, root.join(format!("{prefix}{i}"))).unwrap();
            }
        }
        assert_eq!(
            follow(root, Path::new("a1")),
            Walked::Inside(root.join("end"))
        );
        assert_eq!(follow(root, Path::new("b1")), Walked::Outside);
    }

    /// A link to the app's top leads inside, to the top itself.
    #[test]
    fn a_link_to_the_apps_top_leads_to_the_top() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        symlink(".", root.join("x")).unwrap();
        assert_eq!(
            follow(root, Path::new("x")),
            Walked::Inside(root.to_path_buf())
        );
        assert_eq!(
            follow(root, Path::new("x/x/x")),
            Walked::Inside(root.to_path_buf())
        );
        assert_eq!(follow(root, Path::new("x/..")), Walked::Outside);
    }

    /// A name that is not UTF-8 is walked like any other.
    #[test]
    fn a_name_that_is_not_utf8_is_walked_like_any_other() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let odd = OsStr::from_bytes(b"d\xff");
        fs::create_dir(root.join(odd)).unwrap();
        fs::write(root.join(odd).join("f"), b"x").unwrap();
        symlink("../..", root.join(odd).join("up")).unwrap();
        let f = Path::new(odd).join("f");
        assert_eq!(follow(root, &f), Walked::Inside(root.join(&f)));
        assert_eq!(follow(root, &Path::new(odd).join("up")), Walked::Outside);
    }

    /// A link to an absolute path met partway ends the walk, whatever
    /// follows it, and so does a relative link that leads to one.
    #[test]
    fn an_absolute_link_partway_ends_the_walk() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        symlink("/usr", root.join("abs")).unwrap();
        symlink("abs/lib", root.join("rel")).unwrap();
        assert_eq!(follow(root, Path::new("abs/../../..")), Walked::Absolute);
        assert_eq!(follow(root, Path::new("rel/x")), Walked::Absolute);
        assert_eq!(follow(root, Path::new("/etc/passwd")), Walked::Absolute);
    }

    /// A name in a folder that may not be searched ends the walk as
    /// outside: whether it is a link is unknown. Here `q/u -> ..` leads to
    /// the app's top, so `q/u/..` leads above it, although with `u` taken
    /// for a plain name it reads as `q` (review of PR 222, M1). A name that
    /// does not exist is still walked by its text.
    #[test]
    fn a_name_that_cannot_be_looked_up_ends_the_walk_outside() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let q = root.join("q");
        fs::create_dir(&q).unwrap();
        symlink("..", q.join("u")).unwrap();
        fs::set_permissions(&q, fs::Permissions::from_mode(0o000)).unwrap();
        let locked = fs::symlink_metadata(q.join("u")).is_err();
        let walked = follow(root, Path::new("q/u/.."));
        fs::set_permissions(&q, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            locked,
            "mode 000 must lock the folder: run as a normal user"
        );
        assert_eq!(walked, Walked::Outside);
        assert_eq!(follow(root, Path::new("q/u/..")), Walked::Outside);
        assert_eq!(
            follow(root, Path::new("missing/..")),
            Walked::Inside(root.to_path_buf())
        );
    }

    /// A file inside the app is opened one name at a time and through no
    /// link: a folder on the way that is now a link, a link as the file
    /// itself, a named pipe, a place outside the app's folder and a path
    /// with `..` are each refused, and the pipe without waiting. A plain
    /// path is read (review of PR 222, S4).
    #[test]
    fn a_file_is_opened_only_through_no_link() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("AppDir");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/app.env"), b"inside").unwrap();
        let outside = d.path().join("host");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("app.env"), b"outside").unwrap();
        let file = root.join("etc/app.env");
        assert_eq!(read_file(&root, &file, 64).unwrap(), b"inside");

        // The file itself a link, to a file inside the app and outside it.
        symlink("app.env", root.join("etc/same.env")).unwrap();
        symlink(outside.join("app.env"), root.join("etc/host.env")).unwrap();
        assert!(open_file(&root, &root.join("etc/same.env")).is_err());
        assert!(open_file(&root, &root.join("etc/host.env")).is_err());

        // A folder on the way swapped for a link after a walk found it.
        fs::rename(root.join("etc"), root.join("etc.old")).unwrap();
        symlink(&outside, root.join("etc")).unwrap();
        assert!(read_file(&root, &file, 64).is_err(), "read through a link");
        fs::remove_file(root.join("etc")).unwrap();
        fs::rename(root.join("etc.old"), root.join("etc")).unwrap();

        // A named pipe: refused at once, never waited on.
        assert!(std::process::Command::new("mkfifo")
            .arg(root.join("etc/pipe"))
            .status()
            .unwrap()
            .success());
        assert!(open_file(&root, &root.join("etc/pipe")).is_err());

        assert!(open_file(&root, &outside.join("app.env")).is_err());
        assert!(open_file(&root, &root.join("etc/../etc/app.env")).is_err());
        assert!(open_file(&root, &root).is_err());
        assert_eq!(read_file(&root, &file, 3).unwrap(), b"ins");
    }
}
