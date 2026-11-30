//! The place check: whether a path names exactly the file, folder or
//! device SAM chose (same device, same inode), reached without following
//! any link, and, where SAM's sandbox mounted it, still the root of that
//! mount.
//!
//! One copy for every part of SAM that checks or holds a place: SAM's room
//! helper includes this file with `#[path]` (room-exec/main.rs is built
//! alone by rustc, statically, with the standard library only), and the
//! launcher's crates use it as `sam_core::place_check`. So this file uses
//! the standard library and the C library's `syscall`, `statx`, `fstatfs`,
//! `fstatat`, `openat` and `readlinkat` only.
//!
//! It also holds the look at the places Bubblewrap makes in a tree the
//! app can write ([`WritableTree`]), which the launcher makes before
//! Bubblewrap sets up the sandbox: one part at a time, without following
//! any link, and without `openat2`, so that it works on every kernel and
//! in every container SAM starts apps in.
//!
//! Why the mount matters: a program outside a sandbox that can write the
//! folder holding one of its places can move the place away after
//! Bubblewrap mounted it (the mount goes with the name) and put the very
//! same file back at the name (a second name, a hard link, made before).
//! Device and inode still match, but the place is no longer shown through
//! the mount Bubblewrap made, so whatever that mount gave (read-only, the
//! object SAM held instead of a name) no longer holds. The check sees the
//! moment it is made: a move made after it is not caught.
//!
//! Kernel needs: `openat2` (Linux 5.6) and the mount-root attribute of
//! `statx` (Linux 5.8). Where the kernel does not report the attribute,
//! a place that must be a mount fails the check, with a message that says
//! why.

use std::ffi::CString;
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::{c_char, c_int, c_long, c_uint};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn statx(
        dirfd: c_int,
        path: *const c_char,
        flags: c_int,
        mask: c_uint,
        buf: *mut Statx,
    ) -> c_int;
}

// The type of a place's filesystem, for SAM's messages only.
unsafe extern "C" {
    fn fstatfs(fd: c_int, buf: *mut Statfs) -> c_int;
}

// The look at the places Bubblewrap makes in a tree the app can write
// ([`WritableTree`]): what is at a name in an open folder, the folder
// there opened without following a link, and where a link there leads.
// No `openat2`: a kernel before Linux 5.6, or a container whose syscall
// filter refuses it, would stop every start with a private home.
unsafe extern "C" {
    fn fstatat(dirfd: c_int, path: *const c_char, buf: *mut Stat, flags: c_int) -> c_int;
    fn openat(dirfd: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    fn readlinkat(dirfd: c_int, path: *const c_char, buf: *mut c_char, size: usize) -> isize;
}

/// `openat2`: the same number on every architecture SAM is built for.
const SYS_OPENAT2: c_long = 437;
const AT_FDCWD: c_int = -100;
const AT_EMPTY_PATH: c_int = 0x1000;
const O_PATH: u64 = 0o10000000;
const O_CLOEXEC: u64 = 0o2000000;
/// `O_DIRECTORY`, whose number differs between the processors SAM is
/// built for.
#[cfg(not(target_arch = "aarch64"))]
const O_DIRECTORY: u64 = 0o200000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: u64 = 0o40000;
/// `O_NOFOLLOW`, whose number differs between the processors SAM is built
/// for.
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: u64 = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: u64 = 0o100000;
const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ELOOP: i32 = 40;
/// `statx`: the place is the root of a mount (Linux 5.8).
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
/// The kinds of file in `st_mode` that the walk tells apart.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;
/// The longest target of a link the walk reads (`PATH_MAX`).
const LINK_MAX: usize = 4096;

/// The start of the kernel's `struct statx` (256 bytes): the fields this
/// file reads, then room for the rest.
#[repr(C)]
struct Statx {
    mask: u32,
    blksize: u32,
    attributes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u16,
    spare0: u16,
    ino: u64,
    size: u64,
    blocks: u64,
    attributes_mask: u64,
    rest: [u64; 24],
}

/// The start of the C library's `struct statfs`: the filesystem's type,
/// then room for the rest (120 bytes on the processors SAM is built for).
#[repr(C)]
struct Statfs {
    f_type: c_long,
    rest: [u64; 15],
}

/// The C library's `struct stat` on x86-64: the fields the walk reads
/// (the kind of file, and the device a device node stands for), then room
/// for the rest (144 bytes).
#[cfg(not(target_arch = "aarch64"))]
#[repr(C)]
struct Stat {
    dev: u64,
    ino: u64,
    nlink: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    pad0: u32,
    rdev: u64,
    rest: [u64; 12],
}

/// The C library's `struct stat` on aarch64 (128 bytes), as above.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct Stat {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    rest: [u64; 11],
}

/// `struct open_how` of `openat2`.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// What a place must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// The root of a mount that shows the file, folder or device with
    /// this device and inode.
    MountOf { dev: u64, ino: u64 },
}

/// Why a place is not what SAM chose.
#[derive(Debug)]
pub enum Mismatch {
    /// It cannot be reached without following a link: a link lies on its
    /// way (`ELOOP`), it is missing, or it cannot be opened.
    NotReached(io::Error),
    /// Another file, folder or device is there (its device and inode).
    Other { dev: u64, ino: u64 },
    /// The file, folder or device SAM chose, but not the root of a mount
    /// where a mount was made.
    NotAMount,
    /// The kernel does not report whether a place is the root of a mount.
    MountUnknown,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mismatch::NotReached(e) if e.raw_os_error() == Some(ELOOP) => {
                write!(f, "a link lies on its way")
            }
            Mismatch::NotReached(e) => write!(f, "it cannot be opened: {e}"),
            Mismatch::Other { .. } => write!(f, "another file, folder or device is there"),
            Mismatch::NotAMount => write!(
                f,
                "it is no longer shown through the mount made there (moved away)"
            ),
            Mismatch::MountUnknown => write!(
                f,
                "this kernel does not report whether a place is a mount (Linux 5.8 or newer is needed)"
            ),
        }
    }
}

/// Checks that `at` is what `expect` says, reached without following any
/// link (not even in its last part).
pub fn check(at: &Path, expect: &Expect) -> Result<(), Mismatch> {
    let fd = open_no_link(at).map_err(Mismatch::NotReached)?;
    let found = identity(&fd).map_err(Mismatch::NotReached)?;
    let root = mount_root(&fd).map_err(Mismatch::NotReached)?;
    verdict(found, root, expect)
}

/// The verdict on what was found (device and inode, and whether it is the
/// root of a mount, `None` when the kernel does not say).
fn verdict(found: (u64, u64), root: Option<bool>, expect: &Expect) -> Result<(), Mismatch> {
    match *expect {
        Expect::MountOf { dev, ino } => {
            if found != (dev, ino) {
                return Err(Mismatch::Other {
                    dev: found.0,
                    ino: found.1,
                });
            }
            match root {
                Some(true) => Ok(()),
                Some(false) => Err(Mismatch::NotAMount),
                None => Err(Mismatch::MountUnknown),
            }
        }
    }
}

/// Device and inode of what the absolute path `p` names, opened without
/// following any link.
pub fn held_identity(p: &Path) -> io::Result<(u64, u64)> {
    identity(&open_no_link(p)?)
}

/// Device and inode of an open file, folder or device (also one opened
/// with `O_PATH`).
pub fn identity(fd: &OwnedFd) -> io::Result<(u64, u64)> {
    let m = metadata(fd)?;
    Ok((m.dev(), m.ino()))
}

/// What an open file, folder or device is (also one opened with
/// `O_PATH`): its kind, device, inode and links.
pub fn metadata(fd: &OwnedFd) -> io::Result<std::fs::Metadata> {
    // SAFETY: a second owner of `fd` that never closes it (ManuallyDrop):
    // it only asks for the metadata while `fd` is borrowed.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd.as_raw_fd()) });
    file.metadata()
}

/// Whether `fd` is the root of a mount; `None` when the kernel does not
/// report it.
fn mount_root(fd: &OwnedFd) -> io::Result<Option<bool>> {
    // SAFETY: an all-zero statx is a valid value of plain integers.
    let mut st: Statx = unsafe { std::mem::zeroed() };
    // SAFETY: statx of our own descriptor (an empty path with
    // AT_EMPTY_PATH) writes at most the 256 bytes of `st`.
    let r = unsafe { statx(fd.as_raw_fd(), c"".as_ptr(), AT_EMPTY_PATH, 0, &mut st) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mount_root_answer(st.attributes_mask, st.attributes))
}

/// The answer of `statx` on the mount root: `None` when the kernel does
/// not report the attribute (its bit is missing from `mask`), otherwise
/// whether the attribute is set. Other bits of either value never count.
fn mount_root_answer(mask: u64, attributes: u64) -> Option<bool> {
    (mask & STATX_ATTR_MOUNT_ROOT != 0).then_some(attributes & STATX_ATTR_MOUNT_ROOT != 0)
}

/// Opens `p` (`O_PATH`, close-on-exec) and follows every link, as
/// Bubblewrap does with a path it binds.
pub fn open_path(p: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    // Read access is O_RDONLY, which is 0: the flags are O_PATH and
    // close-on-exec (the standard library adds it) only.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH as c_int)
        .open(p)
        .map(OwnedFd::from)
}

/// Opens the absolute path `p` (`O_PATH`, close-on-exec) without
/// following any link in it, also not in its last part: a link anywhere
/// refuses (`ELOOP`).
pub fn open_no_link(p: &Path) -> io::Result<OwnedFd> {
    if !p.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    openat2(AT_FDCWD, p, 0, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)
}

/// [`open_no_link`] for a folder (`O_DIRECTORY`): an automount point at the
/// place is mounted first, as Bubblewrap's mount of the place mounts it,
/// so the handle names the folder Bubblewrap shows. Anything but a folder
/// at the place refuses (`ENOTDIR`).
pub fn open_folder_no_link(p: &Path) -> io::Result<OwnedFd> {
    if !p.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    openat2(
        AT_FDCWD,
        p,
        O_DIRECTORY,
        RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

/// The type of the filesystem an open file, folder or device lies on
/// (`statfs`, also through a handle opened with `O_PATH`): a number such
/// as `0x9123683e` for btrfs, which [`filesystem_name`] names.
pub fn filesystem_type(fd: &OwnedFd) -> io::Result<u64> {
    // SAFETY: an all-zero statfs is a valid value of plain integers.
    let mut st: Statfs = unsafe { std::mem::zeroed() };
    // SAFETY: fstatfs of our own descriptor writes at most the C library's
    // struct statfs, which fits in `st`.
    let r = unsafe { fstatfs(fd.as_raw_fd(), &mut st) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.f_type as u64)
}

/// A filesystem type ([`filesystem_type`]) by its usual name, or as its
/// number when SAM does not know it.
pub fn filesystem_name(kind: u64) -> String {
    let name = match kind {
        0x9123_683e => "btrfs",
        0xef53 => "ext4",
        0x5846_5342 => "xfs",
        0x2fc1_2fc1 => "zfs",
        0xf2f5_2010 => "f2fs",
        0x0102_1994 => "tmpfs",
        0x8584_58f6 => "ramfs",
        0x794c_7630 => "overlayfs",
        0x6573_5546 => "FUSE",
        0x4d44 => "FAT",
        0x2011_bab0 => "exFAT",
        0x5346_544e => "NTFS",
        0x7366_746e => "NTFS",
        0x6969 => "NFS",
        0xff53_4d42 => "CIFS",
        0xfe53_4d42 => "SMB",
        0x0187 => "autofs",
        0x7373_6673 => "squashfs",
        0x9fa0 => "proc",
        _ => return format!("type {kind:#x}"),
    };
    name.to_string()
}

/// Opens `rel` strictly beneath the open folder `dir` (`O_PATH`,
/// close-on-exec), through no link at all.
pub fn open_beneath(dir: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    openat2(
        dir.as_raw_fd(),
        rel,
        0,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

/// A tree of folders the app can write, in which Bubblewrap makes places
/// while it sets up the sandbox: the private home SAM keeps for the app,
/// or the layer that takes the changes to its writable app folder. Opened
/// once, at its top, as a handle; links on the way to the top are
/// followed, as for SAM's own data folder, which holds both.
///
/// Bubblewrap before 0.12.0 follows a link it meets on the way to a place
/// it makes, and so makes folders or files outside the sandbox, where the
/// link leads. [`WritableTree::walk`] looks at the way first, without
/// following any link (owner decision of 2026-11-30, part B).
#[derive(Debug)]
pub struct WritableTree {
    top: OwnedFd,
    path: PathBuf,
    /// The layer of a writable app folder: a whiteout there (a character
    /// device 0:0, which marks a file the app deleted) counts as missing.
    layer: bool,
}

/// Why a place in a tree the app can write stops the start
/// ([`WritableTree::walk`]).
#[derive(Debug)]
pub enum TreeStop {
    /// A link lies at this path, on the way to the place or at the place
    /// itself.
    Link(PathBuf),
    /// The folder at this path cannot be looked into (no search access).
    /// Bubblewrap could look past that during setup, SAM cannot.
    Unsearchable(PathBuf),
    /// Looking at this path failed otherwise.
    Failed(PathBuf, io::Error),
}

/// What is at a part of the way, as the walk tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Nothing: Bubblewrap makes it, inside the tree.
    Missing,
    Folder,
    Link,
    /// Anything else (a file): where a folder must be, Bubblewrap fails
    /// on it, as without the walk.
    Other,
}

/// What a file of `mode` (`st_mode`) and `rdev` (the device a device node
/// stands for) is to the walk; in a writable app folder's layer
/// (`layer`), a whiteout is missing.
fn part_of(mode: u32, rdev: u64, layer: bool) -> Part {
    match mode & S_IFMT {
        S_IFDIR => Part::Folder,
        S_IFLNK => Part::Link,
        S_IFCHR if layer && rdev == 0 => Part::Missing,
        _ => Part::Other,
    }
}

impl WritableTree {
    /// Opens the top of the tree at `path` (`O_PATH`, a folder), following
    /// links on the way; `layer` for a writable app folder's layer.
    pub fn open(path: &Path, layer: bool) -> io::Result<WritableTree> {
        use std::os::unix::fs::OpenOptionsExt;
        let top = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((O_PATH | O_DIRECTORY) as c_int)
            .open(path)
            .map(OwnedFd::from)?;
        Ok(WritableTree {
            top,
            path: path.to_path_buf(),
            layer,
        })
    }

    /// The tree's top, as SAM names it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Looks at the way to the place `parts` below the tree's top (one
    /// name each), one part at a time, without following any link: what
    /// is at each name, then only a folder opened (`O_NOFOLLOW`). A link
    /// on the way stops, and so does a link at the place itself, unless
    /// Bubblewrap makes a link there (`link_to`, its target) and the link
    /// there leads exactly there: SAM's own link from an earlier start. A
    /// folder that cannot be looked into, a `.` or `..` part, and any
    /// other error stop too. A missing part ends the walk: Bubblewrap makes
    /// it inside the tree. Something else where a folder must be (a file)
    /// ends it as well: Bubblewrap fails on it. Nothing is made, moved or
    /// changed.
    pub fn walk(&self, parts: &[String], link_to: Option<&str>) -> Result<(), TreeStop> {
        let mut held: Option<OwnedFd> = None;
        let mut at = self.path.clone();
        for (i, part) in parts.iter().enumerate() {
            let here = at.join(part);
            if part.is_empty() || part == "." || part == ".." || part.contains('/') {
                return Err(TreeStop::Failed(
                    here,
                    io::Error::from(io::ErrorKind::InvalidInput),
                ));
            }
            let last = i + 1 == parts.len();
            let dir = held.as_ref().unwrap_or(&self.top);
            let found = match stat_at(dir, part) {
                Ok(found) => found,
                Err(e) if e.raw_os_error() == Some(ENOENT) => return Ok(()),
                Err(e) if e.raw_os_error() == Some(EACCES) => {
                    return Err(TreeStop::Unsearchable(at))
                }
                Err(e) => return Err(TreeStop::Failed(here, e)),
            };
            match part_of(found.mode, found.rdev, self.layer) {
                Part::Missing | Part::Other => return Ok(()),
                Part::Folder if last => return Ok(()),
                Part::Link => {
                    if let (true, Some(target)) = (last, link_to) {
                        match link_target_at(dir, part) {
                            Ok(t) if t == target.as_bytes() => return Ok(()),
                            Ok(_) => {}
                            Err(e) => return Err(TreeStop::Failed(here, e)),
                        }
                    }
                    return Err(TreeStop::Link(here));
                }
                Part::Folder => match open_folder_at(dir, part) {
                    Ok(next) => held = Some(next),
                    Err(e) if e.raw_os_error() == Some(EACCES) => {
                        return Err(TreeStop::Unsearchable(at))
                    }
                    Err(e) => return Err(TreeStop::Failed(here, e)),
                },
            }
            at = here;
        }
        Ok(())
    }
}

/// What is at `name` in the open folder `dir`, without following a link
/// there (`fstatat` with `AT_SYMLINK_NOFOLLOW`).
fn stat_at(dir: &OwnedFd, name: &str) -> io::Result<Stat> {
    let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: an all-zero stat is a valid value of plain integers.
    let mut st: Stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstatat of a C string in our own open folder writes at most
    // the C library's struct stat, which `st` is.
    let r = unsafe { fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, AT_SYMLINK_NOFOLLOW) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Opens the folder at `name` in the open folder `dir` (`O_PATH`, close on
/// exec), never through a link there: a link, or anything but a folder,
/// refuses.
fn open_folder_at(dir: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let flags = (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) as c_int;
    // SAFETY: openat of a C string in our own open folder; without
    // O_CREAT no mode is read.
    let fd = unsafe { openat(dir.as_raw_fd(), c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor of our own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Where the link at `name` in the open folder `dir` leads, as written.
fn link_target_at(dir: &OwnedFd, name: &str) -> io::Result<Vec<u8>> {
    let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut buf = vec![0u8; LINK_MAX + 1];
    let (out, size): (*mut c_char, usize) = (buf.as_mut_ptr().cast(), buf.len());
    // SAFETY: readlinkat of a C string in our own open folder writes at
    // most `size` bytes to `out`, which is `buf`.
    let n = unsafe { readlinkat(dir.as_raw_fd(), c.as_ptr(), out, size) };
    let Ok(n) = usize::try_from(n) else {
        return Err(io::Error::last_os_error());
    };
    if n > LINK_MAX {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    buf.truncate(n);
    Ok(buf)
}

/// `openat2` of `path` from `dir` (`O_PATH`, close-on-exec, and `flags`)
/// with `resolve`.
fn openat2(dir: RawFd, path: &Path, flags: u64, resolve: u64) -> io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let how = OpenHow {
        flags: O_PATH | O_CLOEXEC | flags,
        mode: 0,
        resolve,
    };
    // SAFETY: openat2 with a valid descriptor (or AT_FDCWD), a C string
    // and a struct of the size given.
    let fd = unsafe {
        syscall(
            SYS_OPENAT2,
            dir,
            c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor of our own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn of(p: &Path) -> (u64, u64) {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    fn mount_of(p: &Path) -> Expect {
        let (dev, ino) = of(p);
        Expect::MountOf { dev, ino }
    }

    /// The kernel's struct, as the C library describes it: the fields
    /// read here lie where the kernel writes them, and nothing is written
    /// past the end.
    #[test]
    fn the_statx_struct_is_the_kernels() {
        assert_eq!(
            std::mem::size_of::<Statx>(),
            std::mem::size_of::<libc::statx>()
        );
        assert_eq!(
            std::mem::offset_of!(Statx, attributes),
            std::mem::offset_of!(libc::statx, stx_attributes)
        );
        assert_eq!(
            std::mem::offset_of!(Statx, attributes_mask),
            std::mem::offset_of!(libc::statx, stx_attributes_mask)
        );
        assert_eq!(STATX_ATTR_MOUNT_ROOT, libc::STATX_ATTR_MOUNT_ROOT as u64);
        assert_eq!(SYS_OPENAT2, libc::SYS_openat2);
        assert_eq!(
            (O_PATH, O_CLOEXEC, O_DIRECTORY),
            (
                libc::O_PATH as u64,
                libc::O_CLOEXEC as u64,
                libc::O_DIRECTORY as u64
            )
        );
        assert!(std::mem::size_of::<Statfs>() >= std::mem::size_of::<libc::statfs>());
        assert_eq!(
            std::mem::offset_of!(Statfs, f_type),
            std::mem::offset_of!(libc::statfs, f_type)
        );
        assert_eq!(
            (AT_FDCWD, AT_EMPTY_PATH, ELOOP),
            (libc::AT_FDCWD, libc::AT_EMPTY_PATH, libc::ELOOP)
        );
    }

    /// The root of the file system is a mount in every mount namespace:
    /// the object SAM chose, as the root of a mount, passes.
    #[test]
    fn the_same_object_at_the_root_of_a_mount_passes() {
        let root = Path::new("/");
        check(root, &mount_of(root)).unwrap();
        assert_eq!(held_identity(root).unwrap(), of(root));
    }

    /// A link at the place, or on its way, is refused, even when it leads
    /// to exactly the object SAM chose.
    #[test]
    fn a_link_at_the_place_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("link");
        symlink("/", &link).unwrap();
        for at in [link.clone(), link.join("."), link.join("proc")] {
            let target = std::fs::canonicalize(&at).unwrap();
            match check(&at, &mount_of(&target)) {
                Err(Mismatch::NotReached(e)) => {
                    assert_eq!(e.raw_os_error(), Some(ELOOP), "{}", at.display())
                }
                other => panic!("{}: {other:?}", at.display()),
            }
        }
        let e = held_identity(&link).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ELOOP));
        // Only the opener that follows links, as Bubblewrap does, reaches
        // the link's target.
        assert_eq!(
            identity(&open_path(&link).unwrap()).unwrap(),
            of(Path::new("/"))
        );
        assert!(
            Mismatch::NotReached(e).to_string().contains("a link"),
            "the message names the link"
        );
    }

    /// Another file, folder or device than SAM chose is refused, whatever
    /// differs (the inode, or the device).
    #[test]
    fn a_different_object_is_refused() {
        let root = Path::new("/");
        let (dev, ino) = of(root);
        for expect in [
            Expect::MountOf { dev, ino: ino + 1 },
            Expect::MountOf { dev: dev + 1, ino },
        ] {
            assert!(
                matches!(check(root, &expect), Err(Mismatch::Other { .. })),
                "{expect:?}"
            );
        }
    }

    /// The very object SAM chose is refused where a mount was made but
    /// the place is not the root of one (a folder or a file inside a
    /// mount), and so is any place when the kernel does not say: the check
    /// fails closed, with a message that names the cause.
    #[test]
    fn a_place_that_is_not_the_root_of_a_mount_is_refused_where_a_mount_is_expected() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("f");
        std::fs::write(&file, "x").unwrap();
        for at in [tmp.path(), file.as_path()] {
            match check(at, &mount_of(at)) {
                Err(Mismatch::NotAMount) => {}
                other => panic!("{}: {other:?}", at.display()),
            }
        }
        let found = of(Path::new("/"));
        let expect = Expect::MountOf {
            dev: found.0,
            ino: found.1,
        };
        assert!(verdict(found, Some(true), &expect).is_ok());
        let unknown = verdict(found, None, &expect).unwrap_err();
        assert!(matches!(unknown, Mismatch::MountUnknown));
        assert!(unknown.to_string().contains("Linux 5.8"), "{unknown}");
        assert!(matches!(
            verdict(found, Some(false), &expect),
            Err(Mismatch::NotAMount)
        ));
    }

    /// The kernel's answer on the mount root: without the attribute's bit
    /// in the mask there is no answer (the check fails closed, as
    /// `MountUnknown`); with it, the attribute decides. Every other bit,
    /// in the mask or in the attributes, never changes the answer.
    #[test]
    fn the_mount_root_answer_reads_only_the_mount_root_bit() {
        let bit = STATX_ATTR_MOUNT_ROOT;
        let others = !bit;
        for noise in [0, others, 0x1, 0x4, 0x1000, 0x4000, 0x10_0000] {
            let noise = noise & others;
            assert_eq!(mount_root_answer(noise, noise), None, "{noise:#x}");
            assert_eq!(mount_root_answer(noise, noise | bit), None, "{noise:#x}");
            assert_eq!(
                mount_root_answer(noise | bit, noise | bit),
                Some(true),
                "{noise:#x}"
            );
            assert_eq!(
                mount_root_answer(noise | bit, noise),
                Some(false),
                "{noise:#x}"
            );
            assert_eq!(
                mount_root_answer(bit, noise | bit),
                Some(true),
                "{noise:#x}"
            );
            assert_eq!(mount_root_answer(bit, noise), Some(false), "{noise:#x}");
        }
        let found = of(Path::new("/"));
        let expect = Expect::MountOf {
            dev: found.0,
            ino: found.1,
        };
        assert!(matches!(
            verdict(found, mount_root_answer(others, others), &expect),
            Err(Mismatch::MountUnknown)
        ));
    }

    /// Only a link on the way is reported as a link: a place that is
    /// missing or may not be opened says it cannot be opened and names
    /// the error.
    #[test]
    fn only_a_link_is_reported_as_a_link() {
        let eloop = Mismatch::NotReached(io::Error::from_raw_os_error(ELOOP)).to_string();
        assert!(eloop.contains("a link lies on its way"), "{eloop}");
        for code in [libc::ENOENT, libc::EACCES] {
            let error = io::Error::from_raw_os_error(code);
            let named = error.to_string();
            let text = Mismatch::NotReached(error).to_string();
            assert!(!text.contains("link"), "{code}: {text}");
            assert!(text.contains("cannot be opened"), "{code}: {text}");
            assert!(text.contains(&named), "{code}: {text}");
        }
    }

    /// A path that is not absolute is never opened without links (it
    /// would depend on the current folder).
    #[test]
    fn only_absolute_paths_are_opened_without_links() {
        let e = open_no_link(Path::new("etc")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let e = open_folder_no_link(Path::new("etc")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// The folder opener opens only a folder, reached without any link:
    /// a file refuses (`ENOTDIR`), a link at the place or on its way
    /// refuses (`ELOOP`), and the handle is the folder's own, closed on
    /// exec like every handle of this file.
    #[test]
    fn the_folder_opener_opens_only_a_folder_without_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, "x").unwrap();
        let fd = open_folder_no_link(&dir).unwrap();
        assert_eq!(identity(&fd).unwrap(), of(&dir));
        // SAFETY: F_GETFD only reads the flags of our own descriptor.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "closed on exec");
        let e = open_folder_no_link(&file).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTDIR));
        let link = tmp.path().join("l");
        symlink(&dir, &link).unwrap();
        for at in [link.clone(), link.join(".")] {
            let e = open_folder_no_link(&at).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(ELOOP), "{}", at.display());
        }
    }

    /// The struct and the numbers the walk through a tree the app can write
    /// hands the C library are the C library's own, on this processor.
    #[test]
    fn the_walks_struct_and_numbers_are_the_c_librarys() {
        assert_eq!(
            std::mem::size_of::<Stat>(),
            std::mem::size_of::<libc::stat>()
        );
        assert_eq!(
            std::mem::offset_of!(Stat, mode),
            std::mem::offset_of!(libc::stat, st_mode)
        );
        assert_eq!(
            std::mem::offset_of!(Stat, rdev),
            std::mem::offset_of!(libc::stat, st_rdev)
        );
        assert_eq!(O_NOFOLLOW, libc::O_NOFOLLOW as u64);
        assert_eq!(AT_SYMLINK_NOFOLLOW, libc::AT_SYMLINK_NOFOLLOW);
        assert_eq!((ENOENT, EACCES), (libc::ENOENT, libc::EACCES));
        assert_eq!(
            (S_IFMT, S_IFDIR, S_IFLNK, S_IFCHR),
            (libc::S_IFMT, libc::S_IFDIR, libc::S_IFLNK, libc::S_IFCHR)
        );
        assert_eq!(LINK_MAX, libc::PATH_MAX as usize);
    }

    /// `parts` of a path below a tree's top, as the walk takes them.
    fn parts(p: &str) -> Vec<String> {
        p.split('/').map(String::from).collect()
    }

    /// A link is told from a file and a folder by what it is, never by
    /// where it leads: a link on the way stops, also one that leads to a
    /// folder (Bubblewrap would make the rest of the way there), and so
    /// does a link at the place itself, to a folder, a file or nowhere.
    /// A plain file at the place, or on the way, passes: Bubblewrap makes
    /// nothing through it. A missing part passes: Bubblewrap makes it
    /// inside the tree. The stop names the link's exact path.
    #[test]
    fn a_link_is_told_from_a_file_without_following_it() {
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().join("home");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(top.join("a/b")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(top.join("a/file"), "x").unwrap();
        std::fs::write(outside.join("f"), "x").unwrap();
        symlink(&outside, top.join("a/to-folder")).unwrap();
        symlink(outside.join("f"), top.join("a/to-file")).unwrap();
        symlink(outside.join("gone"), top.join("a/to-nowhere")).unwrap();
        let tree = WritableTree::open(&top, false).unwrap();
        assert_eq!(tree.path(), top);
        for ok in [
            "a",
            "a/b",
            "a/b/new/deeper",
            "a/file",
            "a/file/x",
            "new",
            "a/new",
        ] {
            tree.walk(&parts(ok), None)
                .unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        }
        for (place, link) in [
            ("a/to-folder", "a/to-folder"),
            ("a/to-folder/made", "a/to-folder"),
            ("a/to-folder/made/deeper", "a/to-folder"),
            ("a/to-file", "a/to-file"),
            ("a/to-nowhere", "a/to-nowhere"),
            ("a/to-nowhere/made", "a/to-nowhere"),
        ] {
            match tree.walk(&parts(place), None) {
                Err(TreeStop::Link(at)) => assert_eq!(at, top.join(link), "{place}"),
                other => panic!("{place}: {other:?}"),
            }
        }
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            1,
            "nothing made outside"
        );
        // The tree's top itself may lie behind a link: SAM trusts its own
        // data folder.
        let behind = tmp.path().join("behind");
        symlink(&top, &behind).unwrap();
        let tree = WritableTree::open(&behind, false).unwrap();
        tree.walk(&parts("a/b"), None).unwrap();
        assert!(matches!(
            tree.walk(&parts("a/to-folder/x"), None),
            Err(TreeStop::Link(_))
        ));
    }

    /// A folder on the way that SAM cannot look into stops the start and
    /// is named: Bubblewrap could look past its rights while it sets up
    /// the sandbox, SAM cannot, so a link behind it would go unseen.
    /// Looking at the folder itself still works.
    #[test]
    fn an_unsearchable_folder_on_the_way_stops_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().join("home");
        std::fs::create_dir_all(top.join("locked/inner")).unwrap();
        symlink("/", top.join("locked/inner/link")).unwrap();
        let tree = WritableTree::open(&top, false).unwrap();
        std::fs::set_permissions(top.join("locked"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let deeper = tree.walk(&parts("locked/inner/link/x"), None);
        let itself = tree.walk(&parts("locked"), None);
        std::fs::set_permissions(top.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        match deeper {
            Err(TreeStop::Unsearchable(at)) => assert_eq!(at, top.join("locked")),
            other => panic!("{other:?}"),
        }
        itself.unwrap();
        assert!(matches!(
            tree.walk(&parts("locked/inner/link/x"), None),
            Err(TreeStop::Link(_))
        ));
    }

    /// In the layer that takes the changes to a writable app folder, a
    /// whiteout (a character device 0:0, which marks a file the app
    /// deleted) counts as missing: Bubblewrap makes the place there, inside
    /// the layer, so the walk ends there without a stop, on the way and at
    /// the place. Taken as present, the walk would stop every start of an
    /// app that deleted a file of its own. Elsewhere such a device is just
    /// something that is not a folder.
    #[test]
    fn a_whiteout_in_the_upper_layer_counts_as_missing() {
        assert_eq!(part_of(S_IFCHR | 0o600, 0, true), Part::Missing);
        assert_eq!(part_of(S_IFCHR | 0o600, 0, false), Part::Other);
        assert_eq!(part_of(S_IFCHR | 0o600, 0x103, true), Part::Other);
        assert_eq!(part_of(S_IFLNK | 0o777, 0, true), Part::Link);
        assert_eq!(part_of(S_IFDIR | 0o700, 0, true), Part::Folder);
        // A real whiteout, made as overlays make them (Linux 5.8 lets
        // anyone make one), on a filesystem that takes them: tmpfs, or the
        // test folder's. An overlay itself refuses them.
        let made = [PathBuf::from("/dev/shm"), std::env::temp_dir()]
            .into_iter()
            .find_map(|d| {
                let tmp = tempfile::tempdir_in(d).ok()?;
                let top = tmp.path().join("upper");
                std::fs::create_dir_all(top.join("usr")).unwrap();
                let c = CString::new(top.join("usr/lib").as_os_str().as_bytes()).unwrap();
                // SAFETY: mknod of a C string; it makes a file or fails.
                let r = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, 0) };
                (r == 0).then_some((tmp, top))
            });
        let Some((_tmp, top)) = made else {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but no folder here takes a whiteout"
            );
            crate::errln!("skipped: no folder here takes a whiteout");
            return;
        };
        let meta = std::fs::symlink_metadata(top.join("usr/lib")).unwrap();
        use std::os::unix::fs::FileTypeExt;
        assert!(meta.file_type().is_char_device() && meta.rdev() == 0);
        let layer = WritableTree::open(&top, true).unwrap();
        for place in ["usr/lib", "usr/lib/libc.so.6", "usr/lib/x/y"] {
            layer
                .walk(&parts(place), None)
                .unwrap_or_else(|e| panic!("{place}: {e:?}"));
        }
        // A link beside it still stops.
        symlink("/", top.join("usr/share")).unwrap();
        assert!(matches!(
            layer.walk(&parts("usr/share/x"), None),
            Err(TreeStop::Link(_))
        ));
    }

    /// The filesystem type of a handle is the kernel's own number for the
    /// filesystem the place lies on, the one `statfs` gives for its path,
    /// and a type SAM knows is named, any other one shown as its number.
    #[test]
    fn the_filesystem_type_is_the_kernels() {
        let tmp = tempfile::tempdir().unwrap();
        let fd = open_no_link(tmp.path()).unwrap();
        let c = CString::new(tmp.path().as_os_str().as_bytes()).unwrap();
        // SAFETY: an all-zero statfs is a valid value of plain integers.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: statfs fills `st` for a NUL-terminated path.
        let r = unsafe { libc::statfs(c.as_ptr(), &mut st) };
        assert_eq!(r, 0);
        assert_eq!(filesystem_type(&fd).unwrap(), st.f_type as u64);
        assert_eq!(filesystem_name(0x9123_683e), "btrfs");
        assert_eq!(filesystem_name(0x0102_1994), "tmpfs");
        assert_eq!(filesystem_name(0x6573_5546), "FUSE");
        assert_eq!(filesystem_name(0x1234), "type 0x1234");
    }
}
