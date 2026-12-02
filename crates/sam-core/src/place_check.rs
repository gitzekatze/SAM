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

// A folder made in an open folder ([`make_folders_beneath`]): a name that
// is already there, a link among them, is never followed.
unsafe extern "C" {
    fn mkdirat(dirfd: c_int, path: *const c_char, mode: c_uint) -> c_int;
}

// The numbers and the layout of `struct stat` below are those of x86-64
// and aarch64, the processors SAM is built for. On any other processor the
// build stops here: another layout, read as one of these, would make the
// look at planted links see wrong kinds of files.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("place_check.rs knows the numbers and layouts of x86-64 and aarch64 only");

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

/// The C library's `struct stat` on x86-64: its fields up to the device a
/// device node stands for (the walk reads the kind of file), then room for
/// the rest (144 bytes).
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
    /// The cover SAM put over the place to hide it: the root of a mount of
    /// that kind, reached without any link, in the folder SAM judged as the
    /// one holding the place (its device and inode). `None` where that
    /// folder is one Bubblewrap makes inside the sandbox (an empty folder,
    /// or a folder on the way to another mount), which no program outside
    /// the sandbox can change: then the place's kind, its mount and the way
    /// to it without a link are checked. The place's name in that folder is
    /// the last part of the path the record names.
    CoveredIn {
        parent: Option<(u64, u64)>,
        cover: Cover,
    },
}

/// What SAM puts over a place to hide it ([`Expect::CoveredIn`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cover {
    /// An empty folder (Bubblewrap's `--tmpfs`): a folder on a tmpfs.
    Tmpfs,
    /// `/dev/null` bound over a file (`--ro-bind /dev/null`): the character
    /// device 1:3.
    DevNull,
}

/// The type a tmpfs reports through `statfs` (`TMPFS_MAGIC`), which every
/// empty folder Bubblewrap makes with `--tmpfs` lies on.
pub const TMPFS: u64 = 0x0102_1994;

/// The device numbers of `/dev/null` (major 1, minor 3), fixed in the
/// kernel's list of devices.
pub const NULL_DEVICE: (u64, u64) = (1, 3);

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
    /// Another folder than the one SAM judged holds the covered place (the
    /// device and inode of the folder found): the cover would hide a place
    /// there while the place SAM hid lies elsewhere, visible.
    OtherParent { dev: u64, ino: u64 },
    /// A mount is at the covered place, but not the cover SAM put there (a
    /// folder that is not on a tmpfs, a device that is not `/dev/null`).
    NotTheCover,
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
            Mismatch::OtherParent { .. } => {
                write!(f, "another folder than the one SAM chose holds it")
            }
            Mismatch::NotTheCover => write!(
                f,
                "what is mounted there is not the empty folder or /dev/null SAM put there"
            ),
        }
    }
}

/// Checks that `at` is what `expect` says, reached without following any
/// link (not even in its last part). For a cover, the folder holding `at`
/// is opened without following any link, and `at`'s name strictly inside
/// that very folder, so both answers are about one way.
pub fn check(at: &Path, expect: &Expect) -> Result<(), Mismatch> {
    match *expect {
        Expect::MountOf { .. } => {
            let fd = open_no_link(at).map_err(Mismatch::NotReached)?;
            let found = identity(&fd).map_err(Mismatch::NotReached)?;
            let root = mount_root(&fd).map_err(Mismatch::NotReached)?;
            verdict(found, root, expect)
        }
        Expect::CoveredIn { parent, cover } => {
            let (Some(folder), Some(name)) = (at.parent(), at.file_name()) else {
                return Err(Mismatch::NotReached(io::Error::from(
                    io::ErrorKind::InvalidInput,
                )));
            };
            let dir = open_folder_no_link(folder).map_err(Mismatch::NotReached)?;
            let fd = open_beneath(&dir, Path::new(name)).map_err(Mismatch::NotReached)?;
            let found = CoverFound {
                parent: identity(&dir).map_err(Mismatch::NotReached)?,
                root: mount_root(&fd).map_err(Mismatch::NotReached)?,
                kind: kind_of(&fd).map_err(Mismatch::NotReached)?,
            };
            cover_verdict(&found, parent, cover)
        }
    }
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
            mount_verdict(root)
        }
        // A cover is judged with the folder that holds it
        // ([`cover_verdict`]); judged as one file, folder or device it
        // fails closed.
        Expect::CoveredIn { .. } => Err(Mismatch::NotTheCover),
    }
}

/// Whether a place SAM mounted something at is the root of a mount.
fn mount_verdict(root: Option<bool>) -> Result<(), Mismatch> {
    match root {
        Some(true) => Ok(()),
        Some(false) => Err(Mismatch::NotAMount),
        None => Err(Mismatch::MountUnknown),
    }
}

/// What the check found at a covered place ([`Expect::CoveredIn`]).
#[derive(Debug, Clone, Copy)]
struct CoverFound {
    /// The device and inode of the folder that holds it.
    parent: (u64, u64),
    /// Whether it is the root of a mount (`None`: the kernel does not say).
    root: Option<bool>,
    kind: Kind,
}

/// What kind of file is at a place, as far as a cover is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A folder, on the filesystem of this type (`statfs`).
    Folder { filesystem: u64 },
    /// A character device, with this device number (`st_rdev`).
    CharDevice { rdev: u64 },
    /// Anything else.
    Other,
}

/// The verdict on a covered place: first the folder that holds it (where
/// SAM named one), then the mount, then its kind. In that order, a cover
/// that landed elsewhere is named as such even where the place it should
/// have hidden happens to be a mount of the same kind.
fn cover_verdict(
    found: &CoverFound,
    parent: Option<(u64, u64)>,
    cover: Cover,
) -> Result<(), Mismatch> {
    if let Some(p) = parent {
        if found.parent != p {
            return Err(Mismatch::OtherParent {
                dev: found.parent.0,
                ino: found.parent.1,
            });
        }
    }
    mount_verdict(found.root)?;
    if is_cover(found.kind, cover) {
        Ok(())
    } else {
        Err(Mismatch::NotTheCover)
    }
}

/// Whether what is of `kind` is the cover `cover`: an empty folder lies on
/// a tmpfs ([`TMPFS`]), `/dev/null` is the character device 1:3
/// ([`NULL_DEVICE`]).
pub fn is_cover(kind: Kind, cover: Cover) -> bool {
    match (cover, kind) {
        (Cover::Tmpfs, Kind::Folder { filesystem }) => filesystem == TMPFS,
        (Cover::DevNull, Kind::CharDevice { rdev }) => device_numbers(rdev) == NULL_DEVICE,
        _ => false,
    }
}

/// What kind of file an open file, folder or device is (also one opened
/// with `O_PATH`), as far as a cover is concerned.
pub fn kind_of(fd: &OwnedFd) -> io::Result<Kind> {
    use std::os::unix::fs::FileTypeExt;
    let m = metadata(fd)?;
    let t = m.file_type();
    Ok(if t.is_dir() {
        Kind::Folder {
            filesystem: filesystem_type(fd)?,
        }
    } else if t.is_char_device() {
        Kind::CharDevice { rdev: m.rdev() }
    } else {
        Kind::Other
    })
}

/// The major and minor number of a device number (`st_rdev`), as the C
/// library splits it (`major()`, `minor()`).
pub fn device_numbers(rdev: u64) -> (u64, u64) {
    let major = ((rdev >> 32) & 0xffff_f000) | ((rdev >> 8) & 0x0000_0fff);
    let minor = ((rdev >> 12) & 0xffff_ff00) | (rdev & 0x0000_00ff);
    (major, minor)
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

/// [`open_beneath`] for a folder (`O_DIRECTORY`): anything but a folder at
/// `rel` refuses (`ENOTDIR`), and an automount point there is mounted
/// first, as Bubblewrap's mount below it mounts it.
pub fn open_folder_beneath(dir: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    openat2(
        dir.as_raw_fd(),
        rel,
        O_DIRECTORY,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    )
}

/// The folder `rel` strictly beneath the open folder `dir`, opened as
/// [`open_folder_beneath`] does, with each part of the way that is not
/// there made first (`mkdirat`, mode 0755 as Bubblewrap makes the folders
/// on the way to a mount), one part at a time: a link on the way, also one
/// put there meanwhile, refuses (`ELOOP`) and is never followed, and
/// anything but a folder there refuses too. `rel` holds plain names only.
pub fn make_folders_beneath(dir: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    use std::path::Component;
    let mut at: Option<OwnedFd> = None;
    for part in rel.components() {
        let Component::Normal(name) = part else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let here = at.as_ref().unwrap_or(dir);
        let next = match open_folder_beneath(here, Path::new(name)) {
            Err(e) if e.raw_os_error() == Some(ENOENT) => {
                let c = CString::new(name.as_bytes())
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                // SAFETY: mkdirat of a C string in our own open folder.
                let r = unsafe { mkdirat(here.as_raw_fd(), c.as_ptr(), 0o755) };
                if r != 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                open_folder_beneath(here, Path::new(name))?
            }
            other => other?,
        };
        at = Some(next);
    }
    match at {
        Some(fd) => Ok(fd),
        None => dir.try_clone(),
    }
}

/// A tree of folders the app can write, in which Bubblewrap makes places
/// while it sets up the sandbox: the private home SAM keeps for the app,
/// or the layer that takes the changes to its writable app folder, seen
/// as the overlay shows it, over the app folder as SAM unpacked it. Opened
/// once, at its top, as a handle; links on the way to the top are
/// followed, as for SAM's own data folder, which holds them.
///
/// Bubblewrap before 0.12.0 follows a link it meets on the way to a place
/// it makes, and so makes folders or files outside the sandbox, where the
/// link leads. [`WritableTree::walk`] looks at the way first, without
/// following any link (owner decision of 2026-11-30, part B).
#[derive(Debug)]
pub struct WritableTree {
    top: OwnedFd,
    path: PathBuf,
    /// For a writable app folder's layer: the app folder as SAM unpacked
    /// it (the overlay's lower layer), at its top, and its path. What the
    /// layer does not hold, the overlay shows from there, so Bubblewrap
    /// walks it there.
    below: Option<(OwnedFd, PathBuf)>,
}

/// Why a place in a tree the app can write stops the start
/// ([`WritableTree::walk`]).
#[derive(Debug)]
pub enum TreeStop {
    /// A link lies at this path in the tree, on the way to the place or at
    /// the place itself.
    Link(PathBuf),
    /// A link lies at this path in the app folder as SAM unpacked it,
    /// where the writable app folder's layer does not cover it: the
    /// overlay shows it on the way to the place, or at the place.
    LinkBelow(PathBuf),
    /// The folder at this path cannot be looked into (no search access).
    /// Bubblewrap could look past that during setup, SAM cannot.
    Unsearchable(PathBuf),
    /// Looking at this path failed otherwise.
    Failed(PathBuf, io::Error),
}

/// What is at a part of the way, as the walk tells it (nothing there is
/// `None`, see [`Side::look`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Folder,
    Link,
    /// Anything else (a file, a device): where a folder must be, Bubblewrap
    /// fails on it, as without the walk. In a writable app folder's layer
    /// this is also a whiteout (a character device 0:0, which marks a file
    /// the app deleted): the overlay then shows nothing there, not what
    /// the unpacked app folder holds, and Bubblewrap makes the place in
    /// the layer.
    Other,
}

/// What a file of `mode` (`st_mode`) is to the walk.
fn part_of(mode: u32) -> Part {
    match mode & S_IFMT {
        S_IFDIR => Part::Folder,
        S_IFLNK => Part::Link,
        _ => Part::Other,
    }
}

/// One side of the way through a tree: the folder reached so far (`None`:
/// the tree's top) and its path, for the names in a stop.
struct Side<'a> {
    top: &'a OwnedFd,
    held: Option<OwnedFd>,
    at: PathBuf,
}

impl<'a> Side<'a> {
    fn new(top: &'a OwnedFd, at: &Path) -> Side<'a> {
        Side {
            top,
            held: None,
            at: at.to_path_buf(),
        }
    }

    fn dir(&self) -> &OwnedFd {
        self.held.as_ref().unwrap_or(self.top)
    }

    /// What is at `part` here, without following a link there; `None`
    /// when nothing is.
    fn look(&self, part: &str) -> Result<Option<Part>, TreeStop> {
        match stat_at(self.dir(), part) {
            Ok(found) => Ok(Some(part_of(found.mode))),
            Err(e) if e.raw_os_error() == Some(ENOENT) => Ok(None),
            Err(e) if e.raw_os_error() == Some(EACCES) => {
                Err(TreeStop::Unsearchable(self.at.clone()))
            }
            Err(e) => Err(TreeStop::Failed(self.at.join(part), e)),
        }
    }

    /// The folder at `part` here, opened without following a link.
    fn enter(self, part: &str) -> Result<Side<'a>, TreeStop> {
        match open_folder_at(self.dir(), part) {
            Ok(next) => Ok(Side {
                top: self.top,
                held: Some(next),
                at: self.at.join(part),
            }),
            Err(e) if e.raw_os_error() == Some(EACCES) => Err(TreeStop::Unsearchable(self.at)),
            Err(e) => Err(TreeStop::Failed(self.at.join(part), e)),
        }
    }

    /// [`Side::enter`] where a folder of the layer above lies at `part`:
    /// the overlay shows this side's folder there too, merged with it;
    /// nothing, a link or a file here is hidden by that folder (`None`).
    fn enter_under_folder(self, part: &str) -> Result<Option<Side<'a>>, TreeStop> {
        match self.look(part)? {
            Some(Part::Folder) => self.enter(part).map(Some),
            _ => Ok(None),
        }
    }
}

impl WritableTree {
    /// Opens the top of the tree at `path` (`O_PATH`, a folder), following
    /// links on the way: the private home SAM keeps for the app.
    pub fn open(path: &Path) -> io::Result<WritableTree> {
        Ok(WritableTree {
            top: open_top(path)?,
            path: path.to_path_buf(),
            below: None,
        })
    }

    /// Opens the layer that takes the changes to a writable app folder, at
    /// `path`, over the app folder as SAM unpacked it, at `unpacked`.
    pub fn open_layer(path: &Path, unpacked: &Path) -> io::Result<WritableTree> {
        Ok(WritableTree {
            top: open_top(path)?,
            path: path.to_path_buf(),
            below: Some((open_top(unpacked)?, unpacked.to_path_buf())),
        })
    }

    /// The tree whose top is the folder SAM already holds open as `top`,
    /// named `path`: the private home a room shows by its handle.
    pub fn from_handle(top: OwnedFd, path: PathBuf) -> WritableTree {
        WritableTree {
            top,
            path,
            below: None,
        }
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
    ///
    /// In a writable app folder's layer the walk sees what the overlay
    /// shows: what the layer holds hides what lies below it, and a part the
    /// layer does not hold is looked at in the app folder as SAM unpacked
    /// it, where a link stops as well ([`TreeStop::LinkBelow`]), since
    /// Bubblewrap walks it there. A layer's folder marked to hide the
    /// unpacked folder below it is taken as showing it: at worst a stop too
    /// many, never a link missed.
    pub fn walk(&self, parts: &[String], link_to: Option<&str>) -> Result<(), TreeStop> {
        // The tree, while it holds every part so far; below it, the
        // unpacked app folder, while the overlay shows it.
        let mut tree = Some(Side::new(&self.top, &self.path));
        let mut below = self.below.as_ref().map(|(top, at)| Side::new(top, at));
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() || part == "." || part == ".." || part.contains('/') {
                let at = tree
                    .as_ref()
                    .or(below.as_ref())
                    .map_or(&self.path, |s| &s.at);
                return Err(TreeStop::Failed(
                    at.join(part),
                    io::Error::from(io::ErrorKind::InvalidInput),
                ));
            }
            let last = i + 1 == parts.len();
            if let Some(side) = tree.take() {
                match side.look(part)? {
                    // Not in the tree: what lies below shows, if anything.
                    None => {}
                    Some(Part::Link) => {
                        if let (true, Some(target)) = (last, link_to) {
                            match link_target_at(side.dir(), part) {
                                Ok(t) if t == target.as_bytes() => return Ok(()),
                                Ok(_) => {}
                                Err(e) => return Err(TreeStop::Failed(side.at.join(part), e)),
                            }
                        }
                        return Err(TreeStop::Link(side.at.join(part)));
                    }
                    Some(Part::Other) => return Ok(()),
                    Some(Part::Folder) if last => return Ok(()),
                    Some(Part::Folder) => {
                        tree = Some(side.enter(part)?);
                        below = match below.take() {
                            Some(b) => b.enter_under_folder(part)?,
                            None => None,
                        };
                        continue;
                    }
                }
            }
            let Some(side) = below.take() else {
                return Ok(());
            };
            match side.look(part)? {
                None | Some(Part::Other) => return Ok(()),
                Some(Part::Link) => return Err(TreeStop::LinkBelow(side.at.join(part))),
                Some(Part::Folder) if last => return Ok(()),
                Some(Part::Folder) => below = Some(side.enter(part)?),
            }
        }
        Ok(())
    }
}

/// The top of a tree at `path`, opened as a handle (`O_PATH`, a folder),
/// links on the way to it followed.
fn open_top(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((O_PATH | O_DIRECTORY) as c_int)
        .open(path)
        .map(OwnedFd::from)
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
            (S_IFMT, S_IFDIR, S_IFLNK),
            (libc::S_IFMT, libc::S_IFDIR, libc::S_IFLNK)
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
        let tree = WritableTree::open(&top).unwrap();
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
        let tree = WritableTree::open(&behind).unwrap();
        tree.walk(&parts("a/b"), None).unwrap();
        assert!(matches!(
            tree.walk(&parts("a/to-folder/x"), None),
            Err(TreeStop::Link(_))
        ));
    }

    /// A folder on the way that SAM cannot look into stops the start and
    /// is named: Bubblewrap could look past its rights while it sets up
    /// the sandbox, SAM cannot, so a link behind it would go unseen.
    /// Looking at the folder itself still works. The control: this process
    /// really cannot look into the folder; one that can look past the
    /// folder's rights (root, or a process with the right to search any
    /// folder) gets no such folder to test with, and says so.
    #[test]
    fn an_unsearchable_folder_on_the_way_stops_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().join("home");
        std::fs::create_dir_all(top.join("locked/inner")).unwrap();
        symlink("/", top.join("locked/inner/link")).unwrap();
        let tree = WritableTree::open(&top).unwrap();
        std::fs::set_permissions(top.join("locked"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let looked_past = std::fs::symlink_metadata(top.join("locked/inner")).is_ok();
        let deeper = tree.walk(&parts("locked/inner/link/x"), None);
        let itself = tree.walk(&parts("locked"), None);
        std::fs::set_permissions(top.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        if looked_past {
            crate::errln!(
                "not here: this process looks into a folder without the right to search it (it runs as root, or may search any folder), so no folder here is one it cannot look into"
            );
            return;
        }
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

    /// Any other error on the way stops the start too, naming the place
    /// where looking failed: a name longer than a folder can hold (255
    /// bytes), which the kernel refuses to look up. A walk that took such
    /// an error for "nothing there" would let Bubblewrap meet whatever it
    /// finds there.
    #[test]
    fn any_other_error_on_the_way_stops_the_start() {
        let tmp = tempfile::tempdir().unwrap();
        let top = tmp.path().join("home");
        std::fs::create_dir_all(top.join("a")).unwrap();
        let tree = WritableTree::open(&top).unwrap();
        let long = "n".repeat(256);
        for place in [long.clone(), format!("a/{long}/x")] {
            match tree.walk(&parts(&place), None) {
                Err(TreeStop::Failed(at, e)) => {
                    assert_eq!(e.raw_os_error(), Some(libc::ENAMETOOLONG), "{place}");
                    assert_eq!(at.file_name(), Some(std::ffi::OsStr::new(&long)));
                }
                other => panic!("{place}: {other:?}"),
            }
        }
        // The same name below the layer, in the unpacked app folder.
        let unpacked = tmp.path().join("unpacked");
        std::fs::create_dir_all(unpacked.join("usr")).unwrap();
        let layer = WritableTree::open_layer(&top, &unpacked).unwrap();
        match layer.walk(&parts(&format!("usr/{long}")), None) {
            Err(TreeStop::Failed(at, e)) => {
                assert_eq!(e.raw_os_error(), Some(libc::ENAMETOOLONG));
                assert_eq!(at, unpacked.join("usr").join(&long));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The app folder as SAM unpacked it carries a link of its own on the
    /// way to a place Bubblewrap makes there (`usr/lib -> ../lib`, which
    /// many AppImages carry), and the app planted a link in the layer that
    /// takes its changes where that link leads (`lib -> /oldroot/…`).
    /// Bubblewrap walks what the overlay shows: through `usr/lib` into
    /// `lib`, and out of the sandbox. The walk sees the same: a part the
    /// layer does not hold is looked at in the unpacked app folder, and a
    /// link there stops the start too, named where it lies. What the layer
    /// holds hides what lies below it: a folder of the layer over a link
    /// of the app folder passes, and a link of the layer stops as its own.
    /// Without either link the place passes. This proves the merged view
    /// on every Bubblewrap and kernel, which the real attack cannot.
    #[test]
    fn a_link_of_the_unpacked_app_folder_on_the_way_stops_the_start() {
        let tmp = tempfile::tempdir().unwrap();
        let (upper, unpacked) = (tmp.path().join("upper"), tmp.path().join("unpacked"));
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::create_dir_all(unpacked.join("lib")).unwrap();
        std::fs::create_dir_all(unpacked.join("usr")).unwrap();
        std::fs::write(unpacked.join("lib/libc.so.6"), "bundled").unwrap();
        symlink("../lib", unpacked.join("usr/lib")).unwrap();
        symlink("/oldroot/tmp/outside", upper.join("lib")).unwrap();
        let layer = WritableTree::open_layer(&upper, &unpacked).unwrap();
        match layer.walk(&parts("usr/lib/libc.so.6"), None) {
            Err(TreeStop::LinkBelow(at)) => assert_eq!(at, unpacked.join("usr/lib")),
            other => panic!("through the app folder's link: {other:?}"),
        }
        match layer.walk(&parts("lib/libc.so.6"), None) {
            Err(TreeStop::Link(at)) => assert_eq!(at, upper.join("lib")),
            other => panic!("the layer's own link: {other:?}"),
        }
        // A folder of the layer (the app wrote into `usr`) is merged with
        // the app folder's: the link below it still shows.
        std::fs::create_dir_all(upper.join("usr")).unwrap();
        match layer.walk(&parts("usr/lib/libc.so.6"), None) {
            Err(TreeStop::LinkBelow(at)) => assert_eq!(at, unpacked.join("usr/lib")),
            other => panic!("below a merged folder: {other:?}"),
        }
        // A folder of the layer at `usr/lib` hides the link below it.
        std::fs::create_dir_all(upper.join("usr/lib")).unwrap();
        layer.walk(&parts("usr/lib/libc.so.6"), None).unwrap();
        // A link of the app folder at the place itself stops as well.
        symlink("libc.so.6", unpacked.join("lib/libc.so")).unwrap();
        std::fs::remove_file(upper.join("lib")).unwrap();
        match layer.walk(&parts("lib/libc.so"), None) {
            Err(TreeStop::LinkBelow(at)) => assert_eq!(at, unpacked.join("lib/libc.so")),
            other => panic!("at the place: {other:?}"),
        }
        // The control: no link on the way, in the layer or below it.
        layer.walk(&parts("lib/libc.so.6"), None).unwrap();
        layer.walk(&parts("lib/new/deeper"), None).unwrap();
        // The private home has nothing below it.
        WritableTree::open(&upper)
            .unwrap()
            .walk(&parts("lib/x"), None)
            .unwrap();
    }

    /// In the layer that takes the changes to a writable app folder, a
    /// whiteout (a character device 0:0, which marks a file the app
    /// deleted) counts as missing from what the overlay shows: it hides
    /// what the unpacked app folder holds at that name, and Bubblewrap
    /// makes the place there, inside the layer. So the walk ends there
    /// without a stop, on the way and at the place, also where the app
    /// folder as SAM unpacked it holds a link at that name (here `usr/lib`
    /// leads to the computer's root). A walk that took the whiteout for
    /// "not in the layer" and looked below it would stop every start of an
    /// app that deleted such a link of its own. A part the layer does not
    /// hold at all is still looked at below it.
    #[test]
    fn a_whiteout_in_the_upper_layer_counts_as_missing() {
        assert_eq!(part_of(libc::S_IFCHR | 0o600), Part::Other);
        assert_eq!(part_of(S_IFLNK | 0o777), Part::Link);
        assert_eq!(part_of(S_IFDIR | 0o700), Part::Folder);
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
        let Some((tmp, top)) = made else {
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
        let unpacked = tmp.path().join("unpacked");
        std::fs::create_dir_all(unpacked.join("usr")).unwrap();
        symlink("/", unpacked.join("usr/lib")).unwrap();
        symlink("/", unpacked.join("usr/share")).unwrap();
        let layer = WritableTree::open_layer(&top, &unpacked).unwrap();
        for place in ["usr/lib", "usr/lib/libc.so.6", "usr/lib/x/y"] {
            layer
                .walk(&parts(place), None)
                .unwrap_or_else(|e| panic!("{place}: {e:?}"));
        }
        // Beside it, the layer holds nothing at `usr/share`: the overlay
        // shows the app folder's link there, and the walk stops at it.
        match layer.walk(&parts("usr/share/x"), None) {
            Err(TreeStop::LinkBelow(at)) => assert_eq!(at, unpacked.join("usr/share")),
            other => panic!("{other:?}"),
        }
        // A link of the layer beside it stops as its own.
        symlink("/", top.join("usr/bin")).unwrap();
        assert!(matches!(
            layer.walk(&parts("usr/bin/x"), None),
            Err(TreeStop::Link(_))
        ));
    }

    /// The numbers a cover is judged by are the kernel's and the C
    /// library's own: the type a tmpfs reports, the device numbers of
    /// `/dev/null`, and how a device number splits into its two parts.
    #[test]
    fn the_numbers_a_cover_is_judged_by_are_the_kernels() {
        assert_eq!(TMPFS, libc::TMPFS_MAGIC as u64);
        for (major, minor) in [
            (1, 3),
            (1, 5),
            (5, 0),
            (259, 1),
            (4095, 255),
            (4096, 1_048_575),
        ] {
            let rdev = libc::makedev(major, minor);
            assert_eq!(
                device_numbers(rdev),
                (u64::from(libc::major(rdev)), u64::from(libc::minor(rdev))),
                "{major}:{minor}"
            );
            assert_eq!(device_numbers(rdev), (u64::from(major), u64::from(minor)));
        }
        let null = std::fs::metadata("/dev/null").unwrap();
        use std::os::unix::fs::FileTypeExt;
        assert!(null.file_type().is_char_device());
        assert_eq!(device_numbers(null.rdev()), NULL_DEVICE);
        let fd = open_path(Path::new("/dev/null")).unwrap();
        assert!(is_cover(kind_of(&fd).unwrap(), Cover::DevNull));
    }

    /// What a cover's check found: in the folder `parent`, a mount root
    /// (`root`) of `kind`.
    fn found(parent: (u64, u64), root: Option<bool>, kind: Kind) -> CoverFound {
        CoverFound { parent, root, kind }
    }

    /// The verdict on a covered place: the right cover in the folder SAM
    /// judged passes (an empty folder on a tmpfs, `/dev/null` as the
    /// character device 1:3), also with no folder named where Bubblewrap
    /// makes it. Each other finding fails with its own reason: another
    /// folder holding the place (the cover landed elsewhere), a place that
    /// is no mount root, a kernel that does not say, and a mount of another
    /// kind (a bind of a real folder in place of an empty one, another
    /// device in place of `/dev/null`, a file or a folder in place of the
    /// other cover). The folder holding it is judged first: a cover that
    /// landed elsewhere is named so even where the place found is a mount.
    #[test]
    fn a_cover_is_judged_by_its_folder_its_mount_and_its_kind() {
        let dir = (41, 7);
        let empty = Kind::Folder { filesystem: TMPFS };
        let null = Kind::CharDevice {
            rdev: libc::makedev(1, 3),
        };
        for (kind, cover) in [(empty, Cover::Tmpfs), (null, Cover::DevNull)] {
            cover_verdict(&found(dir, Some(true), kind), Some(dir), cover).unwrap();
            cover_verdict(&found((9, 9), Some(true), kind), None, cover).unwrap();
            match cover_verdict(&found((41, 8), Some(true), kind), Some(dir), cover) {
                Err(Mismatch::OtherParent { dev: 41, ino: 8 }) => {}
                other => panic!("another folder: {other:?}"),
            }
            match cover_verdict(&found((41, 8), Some(false), Kind::Other), Some(dir), cover) {
                Err(Mismatch::OtherParent { .. }) => {}
                other => panic!("the folder first: {other:?}"),
            }
            assert!(matches!(
                cover_verdict(&found(dir, Some(false), kind), Some(dir), cover),
                Err(Mismatch::NotAMount)
            ));
            assert!(matches!(
                cover_verdict(&found(dir, None, kind), Some(dir), cover),
                Err(Mismatch::MountUnknown)
            ));
        }
        let real_folder = Kind::Folder {
            filesystem: 0x9123_683e,
        };
        let zero = Kind::CharDevice {
            rdev: libc::makedev(1, 5),
        };
        for (kind, cover) in [
            (real_folder, Cover::Tmpfs),
            (null, Cover::Tmpfs),
            (Kind::Other, Cover::Tmpfs),
            (zero, Cover::DevNull),
            (empty, Cover::DevNull),
            (Kind::Other, Cover::DevNull),
        ] {
            match cover_verdict(&found(dir, Some(true), kind), Some(dir), cover) {
                Err(Mismatch::NotTheCover) => {}
                other => panic!("{kind:?} as {cover:?}: {other:?}"),
            }
        }
        // A cover is never judged as one file or folder: that fails closed.
        assert!(matches!(
            verdict(
                (1, 2),
                Some(true),
                &Expect::CoveredIn {
                    parent: None,
                    cover: Cover::Tmpfs
                }
            ),
            Err(Mismatch::NotTheCover)
        ));
        for m in [
            Mismatch::OtherParent { dev: 1, ino: 2 },
            Mismatch::NotTheCover,
        ] {
            let text = m.to_string();
            assert!(!text.contains("link") && !text.is_empty(), "{text}");
        }
    }

    /// The check of a covered place on real folders: the folder holding it
    /// is opened without following any link, and the place by its name
    /// strictly inside that very folder. A link as the folder, or on its
    /// way, refuses (`ELOOP`), and so does a link at the place itself, even
    /// one that leads to the right cover; another folder at the folder's
    /// name is named as such; the place in the right folder that is no
    /// mount root is not the cover; and a mount root of another kind (`/proc`
    /// in `/`, a mount in every mount namespace that has one) is not either.
    /// A place without a folder above it is never a cover.
    #[test]
    fn a_cover_is_checked_in_the_very_folder_that_holds_it() {
        let tmp = tempfile::tempdir().unwrap();
        let keys = tmp.path().join("keys");
        std::fs::create_dir_all(keys.join("gnupg")).unwrap();
        let decoy = tmp.path().join("decoy");
        std::fs::create_dir_all(decoy.join("gnupg")).unwrap();
        symlink("decoy", tmp.path().join("lnk")).unwrap();
        symlink("/proc", keys.join("proc")).unwrap();
        let covered = |parent: &Path, cover| Expect::CoveredIn {
            parent: Some(of(parent)),
            cover,
        };
        for at in [
            tmp.path().join("lnk/gnupg"),
            tmp.path().join("lnk/x/gnupg"),
            keys.join("proc"),
        ] {
            match check(&at, &covered(&keys, Cover::Tmpfs)) {
                Err(Mismatch::NotReached(e)) => {
                    assert_eq!(e.raw_os_error(), Some(ELOOP), "{}", at.display())
                }
                other => panic!("{}: {other:?}", at.display()),
            }
        }
        match check(&decoy.join("gnupg"), &covered(&keys, Cover::Tmpfs)) {
            Err(Mismatch::OtherParent { dev, ino }) => assert_eq!((dev, ino), of(&decoy)),
            other => panic!("another folder: {other:?}"),
        }
        assert!(matches!(
            check(&keys.join("gnupg"), &covered(&keys, Cover::Tmpfs)),
            Err(Mismatch::NotAMount)
        ));
        let root = Path::new("/");
        assert!(matches!(
            check(Path::new("/proc"), &covered(root, Cover::Tmpfs)),
            Err(Mismatch::NotTheCover)
        ));
        assert!(matches!(
            check(
                Path::new("/proc"),
                &Expect::CoveredIn {
                    parent: None,
                    cover: Cover::DevNull
                }
            ),
            Err(Mismatch::NotTheCover)
        ));
        match check(root, &covered(root, Cover::Tmpfs)) {
            Err(Mismatch::NotReached(e)) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
            other => panic!("{other:?}"),
        }
        // The folder opener below a held folder takes no link either.
        let held = open_folder_no_link(tmp.path()).unwrap();
        assert_eq!(
            identity(&open_folder_beneath(&held, Path::new("keys")).unwrap()).unwrap(),
            of(&keys)
        );
        for rel in ["lnk", "lnk/gnupg", "../x"] {
            assert!(open_folder_beneath(&held, Path::new(rel)).is_err(), "{rel}");
        }
        let e = open_folder_beneath(&held, Path::new("keys/proc")).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ELOOP));
    }

    /// The folders SAM makes below a folder it holds: each part of the way
    /// that is not there is made, one at a time, and the handle is the made
    /// folder's own; a folder already there is opened as it is. A link on
    /// the way, or at the folder itself, refuses (`ELOOP`) and nothing is
    /// made through it; a file on the way refuses; only plain names count.
    #[test]
    fn folders_are_made_below_a_held_folder_without_following_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let (top, outside) = (tmp.path().join("top"), tmp.path().join("outside"));
        std::fs::create_dir_all(top.join("there")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(top.join("file"), "x").unwrap();
        symlink(&outside, top.join("lnk")).unwrap();
        let held = open_folder_no_link(&top).unwrap();
        let made = make_folders_beneath(&held, Path::new("new/deeper")).unwrap();
        assert!(top.join("new/deeper").is_dir());
        assert_eq!(identity(&made).unwrap(), of(&top.join("new/deeper")));
        let there = make_folders_beneath(&held, Path::new("there")).unwrap();
        assert_eq!(identity(&there).unwrap(), of(&top.join("there")));
        for rel in ["lnk", "lnk/made", "there/../lnk/made"] {
            let e = make_folders_beneath(&held, Path::new(rel)).unwrap_err();
            assert!(
                e.raw_os_error() == Some(ELOOP) || e.kind() == io::ErrorKind::InvalidInput,
                "{rel}: {e}"
            );
        }
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            0,
            "nothing made outside"
        );
        assert!(make_folders_beneath(&held, Path::new("file/x")).is_err());
        assert!(!top.join("file").is_dir());
        assert_eq!(
            identity(&make_folders_beneath(&held, Path::new("")).unwrap()).unwrap(),
            of(&top)
        );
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
