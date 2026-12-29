// Bubblewrap, and the base of every box SAM builds with it.
//
// SAM takes Bubblewrap from a fixed place, never from PATH: its own copy at
// /usr/libexec/sam/bwrap where SAM's package installs one (on Ubuntu, whose
// own copy follows links an app planted), else the system's /usr/bin/bwrap.
// The one it takes must say it is 0.12.0 or newer, the first release that
// follows no link an app planted while it builds the box. SAM starts no box
// with an older one, and never falls back from its own copy to the
// system's: it takes the system's only where nothing at all is at its own
// copy's place, and fails where it cannot look there.
//
// base() builds Bubblewrap's arguments, and the descriptors they name, for
// what every box rests on:
//
// - namespaces of its own for everything, so no network but its own
//   loopback, and none of the computer's System V shared memory, semaphores
//   and message queues but with X11 (Base::share_ipc); no capabilities; no new user namespaces unless
//   the app may build its own inner box; a session of its own; an end with
//   SAM's launcher;
// - the session's variables cleared: the box gets HOME (the app's home,
//   at the home's real path), USER, LOGNAME, SHELL, PATH and
//   XDG_RUNTIME_DIR of its own, and the person's language, desktop, theme,
//   scaling and input method (FORWARDED);
// - the system from SAM's fixed list (SYSTEM and SHARED), read-only,
//   each at its own place where this computer has it: a
//   link stays the same link (/bin leading to usr/bin, /etc/localtime to
//   its zone), anything else is bound; /usr/local/lib by its handle, only
//   where no link lies on its way (local_libraries) and it is no place of
//   the person's by another path (Host::plain); or, for an app that may see
//   it, /usr whole by its handle (Host::usr), with an empty folder in the
//   place of the menu entries, which links.rs fills; and SAM's stand-ins
//   (STAND_INS) over the programs that would start one outside the box;
// - a passwd and a group of SAM's own, with two entries each, the person
//   and nobody, and, in a box without the network, an /etc/hosts with the
//   loopback names alone (HOSTS), each from a sealed memory file like the
//   stand-ins (a box with the network shows the computer's, as Bubblewrap
//   mounts nothing over such a file); nothing else of /etc (no
//   shadow, gshadow, pam.d or security), and nothing of /sys but the
//   processors' folder (no /sys/class);
// - a /proc and a /dev of the box's own, and its own writable /dev/shm,
//   /tmp, /var/tmp and runtime folder, which end with the box;
// - SAM's helper, sam-jail-inside, at HELPER, bound read-only by its
//   handle, and the syscall filter by its descriptor (layers.rs), with the
//   calls of 32-bit x86 only for a 32-bit x86 start program, which
//   Bubblewrap loads last, before it starts the helper.
//
// The start (run.rs) adds its places and its command to the base, the
// person's fonts and theme files after the app's home; helper() gives the
// helper's command, and command() makes the root read-only after every
// other mount, and sets the limits on memory and file size for Bubblewrap
// and everything in its box. Base keeps each mount it asks for: where,
// whether read-only, and for a handle its place's device and inode
// (expected), against which the start checks the box built (box_built,
// astray). The unpack box (intake.rs) has the same base, but with its own
// filter and nothing in memory writable (Kind). twin() gives a second box
// with an app's view, which may build boxes of its own.

use crate::intake::by;
use crate::links::PROGRAMS;
use crate::places::{self, Host};
use crate::{escaped, layers, no_box, quoted, Error};
use rustix::fs::{makedev, statx, AtFlags, OFlags, ResolveFlags, StatxAttributes, StatxFlags};
use rustix::io::{fcntl_setfd, FdFlags};
use rustix::process::{getgid, getuid, kill_process_group, setrlimit};
use rustix::process::{Pid, Resource, Rlimit, Signal};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;

pub const OWN_BUBBLEWRAP: &str = "/usr/libexec/sam/bwrap";
pub const SYSTEM_BUBBLEWRAP: &str = "/usr/bin/bwrap";

// Where the box shows SAM's helper.
pub const HELPER: &str = "/run/sam/sam-jail-inside";

// The PATH of every box. Only that of an app that sees all of /usr shows
// /usr/local/bin; the unpack box shows dwarfsextract by its handle (intake.rs).
pub const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

// The system's programs and libraries, the loader's settings, fonts,
// certificates, crypto policies, time and language, the system's name, the
// desktop's settings, file types, the name service, the toolkits'
// settings, the graphics drivers' settings, Debian's alternatives,
// openSUSE's defaults of the name service's files, the system's font
// cache, and the processors (how many, and how they are laid out).
const SYSTEM: &[&str] = &[
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib32",
    "/usr/libexec",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/fonts",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/crypto-policies",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/locale.conf",
    "/etc/locale.alias",
    "/etc/os-release",
    "/etc/xdg",
    "/etc/mime.types",
    "/etc/nsswitch.conf",
    "/etc/gtk-2.0",
    "/etc/gtk-3.0",
    "/etc/gtk-4.0",
    "/etc/drirc",
    "/etc/glvnd",
    "/etc/alternatives",
    "/usr/etc/nsswitch.conf",
    "/usr/etc/services",
    "/usr/etc/protocols",
    "/usr/etc/gai.conf",
    "/usr/etc/host.conf",
    "/var/cache/fontconfig",
    "/sys/devices/system/cpu",
];

// The folders of /usr/share every box shows: which OpenGL driver to load,
// fonts, icons, GTK's image loaders, languages, time zones, themes, file
// types, the toolkits' data, certificates, terminals, spelling, sounds and
// the keyboard layouts, without which GTK and Electron end at once.
const SHARED: &[&str] = &[
    "glvnd",
    "egl",
    "fonts",
    "fontconfig",
    "icons",
    "glycin-loaders",
    "locale",
    "zoneinfo",
    "themes",
    "mime",
    "X11",
    "glib-2.0",
    "pixmaps",
    "ca-certificates",
    "terminfo",
    "icu",
    "iso-codes",
    "misc",
    "file",
    "hwdata",
    "color-schemes",
    "kf6",
    "kf5",
    "qt",
    "qt5",
    "qt6",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "xml",
    "p11-kit",
    "libthai",
    "hunspell",
    "myspell",
    "mime-info",
    "sounds",
    "xkeyboard-config-2",
    "xkeyboard-config",
];

// The session's variables every box gets where they are set: language,
// terminal, time zone, desktop, theme, scaling and input method.
const FORWARDED: &[&str] = &[
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
    "TERM",
    "COLORTERM",
    "TZ",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "DESKTOP_SESSION",
    "KDE_FULL_SESSION",
    "KDE_SESSION_VERSION",
    "GTK_THEME",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    "QT_SCALE_FACTOR",
    "QT_SCREEN_SCALE_FACTORS",
    "QT_AUTO_SCREEN_SCALE_FACTOR",
    "QT_ENABLE_HIGHDPI_SCALING",
    "GDK_SCALE",
    "GDK_DPI_SCALE",
    "QT_QPA_PLATFORMTHEME",
    "QT_STYLE_OVERRIDE",
    "XMODIFIERS",
    "GTK_IM_MODULE",
    "QT_IM_MODULE",
];

// Stand-ins for the system's programs that ask a service outside the box
// to start a program, which would then run outside every box: systemd-run
// runs its command in the box instead, as some AppImages' start scripts
// use it wherever it is (KeePassXC's, for a scope of its own), and
// flatpak-spawn refuses, where Fedora puts it and where Debian and Ubuntu
// do. Each covers the file its name leads to, as Bubblewrap mounts nothing
// over a link. Each is a program's place with its stand-in's script.
pub const STAND_INS: [(&str, &str); 3] = [
    (
        "/usr/bin/systemd-run",
        r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -u|-p|-E|-M|-H|-C|--unit|--property|--slice|--description|--setenv|--uid|--gid|--nice|--working-directory|--machine|--host|--capsule|--service-type|--job-mode|--on-active|--on-boot|--on-startup|--on-unit-active|--on-unit-inactive|--on-calendar|--timer-property|--path-property|--socket-property|--background|--json|--expand-environment|-g|--group|-D|--chdir|--area|--shell-prefix|--lightweight) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "systemd-run: not available in SAM's box" >&2; exit 1; }
exec "$@"
"#,
    ),
    ("/usr/bin/flatpak-spawn", REFUSE),
    ("/usr/libexec/flatpak-xdg-utils/flatpak-spawn", REFUSE),
];
const REFUSE: &str = "#!/bin/sh\necho \"flatpak-spawn: not available in SAM's box\" >&2\nexit 1\n";

// /usr/local/lib below `root` ("/" at a start; a test passes its own) as a
// handle, where no link lies on its way, as a link there could show the
// home or a system area; the one link allowed is Fedora Atomic's
// /usr/local, which leads to ../var/usrlocal.
pub fn local_libraries(root: &Path) -> Option<OwnedFd> {
    let atomic =
        fs::read_link(root.join("usr/local")).is_ok_and(|to| to == Path::new("../var/usrlocal"));
    let at = if atomic {
        "var/usrlocal/lib"
    } else {
        "usr/local/lib"
    };
    crate::places::open_plain(&root.join(at)).ok()
}

// A Bubblewrap SAM builds boxes with: 0.12.0 or newer, and its version as it
// says it, "bubblewrap X.Y.Z".
#[derive(Debug, Clone)]
pub struct Bubblewrap {
    path: PathBuf,
    pub version: String,
}

impl Bubblewrap {
    // SAM's own Bubblewrap where it is installed, else the system's.
    pub fn find() -> Result<Bubblewrap, Error> {
        Bubblewrap::find_in(Path::new(OWN_BUBBLEWRAP), Path::new(SYSTEM_BUBBLEWRAP))
    }

    // The Bubblewrap at `own` wherever anything is there, also a link that
    // leads nowhere, else the one at `system`: only where `own` is not
    // found at all. Any other answer, such as no right to look, fails.
    pub fn find_in(own: &Path, system: &Path) -> Result<Bubblewrap, Error> {
        match fs::symlink_metadata(own) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Bubblewrap::at(system),
            Err(e) => Err(no_box(format!(
                "SAM cannot look for its own Bubblewrap at {}: {e}; it starts no box",
                quoted(own)
            ))),
            Ok(_) => Bubblewrap::at(own),
        }
    }

    // The Bubblewrap at `path`, if `path --version` ends well and says
    // "bubblewrap X.Y.Z", with X.Y.Z 0.12.0 or newer.
    pub fn at(path: &Path) -> Result<Bubblewrap, Error> {
        let said = match Command::new(path).arg("--version").env_clear().output() {
            Ok(out) if out.status.success() => {
                String::from_utf8_lossy(&out.stdout).trim().to_owned()
            }
            Ok(out) => out.status.to_string(),
            Err(e) => e.to_string(),
        };
        match numbers("bubblewrap ", &said) {
            Some(v) if v.len() == 3 && v >= vec![0, 12, 0] => Ok(Bubblewrap {
                path: path.to_owned(),
                version: said,
            }),
            _ => Err(no_box(format!(
                "{} is no Bubblewrap 0.12.0 or newer ({}); SAM starts no box with it, as an older \
                 one follows links an app planted while it builds the box",
                quoted(path),
                escaped(&said)
            ))),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

// The numbers of a version, such as 0.12.0, where a program says `name` and
// then nothing but this version; so 0.1.10 is newer than 0.1.9.
pub fn numbers(name: &str, said: &str) -> Option<Vec<u32>> {
    let version = said.strip_prefix(name)?.split('.');
    version.map(|n| n.parse().ok()).collect()
}

// A mount of a mount table (a mountinfo file): its number, its file
// system's device (major:minor), the folder or file of that file system it
// shows (its root), where it lies, whether it is read-only, whether a bind
// leaves it out (unbindable), and its file system's type.
#[derive(Debug, Clone)]
pub struct Mount {
    pub id: u64,
    pub dev: String,
    pub root: PathBuf,
    pub at: PathBuf,
    pub ro: bool,
    pub unbindable: bool,
    pub kind: String,
}

impl Mount {
    // Whether what this mount shows is `m`'s root or lies below that, in the
    // same file system.
    pub fn lies_in(&self, m: &Mount) -> bool {
        self.dev == m.dev && self.root.starts_with(&m.root)
    }
}

// The mounts of the mount table `table`, which writes a space, tab, new
// line or backslash in a path as a backslash and three octal digits.
pub fn mount_points(table: &[u8]) -> Vec<Mount> {
    let path = |at: &[u8]| {
        let (mut path, mut i) = (Vec::new(), 0);
        while let Some(&b) = at.get(i) {
            let digits = at
                .get(i + 1..i + 4)
                .and_then(|d| std::str::from_utf8(d).ok());
            let (c, n) = match digits.and_then(|d| u8::from_str_radix(d, 8).ok()) {
                Some(c) if b == b'\\' => (c, 4),
                _ => (b, 1),
            };
            path.push(c);
            i += n;
        }
        PathBuf::from(OsString::from_vec(path))
    };
    let mount = |line: &[u8]| {
        let mut f = line.split(|&b| b == b' ');
        let id = std::str::from_utf8(f.next()?).ok()?.parse().ok()?;
        let dev = String::from_utf8_lossy(f.nth(1)?).into_owned();
        let (root, at) = (path(f.next()?), path(f.next()?));
        let ro = f.next()?.split(|&b| b == b',').any(|o| o == b"ro");
        let optional = f.by_ref().take_while(|&o| o != b"-");
        let unbindable = optional.filter(|&o| o == b"unbindable").count() > 0;
        let kind = String::from_utf8_lossy(f.next()?).into_owned();
        Some(Mount {
            id,
            dev,
            root,
            at,
            ro,
            unbindable,
            kind,
        })
    };
    table.split(|&b| b == b'\n').filter_map(mount).collect()
}

// This process's mount table; SAM judges nothing without it.
pub fn mount_table() -> Result<Vec<Mount>, Error> {
    let table = fs::read("/proc/self/mountinfo");
    let why = |e| Error::Failed(format!("SAM cannot read its mount table: {e}"));
    Ok(mount_points(&table.map_err(why)?))
}

// The device and inode of the place of the handle `fd`, the number of the
// mount that shows it, whether it is that mount's root, and whether it is
// a folder (statx), as this computer holds them: never asking a network or
// FUSE file system's server, which may not answer (AT_STATX_DONT_SYNC).
pub fn identity(fd: &impl AsFd) -> io::Result<((u64, u64), u64, bool, bool)> {
    let mask = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
    let at = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
    let x = statx(fd, c"", at, mask)?;
    let top = x.stx_attributes.contains(StatxAttributes::MOUNT_ROOT);
    let dir = u32::from(x.stx_mode) & libc::S_IFMT == libc::S_IFDIR;
    let dev = makedev(x.stx_dev_major, x.stx_dev_minor);
    Ok(((dev, x.stx_ino), x.stx_mnt_id, top, dir))
}

// Each mount of `points`, of the box of Bubblewrap's process `pid`, with
// the device and inode of its root as the box shows it at its place: found
// beneath the box's root with no link followed (RESOLVE_IN_ROOT), it must
// be that very mount's root, or none is given.
pub fn shown(pid: i32, points: Vec<Mount>) -> Vec<(Option<(u64, u64)>, Mount)> {
    let root = File::open(format!("/proc/{pid}/root")).ok();
    let shown = |m: &Mount| {
        let (root, at) = (root.as_ref()?, m.at.strip_prefix("/").ok()?);
        let fd = places::opened(root, at, OFlags::NOFOLLOW, ResolveFlags::IN_ROOT);
        let (id, mount, top, _) = identity(&fd.ok()?).ok()?;
        (mount == m.id && top).then_some(id)
    };
    points.into_iter().map(|m| (shown(&m), m)).collect()
}

// A mount a box is to hold: where, whether read-only, and for a place bound
// by its handle and each mount below it the device and inode of its root.
pub type Expected = (PathBuf, bool, Option<(u64, u64)>);

// The place of the first mount of a box's mount table `points`, each after
// the device and inode the box shows at its place (shown), that is not as
// SAM asked, else of the first mount asked for that the box lacks. Each
// mount takes one of `expected` (Base::expected) at its place, the same
// access first, else a read-only one where writable was asked, with the
// same device and inode where known. A mount that another at its place
// covers (the one the box shows there) is out of the app's reach, so its
// device and inode need not match, nor, for an automount (autofs, whose
// file system covers it once used, and which Bubblewrap leaves writable
// for that), its access. The root and the mounts in /proc and /dev, which
// Bubblewrap makes itself and where no place of the person's lies, need
// none.
pub fn astray(
    points: Vec<(Option<(u64, u64)>, Mount)>,
    mut expected: Vec<Expected>,
) -> Option<PathBuf> {
    let own = |p: &Path| {
        ["/proc", "/dev"]
            .iter()
            .any(|d| p.starts_with(d) && p != Path::new(d))
    };
    for (seen, p) in &points {
        let covered = points
            .iter()
            .any(|q| q.1.at == p.at && q.1.id != p.id && q.0.is_some());
        let fits = |e: &Expected| {
            let out_of_reach = covered && p.kind == "autofs";
            e.0 == p.at
                && (e.2.is_none() || covered || *seen == e.2)
                && (p.ro || !e.1 || out_of_reach)
        };
        let asked = (0..expected.len()).filter(|&k| fits(&expected[k]));
        match asked.min_by_key(|&k| expected[k].1 != p.ro) {
            Some(k) => drop(expected.remove(k)),
            None if p.at != Path::new("/") && !own(&p.at) => return Some(p.at.clone()),
            None => {}
        }
    }
    expected.first().map(|e| e.0.clone())
}

// Whether the mounts `points` of Bubblewrap's process in a box are the
// box's, built: one root, read-only, and a mount at `helper`, where the box
// shows SAM's first program there (HELPER, or in a room rooms::FIRST). The
// table Bubblewrap's process holds until it has entered its box, this
// computer's own or for a room that of the service's box, has none there.
pub fn box_built(points: &[Mount], helper: &str) -> bool {
    let roots: Vec<_> = points.iter().filter(|p| p.at == Path::new("/")).collect();
    let helper = points.iter().any(|p| p.at == Path::new(helper));
    matches!(roots[..], [r] if r.ro) && helper
}

// The hosts file of a box without the network.
const HOSTS: &str = "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n";

// Limits the kernel holds for Bubblewrap and everything in its box, in
// bytes: the address space of each process, and the size of each file it
// writes. None leaves the limit SAM itself has.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub memory: Option<u64>,
    pub file_size: Option<u64>,
}

// A box being built: Bubblewrap's arguments so far, the descriptors they
// name, the limits, the program with its arguments that starts
// Bubblewrap, if one does (a memory group's systemd-run), and each mount
// asked for: where it lies in the box, whether read-only, the device and
// inode of its handle, if any, and the place of this computer it binds, if
// any. Only with `share_ipc` does the box share the computer's IPC
// namespace: its System V shared memory, semaphores and message queues, and
// its POSIX message queues (display.rs says why X11 needs it). A clone names
// the same descriptors, so of the two boxes one alone can read the files in
// memory (twin()).
#[derive(Debug, Clone)]
pub struct Base {
    bwrap: PathBuf,
    args: Vec<OsString>,
    fds: Vec<Arc<OwnedFd>>,
    pub share_ipc: bool,
    pub limits: Limits,
    pub wrap: Vec<String>,
    mounts: Vec<(Expected, Option<PathBuf>)>,
    // Which of `fds` is the syscall filter.
    filter: usize,
    // Of each file in memory that Bubblewrap reads, the filter too: which of
    // `fds` it is, and which of `args` is its number.
    memory: Vec<(usize, usize)>,
}

// The runtime folder of every box, /run/user/UID, where the person's
// session has its own.
pub fn runtime_folder() -> String {
    format!("/run/user/{}", getuid())
}

// What a box is for, which decides its syscall filter
// (layers::syscall_filter) and what else sets it apart in its base.
#[derive(Debug, Clone, Copy)]
pub enum Kind {
    // An app's box, or its sound relay's: whether what runs there may build
    // its own inner box, whether the app's start program is 32-bit x86, so
    // that the filter holds the calls of 32-bit x86 too, whether the box gets
    // the network; without it, it has SAM's own hosts file; and whether it
    // shows all of /usr.
    App {
        nested_sandboxes: bool,
        x86_32: bool,
        network: bool,
        all_of_usr: bool,
    },
    // The unpack box, which reads a hostile image: its own filter, whatever
    // an app's permissions say, for an AppImage that unpacks `itself`, or
    // not; no network; no folder in memory writable (/dev, /dev/shm, /tmp,
    // /var/tmp and the runtime folder read-only), so that a tool cannot fill
    // memory through files, which no limit on a process counts; and two
    // memory pools of the C library at most, as an address-space limit
    // counts each thread's pool.
    Unpack {
        itself: bool,
    },
}

impl Kind {
    pub(crate) fn nested_sandboxes(self) -> bool {
        match self {
            Kind::App {
                nested_sandboxes, ..
            } => nested_sandboxes,
            Kind::Unpack { .. } => false,
        }
    }
}

// The base of a box of this `kind` on `host`, the session's variables read
// through `var` (std::env::var_os at a start; a test passes its own), with
// SAM's helper from `helper`. It fails when the helper or the syscall
// filter cannot be had, and where it is to show a /usr that shows more than
// the system (Host::usr).
pub fn base(
    bwrap: &Bubblewrap,
    host: &Host,
    var: impl Fn(&str) -> Option<OsString>,
    helper: &Path,
    kind: Kind,
) -> Result<Base, Error> {
    let filter = layers::syscall_filter(kind)?;
    let mut b = Base {
        bwrap: bwrap.path.clone(),
        args: Vec::new(),
        fds: Vec::new(),
        share_ipc: false,
        limits: Limits::default(),
        wrap: Vec::new(),
        mounts: Vec::new(),
        filter: 0,
        memory: Vec::new(),
    };
    // What --unshare-all stands for, with a user namespace in any case, but
    // for the IPC namespace, which command() adds.
    b.args([
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--unshare-cgroup-try",
    ]);
    b.args(["--cap-drop", "ALL", "--clearenv"]);
    if !kind.nested_sandboxes() {
        b.args(["--disable-userns"]);
    }
    let (uid, gid) = (getuid(), getgid());
    // A user name of letters, digits, ".", "_" and "-", else "user", so the
    // passwd entry holds no ":" and no new line.
    let name = |u: &OsString| {
        let allowed = |c: &u8| c.is_ascii_alphanumeric() || b"._-".contains(c);
        !u.is_empty() && u.as_bytes().iter().all(allowed)
    };
    let user = var("USER").filter(name).unwrap_or_else(|| "user".into());
    let (home, run) = (host.home(), runtime_folder());
    let own = [
        ("HOME", home.as_os_str()),
        ("USER", &user),
        ("LOGNAME", &user),
        ("SHELL", OsStr::new("/bin/sh")),
        ("PATH", OsStr::new(PATH)),
        ("XDG_RUNTIME_DIR", OsStr::new(&run)),
    ];
    let forwarded: Vec<_> = FORWARDED
        .iter()
        .filter_map(|n| Some((*n, var(n)?)))
        .collect();
    for (name, value) in own
        .into_iter()
        .chain(forwarded.iter().map(|(n, v)| (*n, &**v)))
    {
        b.args([OsStr::new("--setenv"), OsStr::new(name), value]);
    }
    let memory = [
        ("--proc", "/proc"),
        ("--dev", "/dev"),
        ("--tmpfs", "/dev/shm"),
        ("--tmpfs", "/tmp"),
        ("--tmpfs", "/var/tmp"),
        ("--tmpfs", run.as_str()),
    ];
    for (how, at) in memory {
        if at == run {
            b.args(["--perms", "0700"]);
        }
        b.args([how, at]);
        b.mounts.push(((at.into(), false, None), None));
    }
    if matches!(kind, Kind::Unpack { .. }) {
        for (_, at) in &memory[1..] {
            b.args(["--remount-ro", at]);
        }
        b.args(["--setenv", "MALLOC_ARENA_MAX", "2"]);
    }
    if let Kind::App {
        all_of_usr: true, ..
    } = kind
    {
        for s in host.usr()? {
            if let Some(fd) = s.fd {
                b.bind(fd, s.real);
            }
        }
        // Bubblewrap could not make it where this computer has none.
        if Path::new(PROGRAMS).is_dir() {
            b.args(["--tmpfs", PROGRAMS]);
            b.mounts.push(((PROGRAMS.into(), true, None), None));
        }
    }
    let shared = SHARED.iter().map(|s| Path::new("/usr/share").join(s));
    for place in SYSTEM.iter().map(PathBuf::from).chain(shared) {
        b.system(&place);
    }
    let local = local_libraries(Path::new("/")).filter(|fd| {
        let real = fs::read_link(by(fd));
        real.is_ok_and(|r| !b.shows(&r) && host.plain(fd, &r, true))
    });
    if let Some(fd) = local {
        b.bind(fd, "/usr/local/lib");
    }
    for (tool, script) in STAND_INS {
        if let Some(real) = fs::canonicalize(tool).ok().filter(|r| r.is_file()) {
            b.data(&real, "0755", script)?;
        }
    }
    let u = user.to_string_lossy();
    let passwd = format!(
        "{u}:x:{uid}:{gid}:{u}:{}:/bin/sh\nnobody:x:65534:65534:Nobody:/:/usr/bin/nologin\n",
        home.display()
    );
    b.data("/etc/passwd", "0644", &passwd)?;
    b.data(
        "/etc/group",
        "0644",
        format!("{u}:x:{gid}:\nnobody:x:65534:\n"),
    )?;
    if !matches!(kind, Kind::App { network: true, .. }) {
        b.data("/etc/hosts", "0644", HOSTS)?;
    }
    let helper = File::open(helper).map_err(|e| {
        let why = format!("SAM's helper {} cannot be opened: {e}", quoted(helper));
        Error::Failed(why)
    })?;
    b.bind(helper.into(), HELPER);
    b.filter = b.fds.len();
    b.reads("--seccomp", filter);
    Ok(b)
}

// What SAM runs beside an app's box during a start: the D-Bus filter
// (dbus.rs), or the box of the sound relay (sound.rs), with SAM's end of the
// pipe it reports on, and of the pipe that holds the relay's box
// (Base::stays); or the second box (run::start). Each is started as the
// leader of a process group of its own (process_group(0)). When this is
// dropped, SAM ends that whole group and waits for its leader's end:
// Bubblewrap's first process in a box that is not built yet does not end with
// Bubblewrap. Where Bubblewrap alone has died before it named that process,
// SAM ends no group, as its number may be another's by then, and the process
// may stay, as for the app's box (run.rs, where SAM's end reaches Bubblewrap).
pub struct Beside {
    pub child: Child,
    pub end: PipeReader,
    pub sam: Option<PipeWriter>,
}

impl Drop for Beside {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            // SAM has not waited for the child, so its number is still its
            // own, and names no group but the one it leads, with itself in it.
            let _ = kill_process_group(Pid::from_child(&self.child), Signal::KILL);
        }
        let _ = self.child.wait();
    }
}

// Has the program `command` starts take the signals that SAM may answer
// itself (run::closes, terminal.rs) as `how` says. A logout sends SIGTERM and
// SIGHUP to every process of a start at once, not to SAM alone, and a
// terminal or `kill` may send any of them to SAM's whole process group. A
// program that ignores them (SIG_IGN), as each one it starts does then,
// stays until SAM ends it, or SAM's own end does; the app gets them back
// (SIG_DFL).
pub fn on_closing(command: &mut Command, how: libc::sighandler_t) {
    use libc::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP};
    // SAFETY: between fork and exec the child only sets what it does on
    // these signals: signal, which is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            for signal in [SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGTSTP] {
                libc::signal(signal, how);
            }
            Ok(())
        });
    }
}

impl Base {
    // More of Bubblewrap's arguments, after those it has.
    pub fn args<S: AsRef<OsStr>>(&mut self, args: impl IntoIterator<Item = S>) {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
    }

    // Keeps `fd` open for Bubblewrap, at the number this returns, until the
    // command is dropped; Bubblewrap hands on to the box each descriptor
    // its arguments do not name.
    pub fn pass(&mut self, fd: impl Into<OwnedFd>) -> RawFd {
        let fd = fd.into();
        let number = fd.as_raw_fd();
        self.fds.push(Arc::new(fd));
        number
    }

    // The descriptors the box has by now, the same ones, for who keeps them
    // open longer than the command (run::start).
    pub fn handles(&self) -> Vec<Arc<OwnedFd>> {
        self.fds.clone()
    }

    // Has Bubblewrap read the memory file `file` for its option `how`.
    fn reads(&mut self, how: &str, file: File) {
        self.memory.push((self.fds.len(), self.args.len() + 1));
        let fd = self.pass(file).to_string();
        self.args([how, &fd]);
    }

    // Shows `text` read-only at `at`, as a file of the mode `perms`, from a
    // memory file sealed once written, so that it cannot change.
    pub fn data(
        &mut self,
        at: impl AsRef<OsStr>,
        perms: &str,
        text: impl AsRef<[u8]>,
    ) -> Result<(), Error> {
        self.file("--ro-bind-data", at.as_ref(), perms, text.as_ref())?;
        self.mounts.push(((at.as_ref().into(), true, None), None));
        Ok(())
    }

    // Has Bubblewrap make a file of `text` at `at`, of the mode `perms`, as
    // its option `how` does: `--file` makes one of the box's own root, which
    // is read-only once the box is built. A box built inside this one can lay
    // a mount over that file, which the kernel refuses over a file of data()'s,
    // as Bubblewrap deletes that once it is shown.
    pub fn file(&mut self, how: &str, at: &OsStr, perms: &str, text: &[u8]) -> Result<(), Error> {
        let fail = |e: io::Error| Error::Failed(format!("the box's {}: {e}", quoted(at)));
        let file = crate::memory_file(c"sam-box-file").map_err(fail)?;
        file.write_all_at(text, 0).map_err(fail)?;
        crate::seal(&file).map_err(fail)?;
        self.args(["--perms", perms]);
        self.reads(how, file);
        self.args([at]);
        Ok(())
    }

    // Shows the folder or file of the handle `fd` read-only at `at`.
    pub fn bind(&mut self, fd: OwnedFd, at: impl AsRef<Path>) {
        self.place(fd, at, false);
    }

    // Shows the folder or file of the handle `fd` at `at`, `writable` or
    // read-only.
    pub fn place(&mut self, fd: OwnedFd, at: impl AsRef<Path>, writable: bool) {
        let from = fs::read_link(by(&fd)).ok();
        // A device and inode no place has where the handle's are unknown.
        let id = identity(&fd).map_or((0, 0), |i| i.0);
        let n = self.pass(fd);
        let how = if writable {
            "--bind-fd"
        } else {
            "--ro-bind-fd"
        };
        let at = at.as_ref();
        self.args([OsStr::new(how), OsStr::new(&n.to_string()), at.as_os_str()]);
        self.mounts.push(((at.into(), !writable, Some(id)), from));
    }

    // Shows the socket of the handle `fd` read-only at `name` in the box's
    // runtime folder, and names it in `variable`, after `kind`.
    pub fn socket(&mut self, fd: OwnedFd, name: &str, variable: &str, kind: &str) {
        let at = format!("{}/{name}", runtime_folder());
        self.args(["--setenv", variable, &format!("{kind}{at}")]);
        self.bind(fd, at);
    }

    // Whether SAM itself has set the variable `name` for the box, and does not only
    // pass it on from the session.
    pub fn sets(&self, name: &str) -> bool {
        let set = |of: &[OsString]| of[0] == "--setenv" && of[1] == name;
        !FORWARDED.contains(&name) && self.args.windows(2).any(set)
    }

    // Shows `place` of this computer read-only at the same place, where it
    // is.
    pub fn bind_try(&mut self, place: &Path) {
        self.place_try("--ro-bind-try", place);
    }

    // Shows the device node `place` of this computer, or the folder of
    // nodes, at the same place, where it is, usable: Bubblewrap lets no
    // node open on any other mount.
    pub fn device(&mut self, place: &Path) {
        self.place_try("--dev-bind-try", place);
    }

    fn place_try(&mut self, how: &str, place: &Path) {
        self.args([OsStr::new(how), place.as_os_str(), place.as_os_str()]);
        if place.exists() {
            let asked = (place.into(), how == "--ro-bind-try", None);
            self.mounts.push((asked, Some(place.into())));
        }
    }

    // Shows `place` of this computer's system at the same place, where it
    // is: a link stays the same link, anything else is bound read-only, and
    // what lies in a place that the box shows by now is there already.
    pub fn system(&mut self, place: &Path) {
        match fs::read_link(place) {
            _ if self.shows(place) => {}
            Ok(to) => self.args([OsStr::new("--symlink"), to.as_os_str(), place.as_os_str()]),
            Err(_) => self.bind_try(place),
        }
    }

    // Whether the place `at` lies in one the box shows by now, or is one.
    pub fn shows(&self, at: &Path) -> bool {
        self.mounts.iter().any(|((p, ..), _)| at.starts_with(p))
    }

    // Whether the place `at` is or holds one the box shows by now, which a
    // mount at `at` would cover.
    pub fn holds(&self, at: &Path) -> bool {
        self.mounts.iter().any(|((p, ..), _)| p.starts_with(at))
    }

    // Each mount the box is to hold (astray): each one asked for, and each
    // mount of this computer's table `here` (the one its places were judged
    // by, Host::table) below a place bound but those a bind leaves out (an
    // unbindable one and all below it), which the bind takes along, at its
    // place in the box, read-only below a place bound read-only. Each place
    // bound by its handle comes with its device and inode, and each mount
    // below a place with those of its root, as this computer shows it at
    // its place.
    pub fn expected(&self, here: &[Mount]) -> Vec<Expected> {
        let mut all = Vec::new();
        for ((at, ro, id), from) in &self.mounts {
            all.push((at.clone(), *ro, *id));
            let left = |m: &&Mount| !here.iter().any(|u| u.unbindable && m.at.starts_with(&u.at));
            for m in here.iter().filter(left) {
                let rel = from.as_ref().and_then(|f| m.at.strip_prefix(f).ok());
                if let Some(rel) = rel.filter(|r| !r.as_os_str().is_empty()) {
                    let top = places::open_file(&m.at).and_then(|fd| identity(&fd));
                    let top = top.map_or((0, 0), |i| i.0);
                    all.push((at.join(rel), *ro, Some(top)));
                }
            }
        }
        all
    }

    // The base of a second box beside this one, an app's, with the same view
    // from the same handles, taken once the app's places, sockets and links
    // are in it and before anything of its start is. It may build boxes of
    // its own, which the app's may only with its permission: its syscall
    // filter is the one for inner sandboxes, with the calls of 32-bit x86 as
    // `x86_32` says, and it may make user namespaces. All that it lacks, or
    // has of its own, against the app's box:
    //
    // - its /tmp, /var/tmp, /dev/shm and runtime folder are its own, with
    //   nothing in them but the sockets and files SAM shows there, and so are
    //   its /proc, its /dev and, for an app without the computer's network,
    //   its loopback;
    // - it has no /dev/console, which Bubblewrap makes only in a box with a
    //   terminal;
    // - it never shares the computer's IPC namespace, which only X11 needs;
    // - it reads its files in memory from copies of the descriptors with a
    //   position of their own: Bubblewrap reads each from where it stands,
    //   so the slower of two readers of one would show an empty file;
    // - it has none of what the start adds after this: no socket on which to
    //   ask for a room (rooms.rs), no pipe, report, variable, argument or
    //   terminal of the app's, and the helper's Landlock as whoever starts it
    //   asks (run.rs).
    pub fn twin(&self, x86_32: bool) -> Result<Base, Error> {
        let mut b = self.clone();
        b.share_ipc = false;
        let kind = Kind::App {
            nested_sandboxes: true,
            x86_32,
            network: true,
            all_of_usr: false,
        };
        for &(fd, number) in &self.memory {
            let file = by(&self.fds[fd]);
            let file = match fd == self.filter {
                true => layers::syscall_filter(kind)?,
                false => File::open(&file).map_err(|e| crate::failed(&file, e))?,
            };
            b.args[number] = file.as_raw_fd().to_string().into();
            b.fds[fd] = Arc::new(file.into());
        }
        // base() puts it before every variable, whose value could be the same.
        // Another option takes its place, one the box has already, so that
        // the places in `memory` stay right.
        let mut first = b.args.iter_mut().take_while(|a| *a != "--setenv");
        if let Some(closed) = first.find(|a| *a == "--disable-userns") {
            *closed = "--unshare-user".into();
        }
        Ok(b)
    }

    // SAM's helper's command, up to its own arguments: its report on the
    // pipe `report`, and the number of syscall filters it must find, SAM's
    // own and the box's (layers::filters). The kernel counts filters per
    // thread, so this runs on the thread that starts Bubblewrap.
    pub fn helper(&mut self, report: impl Into<OwnedFd>) -> Result<Vec<OsString>, Error> {
        let why = "SAM cannot count its own syscall filters (it needs Linux 5.9's \
                   Seccomp_filters in /proc), so it starts no box";
        let filters = layers::filters().ok_or(Error::Failed(why.into()))? + 1;
        let fd = self.pass(report).to_string();
        let helper = [HELPER, "--report", &fd, "--filters", &filters.to_string()];
        Ok(helper.map(OsString::from).into())
    }

    // Has the helper of the command `inside` stay as the box's process 1
    // (--stay), held by a pipe whose writing end SAM alone keeps, the one
    // returned: the helper starts the app once it has read a byte, a further
    // byte asks the app to quit, and once SAM closes the pipe, or ends, the
    // box ends. A box that SAM checks first (`checked`) waits before that:
    // Bubblewrap reads a byte of its own (--block-fd) once it has built the
    // box. It goes on at the pipe's end too, unchecked, so SAM also holds
    // back the syscall filter, returned with the pipe: Bubblewrap reads it
    // only then, from the position it shares with SAM, which stands at the
    // file's end, so it reads an empty filter, which the kernel refuses, and
    // stops before it starts anything. SAM lets the box go on by setting the
    // filter back to its start and writing both bytes, in this order. No
    // other box waits: its helper finds its byte in the pipe.
    pub fn stays(
        &mut self,
        inside: &mut Vec<OsString>,
        checked: bool,
    ) -> io::Result<(PipeWriter, File)> {
        let (read, mut pipe) = io::pipe()?;
        let mut filter = File::from(self.fds[self.filter].try_clone()?);
        if checked {
            filter.seek(SeekFrom::End(0))?;
            let fd = self.pass(read.try_clone()?).to_string();
            self.args(["--block-fd", &fd]);
        } else {
            pipe.write_all(b"1")?;
        }
        let fd = self.pass(read).to_string();
        inside.extend(["--stay", &fd].map(Into::into));
        self.args(["--as-pid-1"]);
        Ok((pipe, filter))
    }

    // Bubblewrap's command for the box, which starts `program` in it once
    // its root is read-only, with the limits on Bubblewrap and on all in
    // its box, and no core file: a crash's memory, which may hold an
    // image's or an app's data, never reaches the computer's crash store.
    // It gets no variable of the session; the box's descriptors reach
    // Bubblewrap alone, and stay open in SAM until the command is dropped.
    // Where `wrap` names a program, that program starts Bubblewrap.
    pub fn command<S: AsRef<OsStr>>(self, program: impl IntoIterator<Item = S>) -> Command {
        let first = self.wrap.first().map_or(self.bwrap.as_os_str(), OsStr::new);
        let mut command = Command::new(first);
        command.env_clear().args(self.wrap.iter().skip(1));
        if !self.wrap.is_empty() {
            command.arg(&self.bwrap);
        }
        if !self.share_ipc {
            command.arg("--unshare-ipc");
        }
        command
            .args(&self.args)
            .args(["--remount-ro", "/", "--"])
            .args(program);
        let (fds, l) = (self.fds, self.limits);
        let limits = [
            (Resource::As, l.memory),
            (Resource::Fsize, l.file_size),
            (Resource::Core, Some(0)),
        ];
        // SAFETY: between fork and exec the child only keeps the box's
        // descriptors, which the closure holds open, past exec and sets its
        // limits: fcntl_setfd and setrlimit, one system call each, which
        // allocate nothing and take no lock.
        unsafe {
            command.pre_exec(move || {
                for fd in &fds {
                    fcntl_setfd(fd, FdFlags::empty())?;
                }
                // None leaves a limit as it is; to rustix it would lift it.
                for (what, n) in limits.iter().filter(|l| l.1.is_some()) {
                    let (current, maximum) = (*n, *n);
                    setrlimit(*what, Rlimit { current, maximum })?;
                }
                Ok(())
            });
        }
        command
    }
}
