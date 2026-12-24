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
//   loopback; no capabilities; no new user namespaces unless the app may
//   build its own inner box; a session of its own; an end with SAM's
//   launcher;
// - the session's variables cleared: the box gets HOME (the app's home,
//   at the home's real path), USER, LOGNAME, SHELL, PATH and
//   XDG_RUNTIME_DIR of its own, and the person's language, desktop, theme,
//   scaling and input method (FORWARDED), as today's SAM passes them on;
// - the system from SAM's fixed list (SYSTEM and SHARED, today's SAM's
//   list), read-only, each at its own place where this computer has it: a
//   link stays the same link (/bin leading to usr/bin, /etc/localtime to
//   its zone), anything else is bound; /usr/local/lib by its handle, only
//   where no link lies on its way (local_libraries) and it is no place of
//   the person's by another path (Host::plain); and SAM's stand-ins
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
// and everything in its box. Base keeps where each mount is to lie
// (expected), against which the start checks the box built (astray).
// unpack_base() is the same base for the unpack box (intake.rs), with its
// own filter and nothing in memory writable.

use crate::places::Host;
use crate::{layers, Error};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const OWN_BUBBLEWRAP: &str = "/usr/libexec/sam/bwrap";
pub const SYSTEM_BUBBLEWRAP: &str = "/usr/bin/bwrap";

// Where the box shows SAM's helper.
pub const HELPER: &str = "/run/sam/sam-jail-inside";

// The PATH of every box, as today's SAM sets it. No box shows
// /usr/local/bin; the unpack box shows dwarfsextract by its handle
// (intake.rs).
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

// A Bubblewrap SAM builds boxes with: 0.12.0 or newer.
#[derive(Debug, Clone)]
pub struct Bubblewrap {
    path: PathBuf,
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
            Err(e) => Err(Error::Failed(format!(
                "SAM cannot look for its own Bubblewrap at {own:?}: {e}; it starts no box"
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
        let version = said.strip_prefix("bubblewrap ").and_then(|v| {
            let numbers = v.split('.').map(|n| n.parse::<u32>().ok());
            numbers.collect::<Option<Vec<_>>>()
        });
        match version {
            Some(v) if v.len() == 3 && v.as_slice() >= [0, 12, 0].as_slice() => Ok(Bubblewrap {
                path: path.to_owned(),
            }),
            _ => Err(Error::Failed(format!(
                "{path:?} is no Bubblewrap 0.12.0 or newer ({said}); SAM starts no box with it, as \
                 an older one follows links an app planted while it builds the box"
            ))),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

// The mount points of the mount table `table` (a mountinfo file), each with
// whether it is read-only; the table writes a space, tab, new line or
// backslash in a path as a backslash and three octal digits.
pub fn mount_points(table: &[u8]) -> Vec<(PathBuf, bool)> {
    let fields = |l: &[u8]| {
        l.split(|&b| b == b' ')
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>()
    };
    let lines = table.split(|&b| b == b'\n').map(fields);
    let point = |f: Vec<Vec<u8>>| {
        let (at, mut path, mut i) = (f.get(4)?, Vec::new(), 0);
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
        let ro = f.get(5)?.split(|&b| b == b',').any(|o| o == b"ro");
        Some((PathBuf::from(OsString::from_vec(path)), ro))
    };
    lines.filter_map(point).collect()
}

// The first mount of a box's mount table `points` (mount_points) at a place
// SAM did not ask for: not one of `expected` (Base::expected), each taken
// once, nor one Bubblewrap makes itself, the root, and those in /proc and
// /dev, where no place of the person's lies.
pub fn astray(points: Vec<(PathBuf, bool)>, mut expected: Vec<PathBuf>) -> Option<PathBuf> {
    let own = |p: &Path| {
        ["/proc", "/dev"]
            .iter()
            .any(|d| p.starts_with(d) && p != Path::new(d))
    };
    points.into_iter().map(|p| p.0).find(|p| {
        let asked = expected.iter().position(|e| e == p);
        if let Some(i) = asked {
            expected.swap_remove(i);
        }
        p != Path::new("/") && !own(p) && asked.is_none()
    })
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
// Bubblewrap, if one does (a memory group's systemd-run), and where each
// mount lies in the box, with the place of this computer it binds, if any.
#[derive(Debug)]
pub struct Base {
    bwrap: PathBuf,
    args: Vec<OsString>,
    fds: Vec<OwnedFd>,
    pub limits: Limits,
    pub wrap: Vec<String>,
    mounts: Vec<(PathBuf, Option<PathBuf>)>,
}

// The base of a box on `host`, the session's variables read through `var`
// (std::env::var_os at a start; a test passes its own), with SAM's helper
// from `helper` and the syscall filter for an app that may build its own
// inner box or not, with the calls of 32-bit x86 only where `x86_32` says
// the app's start program is one (layers::syscall_filter), and SAM's own
// hosts file where the box gets no `network`. It fails when the helper or
// the filter cannot be had.
pub fn base(
    bwrap: &Bubblewrap,
    host: &Host,
    var: impl Fn(&str) -> Option<OsString>,
    helper: &Path,
    nested_sandboxes: bool,
    x86_32: bool,
    network: bool,
) -> Result<Base, Error> {
    let filter = layers::syscall_filter(nested_sandboxes, x86_32)?;
    built(
        bwrap,
        host,
        var,
        helper,
        nested_sandboxes,
        filter,
        Some(network),
    )
}

// The base of the unpack box, which reads a hostile image: the unpack
// box's own filter (layers::unpack_filter), whatever an app's permissions
// say; no folder in memory writable (/dev, /dev/shm, /tmp, /var/tmp and the
// runtime folder read-only), so that a tool cannot fill memory through
// files, which no limit on a process counts; and two memory pools of the C
// library at most, as an address-space limit counts each thread's pool.
// The filter is the one for an AppImage that unpacks `itself`, or not.
pub fn unpack_base(
    bwrap: &Bubblewrap,
    host: &Host,
    var: impl Fn(&str) -> Option<OsString>,
    helper: &Path,
    itself: bool,
) -> Result<Base, Error> {
    let filter = layers::unpack_filter(itself)?;
    built(bwrap, host, var, helper, false, filter, None)
}

// The runtime folder of every box, /run/user/UID, where the person's
// session has its own.
pub fn runtime_folder() -> String {
    // SAFETY: getuid only reads this process's id.
    format!("/run/user/{}", unsafe { libc::getuid() })
}

fn built(
    bwrap: &Bubblewrap,
    host: &Host,
    var: impl Fn(&str) -> Option<OsString>,
    helper: &Path,
    nested_sandboxes: bool,
    filter: File,
    // Whether an app's box has the network; none for the unpack box.
    network: Option<bool>,
) -> Result<Base, Error> {
    let unpack = network.is_none();
    let mut b = Base {
        bwrap: bwrap.path.clone(),
        args: Vec::new(),
        fds: Vec::new(),
        limits: Limits::default(),
        wrap: Vec::new(),
        mounts: Vec::new(),
    };
    b.args([
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--unshare-user",
    ]);
    b.args(["--cap-drop", "ALL", "--clearenv"]);
    if !nested_sandboxes {
        b.args(["--disable-userns"]);
    }
    // SAFETY: getuid and getgid only read this process's ids.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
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
    b.args([
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/dev/shm", "--tmpfs", "/tmp",
    ]);
    b.args([
        "--tmpfs",
        "/var/tmp",
        "--perms",
        "0700",
        "--tmpfs",
        run.as_str(),
    ]);
    for at in [
        "/proc",
        "/dev",
        "/dev/shm",
        "/tmp",
        "/var/tmp",
        run.as_str(),
    ] {
        b.mounts.push((at.into(), None));
    }
    if unpack {
        for memory in ["/dev", "/dev/shm", "/tmp", "/var/tmp", run.as_str()] {
            b.args(["--remount-ro", memory]);
        }
        b.args(["--setenv", "MALLOC_ARENA_MAX", "2"]);
    }
    let shared = SHARED.iter().map(|s| Path::new("/usr/share").join(s));
    for place in SYSTEM.iter().map(PathBuf::from).chain(shared) {
        match fs::read_link(&place) {
            Ok(to) => b.args([OsStr::new("--symlink"), to.as_os_str(), place.as_os_str()]),
            Err(_) => b.bind_try(&place),
        }
    }
    let local = Path::new("/usr/local/lib");
    if let Some(fd) = local_libraries(Path::new("/")).filter(|fd| host.plain(fd, local, true)) {
        b.bind(fd, local);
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
        &format!("{u}:x:{gid}:\nnobody:x:65534:\n"),
    )?;
    if network != Some(true) {
        b.data("/etc/hosts", "0644", HOSTS)?;
    }
    let helper = File::open(helper).map_err(|e| {
        let why = format!("SAM's helper {helper:?} cannot be opened: {e}");
        Error::Failed(why)
    })?;
    b.bind(helper.into(), HELPER);
    let fd = b.pass(filter).to_string();
    b.args(["--seccomp", fd.as_str()]);
    Ok(b)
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
        self.fds.push(fd);
        number
    }

    // Shows `text` read-only at `at`, as a file of the mode `perms`, from a
    // memory file sealed once written, so that it cannot change.
    fn data(&mut self, at: impl AsRef<OsStr>, perms: &str, text: &str) -> Result<(), Error> {
        let at = at.as_ref();
        let fail = |e: io::Error| Error::Failed(format!("the box's {at:?}: {e}"));
        let file = crate::memory_file(c"sam-box-file").map_err(fail)?;
        file.write_all_at(text.as_bytes(), 0).map_err(fail)?;
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: fcntl only adds seals to the memory file made here.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(fail(io::Error::last_os_error()));
        }
        let fd = self.pass(file).to_string();
        self.args(["--perms", perms, "--ro-bind-data", &fd].map(OsStr::new));
        self.args([at]);
        self.mounts.push((at.into(), None));
        Ok(())
    }

    // Shows the folder or file of the handle `fd` read-only at `at`.
    pub fn bind(&mut self, fd: OwnedFd, at: impl AsRef<Path>) {
        self.place(fd, at, false);
    }

    // Shows the folder or file of the handle `fd` at `at`, `writable` or
    // read-only.
    pub fn place(&mut self, fd: OwnedFd, at: impl AsRef<Path>, writable: bool) {
        let from = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok();
        let fd = self.pass(fd).to_string();
        let how = if writable {
            "--bind-fd"
        } else {
            "--ro-bind-fd"
        };
        let at = at.as_ref();
        self.args([OsStr::new(how), OsStr::new(&fd), at.as_os_str()]);
        self.mounts.push((at.into(), from));
    }

    // Shows `place` of this computer read-only at the same place, where it
    // is.
    pub fn bind_try(&mut self, place: &Path) {
        self.args([
            OsStr::new("--ro-bind-try"),
            place.as_os_str(),
            place.as_os_str(),
        ]);
        if place.exists() {
            self.mounts.push((place.into(), Some(place.into())));
        }
    }

    // Where each mount of the box is to lie: each one asked for, and each
    // mount of this computer below a place bound, which the bind takes along,
    // at its place in the box.
    pub fn expected(&self) -> Vec<PathBuf> {
        let here = fs::read("/proc/self/mountinfo").unwrap_or_default();
        let here = mount_points(&here);
        let mut all = Vec::new();
        for (at, from) in &self.mounts {
            all.push(at.clone());
            let below = |m: &PathBuf| Some(m.strip_prefix(from.as_ref()?).ok()?.to_owned());
            let below = here.iter().filter_map(|(m, _)| below(m));
            all.extend(
                below
                    .filter(|r| !r.as_os_str().is_empty())
                    .map(|r| at.join(r)),
            );
        }
        all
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
        command
            .args(&self.args)
            .args(["--remount-ro", "/", "--"])
            .args(program);
        let (fds, l) = (self.fds, self.limits);
        let limits = [
            (libc::RLIMIT_AS, l.memory),
            (libc::RLIMIT_FSIZE, l.file_size),
            (libc::RLIMIT_CORE, Some(0)),
        ];
        // SAFETY: between fork and exec the child only keeps the box's
        // descriptors, which the closure holds open, past exec and sets its
        // limits: fcntl and setrlimit, which are async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                for fd in &fds {
                    if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                for (what, n) in limits.iter().filter_map(|(w, n)| Some((*w, (*n)?))) {
                    let limit = libc::rlimit {
                        rlim_cur: n,
                        rlim_max: n,
                    };
                    if libc::setrlimit(what, &limit) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        command
    }
}
