//! What the Bubblewrap command builder needs to build a sandbox (`LaunchContext`)
//! and what it produces (`SandboxCommand`).

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::host::HostInfo;
use crate::permissions::PermissionSet;
use crate::place_check::{Cover, Expect};
use crate::util::shell_join;

/// Whether Bubblewrap is installed and usable on this host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BubblewrapStatus {
    pub installed: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    /// Usable right now (installed and user namespaces available).
    pub usable: bool,
    pub notes: Vec<String>,
}

/// Helper used to apply in-sandbox restrictions (Landlock) before exec.
#[derive(Debug, Clone)]
pub struct SandboxHelper {
    /// Host path of the `sam-jail-run` binary.
    pub binary: PathBuf,
    /// Host path of the JSON spec describing the restrictions.
    pub spec: PathBuf,
}

/// Everything needed to build a sandbox command.
#[derive(Debug, Clone)]
pub struct LaunchContext {
    pub app_id: String,
    pub app_name: String,
    /// Extracted AppDir on the host.
    pub appdir: PathBuf,
    /// Where the AppDir appears inside the sandbox (`/opt/app` for bwrap).
    pub sandbox_appdir: PathBuf,
    /// Entry point relative to the AppDir.
    pub entry: String,
    /// The AppImage file shown at `$APPIMAGE`, when it is the AppImage SAM
    /// unpacked; `None`: not shown.
    pub appimage: Option<AppImageFile>,
    /// Original working directory of the launch.
    pub owd: PathBuf,
    pub args: Vec<String>,
    pub permissions: PermissionSet,
    pub host: HostInfo,
    /// Host directory used as the private `$HOME`.
    pub private_home: PathBuf,
    /// Host scratch directory for this launch.
    pub runtime_dir: PathBuf,
    /// AppImage runtime variables computed by the runner (APPDIR, ARGV0, ...;
    /// the builder adds OWD, the folder the app really starts in).
    /// Values may reference `@APPDIR@`, which the command builder replaces with the AppDir path.
    pub app_env: Vec<(String, String)>,
    /// Host path of a filtered D-Bus session proxy socket, if one is running.
    pub dbus_proxy_socket: Option<PathBuf>,
    /// Host path of SAM's sound relay for this app, if one is running: a
    /// PulseAudio socket that plays and records but cannot load modules
    /// into the sound server (audit S-F1).
    pub sound_socket: Option<PathBuf>,
    /// Host path of a Wayland socket with a security context for this app
    /// (privileged protocols hidden); `None` = the compositor's own socket.
    pub wayland_socket: Option<PathBuf>,
    pub helper: Option<SandboxHelper>,
    /// The app's standard streams are a terminal of SAM's own (`sam_runner::pty`),
    /// never the user's: the sandbox keeps the session, so resizing and
    /// Ctrl+C reach the app. Otherwise it gets a new session, cut off from
    /// any terminal (Bubblewrap's protection against typed-in commands).
    pub own_terminal: bool,
    /// Diagnostic mode: wrap the entry point with this tracer command.
    pub tracer: Option<Vec<String>>,
    /// Extra bind mounts requested by the runner: (host, sandbox, writable).
    pub extra_binds: Vec<(PathBuf, PathBuf, bool)>,
    /// Per-app folder holding `upper/` and `work/` for the writable app
    /// folder overlay (`advanced.writable_appdir`).
    pub appdir_overlay: Option<PathBuf>,
    /// Where this SAM keeps its own folders (config, data, extraction:
    /// `Paths::sam_dirs`): hidden whenever a granted folder would make them
    /// visible, wherever they lead, so an app cannot change its own
    /// permissions or another app's files. The sandbox adds the folders
    /// named like them that count as SAM's in this start
    /// (`places::sams_folders`).
    pub sam_dirs: Vec<PathBuf>,
    /// SAM's own programs outside the sandbox (`util::own_programs`): its
    /// AppImage file and `sam-jail-run`, which every menu entry runs.
    /// Never writable inside, and the folders above them cannot be renamed
    /// away, so an app cannot put its own program in their place.
    pub sam_programs: Vec<PathBuf>,
    /// The folder of the running program, where SAM's programs lie beside
    /// each other (`util::own_programs` looks there). A start that shows it
    /// writable has every name of `util::own_program_names` missing there
    /// made first, as an empty file that cannot run, and locked like SAM's
    /// programs: an app could otherwise put a program of its own under that
    /// name, which SAM would run outside the sandbox. `None`: no such
    /// folder (tests).
    pub sam_program_folder: Option<PathBuf>,
    /// Room service's socket for this start (shown at /run/sam/rooms).
    pub room_socket: Option<PathBuf>,
    /// No other start of this app runs or is being prepared: the launcher
    /// looks at the app's other start folders right before it decides the
    /// start's plan. Only then may a start change what the app's own home
    /// holds at the top for "your files" (an empty leftover of the wrong
    /// kind, a link of SAM's with another target before, its leftovers
    /// after the run): in a start running beside it, such a name may be a
    /// mount point, and removing it there takes the mount away. `false`
    /// changes nothing.
    pub only_start: bool,
    /// Where each extra folder led when the person granted it, by the
    /// folder as written, from the app's record
    /// ([`crate::model::AppEntry::folder_places`]): the start's plan
    /// compares the place it binds with it (decision 7 of 2026-11-23).
    /// Every context of an app's start fills it; one left empty compares
    /// each folder with where it is written.
    pub folder_places: std::collections::BTreeMap<String, String>,
}

impl LaunchContext {
    pub fn appdir_in_sandbox(&self) -> String {
        self.sandbox_appdir.to_string_lossy().into_owned()
    }
    pub fn entry_in_sandbox(&self) -> String {
        format!("{}/{}", self.appdir_in_sandbox(), self.entry)
    }
    /// app_env with the `@APPDIR@` placeholder substituted.
    pub fn resolved_app_env(&self, appdir: &str) -> Vec<(String, String)> {
        self.app_env
            .iter()
            .map(|(k, v)| (k.clone(), v.replace("@APPDIR@", appdir)))
            .collect()
    }
}

/// Names SAM itself uses in `/run/sam` inside the sandbox: `home` is the
/// app's own home with the whole home's reading kind ([`OWN_HOME_INSIDE`]).
const RUN_SAM_OWN: &[&str] = &[
    "bin",
    "sam-jail-run",
    "sandbox.json",
    "app",
    "rooms",
    "home",
];

/// Where the app's own home lies inside the sandbox with the whole home's
/// reading kind (the whole home shown read-only): the folder SAM keeps for
/// the app (`homes/<app>`), or an empty folder of the sandbox's own where
/// that home is not kept between starts, bound writable beside SAM's other
/// places in `/run/sam`. `HOME` and the passwd entry name it. Outside
/// `/home`, so no person's home can lie there, and not a place of
/// Flatpak's.
pub const OWN_HOME_INSIDE: &str = "/run/sam/home";

/// Where the AppImage file `name` is shown inside the sandbox (`$APPIMAGE`):
/// `/run/sam/<name>`, or `/run/sam/app/<name>` for a name SAM uses there
/// itself (an AppImage called `bin` covered SAM's tools and never started;
/// audit S-F17).
pub fn appimage_inside(name: &std::ffi::OsStr) -> PathBuf {
    let base = PathBuf::from("/run/sam");
    if RUN_SAM_OWN.iter().any(|n| std::ffi::OsStr::new(n) == name) {
        base.join("app").join(name)
    } else {
        base.join(name)
    }
}

/// The AppImage file a start shows the app at `$APPIMAGE`: the very file
/// the launcher opened at the AppImage's place, following the links on
/// its way as Bubblewrap did before, and found to be the AppImage SAM
/// unpacked by its fingerprint, read through this handle. The build binds
/// it at its real place and notes this very file for SAM's helper, without
/// walking its path again: a file put there after the check ends the start.
#[derive(Debug, Clone)]
pub struct AppImageFile {
    /// Where the app finds it ([`appimage_inside`] of the name the person
    /// knows it by).
    pub inside: PathBuf,
    /// Its real place, with no link on the way, as the handle names it:
    /// what Bubblewrap mounts.
    pub file: PathBuf,
    /// The file the launcher opened and checked, until the start's own
    /// build has taken its copy ([`AppImageFile::release`]); that copy is
    /// held no longer than the other places SAM checks.
    pub handle: Option<Arc<OwnedFd>>,
}

impl AppImageFile {
    /// The file `opened`, which SAM opened for the AppImage named `name`
    /// (the file name the person knows it by).
    pub fn new(name: &std::ffi::OsStr, opened: OwnedFd) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let link = std::path::Path::new("/proc/self/fd").join(opened.as_raw_fd().to_string());
        let file = std::fs::read_link(link)?;
        Ok(Self {
            inside: appimage_inside(name),
            file,
            handle: Some(Arc::new(opened)),
        })
    }

    /// Gives the launcher's handle back once the start's command is built:
    /// the place check does not keep the AppImage file open while the app
    /// runs (Room service keeps its own handle only on the file system of
    /// the root or of the home), so a drive that may be unmounted is free.
    pub fn release(&mut self) {
        self.handle = None;
    }

    /// The regular file at `path`, opened as a start opens it, following
    /// the links on its way, unchecked: for tests of the build.
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        Self::new(name, crate::util::open_regular_only(path)?.into())
    }
}

/// Every option of Bubblewrap 0.11 to 0.13 with the number of values that
/// follow it, as its `--help` lists them. The one list for reading SAM's
/// own command as Bubblewrap reads it ([`bwrap_places`]) and for showing
/// an option with its values on one line; Room service's own table is kept
/// to the same numbers by a test in `room_rules`.
pub const BWRAP_OPTIONS: &[(&str, usize)] = &[
    ("--unshare-all", 0),
    ("--unshare-user", 0),
    ("--unshare-user-try", 0),
    ("--unshare-ipc", 0),
    ("--unshare-pid", 0),
    ("--unshare-net", 0),
    ("--unshare-uts", 0),
    ("--unshare-cgroup", 0),
    ("--unshare-cgroup-try", 0),
    ("--share-net", 0),
    ("--disable-userns", 0),
    ("--assert-userns-disabled", 0),
    ("--clearenv", 0),
    ("--new-session", 0),
    ("--die-with-parent", 0),
    ("--as-pid-1", 0),
    ("--level-prefix", 0),
    ("--not-a-security-boundary", 0),
    ("--help", 0),
    ("--version", 0),
    ("--args", 1),
    ("--argv0", 1),
    ("--userns", 1),
    ("--userns2", 1),
    ("--pidns", 1),
    ("--uid", 1),
    ("--gid", 1),
    ("--hostname", 1),
    ("--chdir", 1),
    ("--unsetenv", 1),
    ("--lock-file", 1),
    ("--sync-fd", 1),
    ("--remount-ro", 1),
    ("--overlay-src", 1),
    ("--tmp-overlay", 1),
    ("--ro-overlay", 1),
    ("--exec-label", 1),
    ("--file-label", 1),
    ("--proc", 1),
    ("--dev", 1),
    ("--tmpfs", 1),
    ("--mqueue", 1),
    ("--dir", 1),
    ("--perms", 1),
    ("--size", 1),
    ("--seccomp", 1),
    ("--add-seccomp-fd", 1),
    ("--block-fd", 1),
    ("--userns-block-fd", 1),
    ("--info-fd", 1),
    ("--json-status-fd", 1),
    ("--cap-add", 1),
    ("--cap-drop", 1),
    ("--bind", 2),
    ("--bind-try", 2),
    ("--dev-bind", 2),
    ("--dev-bind-try", 2),
    ("--ro-bind", 2),
    ("--ro-bind-try", 2),
    ("--bind-fd", 2),
    ("--ro-bind-fd", 2),
    ("--file", 2),
    ("--bind-data", 2),
    ("--ro-bind-data", 2),
    ("--symlink", 2),
    ("--setenv", 2),
    ("--chmod", 2),
    ("--overlay", 3),
];

/// How many values follow `option` ([`BWRAP_OPTIONS`]); `None` for an
/// option SAM does not know.
pub fn bwrap_values(option: &str) -> Option<usize> {
    BWRAP_OPTIONS
        .iter()
        .find(|(name, _)| *name == option)
        .map(|(_, n)| *n)
}

/// [`bwrap_values`] for showing a command: an unknown option counts as one
/// without values.
pub fn bwrap_arity(option: &str) -> usize {
    bwrap_values(option).unwrap_or(0)
}

/// A place a Bubblewrap option makes or changes while Bubblewrap sets up
/// the sandbox ([`bwrap_places`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapPlace {
    /// The option, such as `--dir`.
    pub option: String,
    /// Where, inside the sandbox, as written.
    pub at: String,
    /// For `--symlink`: where the link it makes leads.
    pub link_to: Option<String>,
    /// The last mount made before it at its place or at a folder above
    /// it: what the place lies in while Bubblewrap makes it.
    pub under: Option<BwrapMount>,
    /// For a bind by path: the computer's folder or file it shows, as
    /// written ([`BwrapMount::source`]).
    pub source: Option<String>,
}

/// A mount Bubblewrap makes ([`BwrapPlace::under`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapMount {
    pub option: String,
    /// Where, inside the sandbox, as written.
    pub at: String,
    /// The computer's folder or file it shows, as written: for a bind by
    /// path, and for an overlay its upper layer, which takes what is made
    /// in it. `None` for a mount of anything else (a new file system, a
    /// descriptor, data).
    pub source: Option<String>,
    /// Where its option stands among the arguments read, so that a reader
    /// who passed a descriptor knows which mount shows it.
    pub index: usize,
}

/// Why Bubblewrap's arguments cannot be read as Bubblewrap reads them
/// ([`bwrap_places`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BwrapReadError {
    /// `--args`: Bubblewrap reads more arguments from a descriptor, which
    /// no reader of the arguments sees.
    FromDescriptor(String),
    /// An option SAM does not know: how many values follow is unknown.
    Unknown(String),
    /// The arguments end before this option's values.
    Unfinished(String),
}

/// Every place Bubblewrap makes or changes as it reads `args` (up to `--`
/// or the program), in its order: binds of every kind, `--dir`, `--tmpfs`,
/// `--file`, `--bind-data`, `--ro-bind-data`, `--symlink`, `--chmod`,
/// `--remount-ro`, overlays, `--proc`, `--dev` and `--mqueue`, each with
/// the last mount made before it at its place or above it. Every option
/// with its values as Bubblewrap reads them, and no policy: nothing a
/// start may use is refused, only what no reader can read. Room service's
/// reader (`FloorPlan`) keeps a policy of its own.
pub fn bwrap_places(args: &[String]) -> Result<Vec<BwrapPlace>, BwrapReadError> {
    read_bwrap(args).map(|(places, _)| places)
}

/// Every mount Bubblewrap makes as it reads `args` (up to `--` or the
/// program), in its order, each with what it shows: the mounts
/// [`bwrap_places`] reads, with the same rules.
pub fn bwrap_mounts(args: &[String]) -> Result<Vec<BwrapMount>, BwrapReadError> {
    read_bwrap(args).map(|(_, mounts)| mounts)
}

/// The places and the mounts of [`bwrap_places`] and [`bwrap_mounts`],
/// read once.
fn read_bwrap(args: &[String]) -> Result<(Vec<BwrapPlace>, Vec<BwrapMount>), BwrapReadError> {
    let mut places = Vec::new();
    let mut mounts: Vec<BwrapMount> = Vec::new();
    let mut i = 0;
    while let Some(option) = args.get(i) {
        // Bubblewrap's own end of its options: `--`, or the program.
        if option == "--" || !option.starts_with('-') {
            break;
        }
        if option == "--args" {
            return Err(BwrapReadError::FromDescriptor(option.clone()));
        }
        let n = bwrap_values(option).ok_or_else(|| BwrapReadError::Unknown(option.clone()))?;
        let values = args
            .get(i + 1..i + 1 + n)
            .ok_or_else(|| BwrapReadError::Unfinished(option.clone()))?;
        let index = i;
        i += 1 + n;
        let Some((at, makes)) = place_of(option, values) else {
            continue;
        };
        let under = mounts
            .iter()
            .rev()
            .find(|m| at_or_below(&at, &m.at))
            .cloned();
        places.push(BwrapPlace {
            option: option.clone(),
            at: at.clone(),
            link_to: match &makes {
                Makes::Link(target) => Some(target.clone()),
                _ => None,
            },
            under,
            source: match &makes {
                Makes::Mount(source) => source.clone(),
                _ => None,
            },
        });
        if let Makes::Mount(source) = makes {
            mounts.push(BwrapMount {
                option: option.clone(),
                at,
                source,
                index,
            });
        }
    }
    Ok((places, mounts))
}

/// What an option makes at its place ([`place_of`]).
enum Makes {
    /// A folder or file, or it changes what is there (`--chmod`,
    /// `--remount-ro`).
    Place,
    /// A link that leads here.
    Link(String),
    /// A mount of this computer's place (`None`: of anything else).
    Mount(Option<String>),
}

/// Where the option `option` with `values` makes something, and what;
/// `None` for an option that makes no place.
fn place_of(option: &str, values: &[String]) -> Option<(String, Makes)> {
    let v = |k: usize| values.get(k).cloned();
    Some(match option {
        "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try" | "--dev-bind"
        | "--dev-bind-try" => (v(1)?, Makes::Mount(v(0))),
        "--bind-fd" | "--ro-bind-fd" | "--bind-data" | "--ro-bind-data" => {
            (v(1)?, Makes::Mount(None))
        }
        "--overlay" => (v(2)?, Makes::Mount(v(0))),
        "--tmpfs" | "--proc" | "--dev" | "--mqueue" | "--tmp-overlay" | "--ro-overlay" => {
            (v(0)?, Makes::Mount(None))
        }
        "--symlink" => (v(1)?, Makes::Link(v(0)?)),
        "--file" | "--chmod" => (v(1)?, Makes::Place),
        "--dir" | "--remount-ro" => (v(0)?, Makes::Place),
        _ => return None,
    })
}

/// The names of the path `p`, as Bubblewrap takes it inside the sandbox
/// (relative to its root, `//` as `/`), `.` and `..` kept.
pub fn path_parts(p: &str) -> Vec<&str> {
    p.split('/').filter(|s| !s.is_empty()).collect()
}

/// Whether the path `p` is `above` or lies below it, name by name.
fn at_or_below(p: &str, above: &str) -> bool {
    path_parts(p).starts_with(&path_parts(above))
}

/// A place Bubblewrap makes or changes inside one of the trees the app can
/// write ([`places_in_trees`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreePlace {
    /// Which of the trees given.
    pub tree: usize,
    /// Its names below the tree's top.
    pub parts: Vec<String>,
    /// For `--symlink`: where the link it makes leads.
    pub link_to: Option<String>,
    /// Where, inside the sandbox, as written.
    pub at: String,
    /// The option that makes it, such as `--dir`.
    pub option: String,
}

/// Why the places in the trees the app can write cannot be told
/// ([`places_in_trees`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeReadError {
    /// The arguments cannot be read as Bubblewrap reads them.
    Unreadable(BwrapReadError),
    /// A place, or the computer's place a mount above it shows, has a part
    /// `.` or `..`: which folder it names then depends on links, so SAM
    /// does not tell.
    DotParts(String),
}

/// The places Bubblewrap makes or changes as it reads `args` that lie in
/// one of the trees at `tops` (folders on the computer the app can write):
/// those whose last mount at or above them (see [`bwrap_places`]) shows the
/// tree's top or a folder in it, by its path as written. A place below a
/// mount of anything else (a computer's folder bound at its own path, a
/// new file system) is not in a tree. A `-try` bind counts whether its
/// source is there or not. Any place with a part `.` or `..` stops the
/// reading, wherever it lies: what lies below a mount is told by name.
pub fn places_in_trees(args: &[String], tops: &[PathBuf]) -> Result<Vec<TreePlace>, TreeReadError> {
    let tops: Vec<Option<Vec<&str>>> = tops.iter().map(|t| t.to_str().map(path_parts)).collect();
    let dots = |parts: &[&str]| parts.iter().any(|p| *p == "." || *p == "..");
    let mut out = Vec::new();
    for place in bwrap_places(args).map_err(TreeReadError::Unreadable)? {
        let at = path_parts(&place.at);
        if dots(&at) {
            return Err(TreeReadError::DotParts(place.at.clone()));
        }
        let Some(under) = &place.under else {
            continue;
        };
        let Some(source) = &under.source else {
            continue;
        };
        let source_parts = path_parts(source);
        let Some((tree, top)) = tops.iter().enumerate().find_map(|(i, t)| match t {
            Some(t) if source_parts.starts_with(t.as_slice()) => Some((i, t)),
            _ => None,
        }) else {
            continue;
        };
        if dots(&source_parts) {
            return Err(TreeReadError::DotParts(source.clone()));
        }
        let parts: Vec<String> = source_parts[top.len()..]
            .iter()
            .chain(&at[path_parts(&under.at).len()..])
            .map(|s| s.to_string())
            .collect();
        if parts.is_empty() {
            continue;
        }
        out.push(TreePlace {
            tree,
            parts,
            link_to: place.link_to.clone(),
            at: place.at.clone(),
            option: place.option.clone(),
        });
    }
    Ok(out)
}

/// Why a start stops at a link in the home SAM keeps for `app` between
/// starts, at `link`, on the way to a place Bubblewrap makes or SAM checks
/// there: the app's own link, which every start meets until it is gone.
/// One text for SAM's look at the places Bubblewrap makes there and for the
/// folder holding a cover there, which never suggests removing anything.
pub fn link_in_own_home(app: &str, link: &std::path::Path) -> String {
    crate::i18n::trf(
        "SAM did not start {app}: {place}, inside a folder of this app, is a link, and SAM never lets the sandbox builder follow a link there. Look at it in your file manager: if you made it, put the folder itself in its place; if you did not, the app made it.",
        &[
            ("app", &crate::util::display_safe(app, 80)),
            ("place", &crate::util::tildify(link)),
        ],
    )
}

/// Why a start stops whose Bubblewrap arguments SAM cannot read as
/// Bubblewrap reads them, for `app`: one text for every such case. Every
/// word of the command is SAM's own, so the start stops rather than guess.
pub fn arguments_unreadable(app: &str, e: &TreeReadError) -> String {
    let detail = match e {
        TreeReadError::Unreadable(BwrapReadError::FromDescriptor(option)) => crate::i18n::trf(
            "{option} reads more arguments from a descriptor, which SAM cannot see",
            &[("option", option)],
        ),
        TreeReadError::Unreadable(BwrapReadError::Unknown(option)) => crate::i18n::trf(
            "{option} is an option SAM does not know",
            &[("option", option)],
        ),
        TreeReadError::Unreadable(BwrapReadError::Unfinished(option)) => {
            crate::i18n::trf("{option} lacks its values", &[("option", option)])
        }
        TreeReadError::DotParts(path) => {
            crate::i18n::trf("{path} has a part \".\" or \"..\"", &[("path", path)])
        }
    };
    crate::i18n::trf(
        "SAM did not start {app}: it could not read the arguments it builds the sandbox with ({detail}).",
        &[
            ("app", &crate::util::display_safe(app, 80)),
            ("detail", &detail),
        ],
    )
}

/// A fully built command line, ready to spawn.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SandboxCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// The app's own variables (its AppImage variables, the passed-through
    /// and the set ones) when SAM's helper starts the app: the helper sets
    /// them for the app alone, once Landlock and the syscall filter are in
    /// place. Never for the helper's own start, whose loader would act on
    /// `LD_PRELOAD`, `LD_LIBRARY_PATH` and the like before any of its layers
    /// (review SB-5). Empty without the helper: Bubblewrap sets them then.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_env: Vec<(String, String)>,
    /// Human readable notes (e.g. features that were downgraded).
    pub notes: Vec<String>,
    /// Files the sandbox builder generated.
    pub generated_files: Vec<PathBuf>,
    /// Device nodes shown by name that SAM takes out of the running
    /// sandbox once their name shows another device (game controllers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watched_devices: Vec<WatchedDevice>,
    /// The host places this start binds as SAM judged them (the home, the
    /// app's own home kept between starts, the user folders, the fonts and
    /// theme files, the extra folders, the files and folders opened with
    /// the app, the pins and locks, SAM's own binds and the extra
    /// sockets), each with what SAM found there, and the covers SAM puts
    /// over places to hide them (the empty folders over SAM's own folders
    /// and the key folders, `/dev/null` over the other credential stores
    /// and the theme files' private parts), each with the folder that holds
    /// it: SAM's helper checks every one inside the finished sandbox before
    /// the app runs, and the start ends when one is not what SAM chose. In
    /// the order Bubblewrap mounts them, one per place the app reaches it
    /// at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_places: Vec<CheckedPlace>,
    /// The launcher's open handles of the places in `checked_places`.
    #[serde(skip)]
    pub held: HeldPlaces,
}

/// A host place this start binds, and what SAM's helper must find at it
/// inside the finished sandbox (`sam_core::place_check::check`): the root
/// of the mount that shows the very file or folder SAM opened, reached
/// without any link; or a place SAM covers, and the cover SAM put there in
/// the folder SAM judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedPlace {
    /// Where the app reaches it: the host place itself for a bind onto
    /// itself, otherwise where the sandbox shows it (the app's own home
    /// kept between starts at the home, SAM's own binds, an extra socket at
    /// the name it is listed by).
    pub at: PathBuf,
    #[serde(with = "ExpectDef")]
    pub expect: Expect,
    /// The filesystem it lay on when SAM opened it
    /// (`place_check::filesystem_type`): a message about a place that
    /// changed names both filesystems where they differ.
    #[serde(default)]
    pub filesystem: u64,
    /// A folder (otherwise a file), for the message.
    #[serde(default)]
    pub folder: bool,
}

/// [`Expect`] as it is written in the files SAM hands its helper:
/// `place_check.rs` stays free of anything but the standard library (SAM's
/// room helper is built from it alone).
#[derive(Serialize, Deserialize)]
#[serde(remote = "Expect")]
enum ExpectDef {
    MountOf {
        dev: u64,
        ino: u64,
    },
    CoveredIn {
        parent: Option<(u64, u64)>,
        #[serde(with = "CoverDef")]
        cover: Cover,
    },
}

/// [`Cover`] as it is written in the files SAM hands its helper.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Cover")]
enum CoverDef {
    Tmpfs,
    DevNull,
}

/// The launcher's open handles (`O_PATH`, closed on exec) of the places a
/// start checks, held from SAM's look at least until SAM's helper has
/// checked them inside the sandbox. While
/// one is open the kernel keeps its file or folder in memory, so a
/// filesystem that makes up inode numbers as it goes (FUSE without
/// `use_ino`, FAT, overlays across filesystems) keeps the number SAM
/// recorded, and the check inside compares like with like. Never written
/// anywhere and never handed to a program: the handles stay in the
/// launcher. Copies of a command share them.
#[derive(Clone, Default)]
pub struct HeldPlaces(Arc<Vec<OwnedFd>>);

impl HeldPlaces {
    pub fn new(handles: Vec<OwnedFd>) -> Self {
        HeldPlaces(Arc::new(handles))
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The handles' numbers in this process.
    pub fn numbers(&self) -> Vec<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.0.iter().map(AsRawFd::as_raw_fd).collect()
    }
    /// The handle at `i`, in the order they were given, while it is held.
    pub fn get(&self, i: usize) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        self.0.get(i).map(AsFd::as_fd)
    }
}

impl std::fmt::Debug for HeldPlaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeldPlaces({} handles)", self.0.len())
    }
}

/// A device node the app was given by name, and what it was when SAM chose
/// it (device and inode of the node, which a node made for another device
/// at the same name does not share). A bound node stays a node for its
/// device number: once the device is unplugged, opening it reaches the
/// next device that gets the number, possibly a keyboard, with the old
/// node's access rights (review R56).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedDevice {
    /// The node's name, the same outside and inside the sandbox.
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    /// The device number the node opens.
    pub rdev: u64,
}

impl SandboxCommand {
    pub fn display(&self) -> String {
        let mut parts = vec![self.program.to_string_lossy().into_owned()];
        parts.extend(self.args.iter().cloned());
        shell_join(parts)
    }

    /// [`display`](Self::display) with the values of these environment
    /// variables hidden: the ones a person gave the app (often API keys or
    /// tokens) must not end up in logs, which bug reports quote.
    pub fn display_hiding(&self, keys: &[&str]) -> String {
        let mut parts = vec![self.program.to_string_lossy().into_owned()];
        let mut args = self.args.iter();
        while let Some(a) = args.next() {
            parts.push(a.clone());
            if a == "--setenv" {
                if let (Some(k), Some(v)) = (args.next(), args.next()) {
                    parts.push(k.clone());
                    parts.push(if keys.contains(&k.as_str()) {
                        "<hidden>".into()
                    } else {
                        v.clone()
                    });
                }
            }
        }
        shell_join(parts)
    }
}

/// Fixed, host-independent launch context for unit tests.
///
/// Its user belongs to no real machine: the name `sam-sample`, uid 65530 and
/// gid 65531 (a range systemd's list of user numbers leaves unused), and a
/// home, runtime folder, sockets and X display that do not exist. So a test
/// that hands it to code reading or writing the disk can never meet the real
/// places of the person who runs the tests, as it did while the sample was
/// uid 1000, the first user on most computers. The test
/// `sample_context_is_no_real_user` keeps it so on every machine that runs
/// the tests.
///
/// Kept on purpose, because they are the machine's, the same everywhere, and
/// tests compare them with SAM's fixed places: the system bus, the GPU nodes,
/// the tool paths and the app folders inside the sandbox.
pub fn sample_context() -> LaunchContext {
    use crate::host::{Sockets, Tool, Tools};
    use std::collections::BTreeMap;
    let mut xdg = BTreeMap::new();
    for (k, v) in [
        ("documents", "Documents"),
        ("downloads", "Downloads"),
        ("music", "Music"),
        ("pictures", "Pictures"),
        ("videos", "Videos"),
        ("desktop", "Desktop"),
    ] {
        xdg.insert(
            k.to_string(),
            PathBuf::from(format!("/home/sam-sample/{v}")),
        );
    }
    let host = HostInfo {
        uid: 65530,
        // Not the same number as the user's, so a mix-up shows.
        gid: 65531,
        user: "sam-sample".into(),
        home: "/home/sam-sample".into(),
        runtime_dir: Some("/run/user/65530".into()),
        session_type: "wayland".into(),
        desktop: "KDE".into(),
        arch: "x86_64".into(),
        sockets: Sockets {
            wayland: Some("/run/user/65530/wayland-0".into()),
            wayland_display: "wayland-0".into(),
            x11: Some("/tmp/.X11-unix/X71".into()),
            x11_display: Some(":71".into()),
            xauthority: Some("/run/user/65530/xauth_abc".into()),
            pipewire: Some("/run/user/65530/pipewire-0".into()),
            pulse: Some("/run/user/65530/pulse/native".into()),
            dbus_session_address: Some("unix:path=/run/user/65530/bus".into()),
            dbus_session: Some("/run/user/65530/bus".into()),
            dbus_system: Some("/run/dbus/system_bus_socket".into()),
            ssh_agent: None,
            cups: None,
        },
        tools: Tools {
            bwrap: Some(Tool {
                path: "/usr/bin/bwrap".into(),
                version: Some("bubblewrap 0.11.0".into()),
            }),
            xdg_dbus_proxy: Some(Tool {
                path: "/usr/bin/xdg-dbus-proxy".into(),
                version: None,
            }),
            ..Default::default()
        },
        // As the host lists them: the render nodes and NVIDIA's own nodes.
        gpu_devices: vec![
            "/dev/dri/card0".into(),
            "/dev/dri/renderD128".into(),
            "/dev/nvidia0".into(),
            "/dev/nvidiactl".into(),
        ],
        xdg_dirs: xdg,
        ..Default::default()
    };
    LaunchContext {
        app_id: "appimage-hello-1234".into(),
        app_name: "Hello".into(),
        appdir: "/data/extracted/appimage-hello-1234/AppDir".into(),
        sandbox_appdir: "/opt/app".into(),
        entry: "AppRun".into(),
        appimage: None,
        owd: "/home/sam-sample".into(),
        args: vec![],
        permissions: PermissionSet::strict_gui(),
        host,
        private_home: "/data/homes/appimage-hello-1234".into(),
        runtime_dir: "/run/user/65530/sam/appimage-hello-1234".into(),
        app_env: vec![("APPDIR".into(), "@APPDIR@".into())],
        dbus_proxy_socket: None,
        sound_socket: None,
        wayland_socket: None,
        helper: None,
        own_terminal: false,
        tracer: None,
        extra_binds: vec![],
        appdir_overlay: None,
        sam_dirs: vec![],
        sam_programs: vec![],
        sam_program_folder: None,
        room_socket: None,
        only_start: false,
        folder_places: Default::default(),
    }
}

/// The sample computer stays one that no real machine is: its user is not the
/// one who runs the tests, no user or group listed here has its numbers or
/// name, and none of its own places exists here, nor a folder above one.
#[cfg(test)]
mod sample_context_tests {
    use super::*;
    use std::path::Path;

    /// The user who runs the tests.
    struct Me {
        uid: u32,
        gid: u32,
        /// The names this user goes by: the one SAM itself would use
        /// (`$USER`, else the home folder's name) and the passwd name.
        names: Vec<String>,
    }

    /// What a machine answers about its places, users and groups.
    trait Machine {
        /// Whether something is at `p`. Anything but "not found" counts, so
        /// a place that cannot be checked counts as there.
        fn has_place(&self, p: &Path) -> bool;
        fn has_user_id(&self, uid: u32) -> bool;
        fn has_user_name(&self, name: &str) -> bool;
        fn has_group_id(&self, gid: u32) -> bool;
    }

    /// Top folders every machine has. The sample's places lie below them, so
    /// the search for a folder that is there stops at them.
    const SHARED_TOP_FOLDERS: [&str; 7] = [
        "/",
        "/run",
        "/run/user",
        "/home",
        "/tmp",
        "/tmp/.X11-unix",
        "/data",
    ];

    /// One way the sample meets the machine: the field, and what it matches.
    #[derive(Debug)]
    struct Finding {
        field: String,
        what: String,
    }

    /// The sample's own places, each with the field it comes from. The
    /// system bus, the GPU nodes, the tool paths and `/opt/app` are left out
    /// on purpose: they are the machine's, the same on every machine.
    fn places(ctx: &LaunchContext) -> Vec<(String, PathBuf)> {
        let h = &ctx.host;
        let s = &h.sockets;
        let mut v = vec![
            ("host.home".to_string(), h.home.clone()),
            ("ctx.owd".to_string(), ctx.owd.clone()),
            ("ctx.runtime_dir".to_string(), ctx.runtime_dir.clone()),
            ("ctx.appdir".to_string(), ctx.appdir.clone()),
            ("ctx.private_home".to_string(), ctx.private_home.clone()),
        ];
        v.extend(
            h.runtime_dir
                .iter()
                .map(|p| ("host.runtime_dir".to_string(), p.clone())),
        );
        v.extend(
            h.xdg_dirs
                .iter()
                .map(|(k, p)| (format!("host.xdg_dirs.{k}"), p.clone())),
        );
        for (name, p) in [
            ("wayland", &s.wayland),
            ("x11", &s.x11),
            ("xauthority", &s.xauthority),
            ("pipewire", &s.pipewire),
            ("pulse", &s.pulse),
            ("dbus_session", &s.dbus_session),
        ] {
            v.extend(
                p.iter()
                    .map(|p| (format!("host.sockets.{name}"), p.clone())),
            );
        }
        v.extend(
            s.dbus_session_address
                .as_deref()
                .and_then(crate::host::dbus_unix_path)
                .map(|p| ("host.sockets.dbus_session_address".to_string(), p)),
        );
        v
    }

    /// The first of `p` and the folders above it that is there, below the
    /// shared top folders.
    fn first_there(p: &Path, machine: &dyn Machine) -> Option<PathBuf> {
        p.ancestors()
            .take_while(|a| {
                !a.as_os_str().is_empty() && !SHARED_TOP_FOLDERS.iter().any(|t| Path::new(t) == *a)
            })
            .find(|a| machine.has_place(a))
            .map(Path::to_path_buf)
    }

    /// Every way the sample's user and places meet this machine and the user
    /// who runs the tests.
    fn real_places_in_sample(ctx: &LaunchContext, me: &Me, machine: &dyn Machine) -> Vec<Finding> {
        let h = &ctx.host;
        let mut found = Vec::new();
        let mut add = |field: &str, what: String| {
            found.push(Finding {
                field: field.into(),
                what,
            })
        };
        if h.uid == me.uid {
            add(
                "host.uid",
                format!("{} is the number of the user who runs the tests", h.uid),
            );
        }
        if h.gid == me.gid {
            add(
                "host.gid",
                format!("{} is the group of the user who runs the tests", h.gid),
            );
        }
        if me.names.contains(&h.user) {
            add(
                "host.user",
                format!("{} is the name of the user who runs the tests", h.user),
            );
        }
        if machine.has_user_id(h.uid) {
            add(
                "host.uid",
                format!("a user with the number {} is listed here", h.uid),
            );
        }
        if machine.has_group_id(h.gid) {
            add(
                "host.gid",
                format!("a group with the number {} is listed here", h.gid),
            );
        }
        if machine.has_user_name(&h.user) {
            add(
                "host.user",
                format!("a user named {} is listed here", h.user),
            );
        }
        for (field, p) in places(ctx) {
            if let Some(at) = first_there(&p, machine) {
                add(
                    &field,
                    format!(
                        "{}: {} exists or cannot be checked",
                        p.display(),
                        at.display()
                    ),
                );
            }
        }
        found
    }

    /// This machine, read from its files only: `/etc/passwd` and
    /// `/etc/group`, never a name service, which may go online. A user known
    /// only to a name service still shows once logged in: by their runtime
    /// folder or home.
    struct ThisMachine {
        passwd: String,
        group: String,
    }

    impl ThisMachine {
        fn read() -> Self {
            let read = |p: &str| {
                std::fs::read_to_string(p).unwrap_or_else(|e| panic!("cannot read {p}: {e}"))
            };
            ThisMachine {
                passwd: read("/etc/passwd"),
                group: read("/etc/group"),
            }
        }

        /// The name and number (third field) of each entry of a passwd or
        /// group file.
        fn entries(text: &str) -> impl Iterator<Item = (&str, Option<u32>)> {
            text.lines().filter_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                Some((name, f.nth(1).and_then(|n| n.parse().ok())))
            })
        }
    }

    impl Machine for ThisMachine {
        fn has_place(&self, p: &Path) -> bool {
            !matches!(p.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        }
        fn has_user_id(&self, uid: u32) -> bool {
            Self::entries(&self.passwd).any(|(_, id)| id == Some(uid))
        }
        fn has_user_name(&self, name: &str) -> bool {
            Self::entries(&self.passwd).any(|(n, _)| n == name)
        }
        fn has_group_id(&self, gid: u32) -> bool {
            Self::entries(&self.group).any(|(_, id)| id == Some(gid))
        }
    }

    /// The user who runs the tests, on this machine.
    fn me(machine: &ThisMachine) -> Me {
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        // SAFETY: getgid has no preconditions and cannot fail.
        let gid = unsafe { libc::getgid() };
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        me_from(uid, gid, std::env::var("USER").ok(), &home, &machine.passwd)
    }

    /// The user with these numbers: the name SAM would use (`$USER`, else the
    /// home folder's name) and each passwd name of the number.
    fn me_from(uid: u32, gid: u32, env_user: Option<String>, home: &Path, passwd: &str) -> Me {
        let mut names = vec![crate::host::user_name(env_user, home)];
        names.extend(
            ThisMachine::entries(passwd)
                .filter(|(_, id)| *id == Some(uid))
                .map(|(n, _)| n.to_string()),
        );
        Me { uid, gid, names }
    }

    /// The sample, on the machine that runs the tests. A finding means a test
    /// handing the sample to code that reads or writes the disk could meet a
    /// real place here.
    #[test]
    fn sample_context_is_no_real_user() {
        let machine = ThisMachine::read();
        let found = real_places_in_sample(&sample_context(), &me(&machine), &machine);
        let lines: Vec<String> = found
            .iter()
            .map(|f| format!("  {}: {}", f.field, f.what))
            .collect();
        assert!(
            found.is_empty(),
            "sample_context() meets this machine; give it values no machine has \
             (when the tests run as root, a test may have made a sample place: \
             that test must move it to a temporary folder first):\n{}",
            lines.join("\n")
        );
    }

    /// A pretend machine: the places, users and groups it lists.
    struct Pretend {
        places: Vec<PathBuf>,
        user_ids: Vec<u32>,
        user_names: Vec<String>,
        group_ids: Vec<u32>,
    }

    impl Machine for Pretend {
        fn has_place(&self, p: &Path) -> bool {
            self.places.iter().any(|q| q == p)
        }
        fn has_user_id(&self, uid: u32) -> bool {
            self.user_ids.contains(&uid)
        }
        fn has_user_name(&self, name: &str) -> bool {
            self.user_names.iter().any(|n| n == name)
        }
        fn has_group_id(&self, gid: u32) -> bool {
            self.group_ids.contains(&gid)
        }
    }

    /// The sample as it was before it got a user of its own: `tester`, uid
    /// 1000, gid 1001, the first user's places and display `:0`.
    fn old_sample() -> LaunchContext {
        let mut ctx = sample_context();
        let h = &mut ctx.host;
        h.uid = 1000;
        h.gid = 1001;
        h.user = "tester".into();
        h.home = "/home/tester".into();
        h.runtime_dir = Some("/run/user/1000".into());
        for p in h.xdg_dirs.values_mut() {
            *p = Path::new("/home/tester").join(p.file_name().unwrap());
        }
        let s = &mut h.sockets;
        s.wayland = Some("/run/user/1000/wayland-0".into());
        s.x11 = Some("/tmp/.X11-unix/X0".into());
        s.x11_display = Some(":0".into());
        s.xauthority = Some("/run/user/1000/xauth_abc".into());
        s.pipewire = Some("/run/user/1000/pipewire-0".into());
        s.pulse = Some("/run/user/1000/pulse/native".into());
        s.dbus_session_address = Some("unix:path=/run/user/1000/bus".into());
        s.dbus_session = Some("/run/user/1000/bus".into());
        ctx.owd = "/home/tester".into();
        ctx.runtime_dir = "/run/user/1000/sam/appimage-hello-1234".into();
        ctx
    }

    /// The first user of a common computer, `tester` (uid 1000, gid 1001).
    fn first_user() -> Me {
        Me {
            uid: 1000,
            gid: 1001,
            names: vec!["tester".into()],
        }
    }

    /// A machine with the top folders every machine has and the given places,
    /// users and groups. The top folders are written out here, not taken
    /// from `SHARED_TOP_FOLDERS`, so a folder dropped from that list shows as
    /// a finding, and a per-user folder added to it as a field left
    /// unreported in `real_places_in_sample_checks_the_samples_own_places`.
    fn machine(places: &[&str], users: &[(u32, &str)], groups: &[u32]) -> Pretend {
        let tops = [
            "/",
            "/run",
            "/run/user",
            "/home",
            "/tmp",
            "/tmp/.X11-unix",
            "/data",
        ];
        Pretend {
            places: tops.iter().chain(places).map(PathBuf::from).collect(),
            user_ids: users.iter().map(|(id, _)| *id).collect(),
            user_names: users.iter().map(|(_, n)| n.to_string()).collect(),
            group_ids: groups.to_vec(),
        }
    }

    /// The first user's computer, with every per-user place the old sample
    /// names.
    fn first_users_computer() -> Pretend {
        machine(
            &[
                "/home/tester",
                "/home/tester/Desktop",
                "/home/tester/Documents",
                "/home/tester/Downloads",
                "/home/tester/Music",
                "/home/tester/Pictures",
                "/home/tester/Videos",
                "/run/user/1000",
                "/run/user/1000/sam/appimage-hello-1234",
                "/run/user/1000/wayland-0",
                "/run/user/1000/xauth_abc",
                "/run/user/1000/pipewire-0",
                "/run/user/1000/pulse/native",
                "/run/user/1000/bus",
                "/tmp/.X11-unix/X0",
            ],
            &[(1000, "tester")],
            &[1001],
        )
    }

    fn fields(found: &[Finding]) -> Vec<&str> {
        found.iter().map(|f| f.field.as_str()).collect()
    }

    /// Each field the guard checks has a case that must report it.
    #[test]
    fn real_places_in_sample_finds_each_field() {
        let mut m = first_users_computer();
        m.places
            .push("/data/extracted/appimage-hello-1234/AppDir".into());
        m.places.push("/data/homes/appimage-hello-1234".into());
        let found = real_places_in_sample(&old_sample(), &first_user(), &m);
        assert_eq!(
            fields(&found),
            [
                "host.uid",
                "host.gid",
                "host.user",
                "host.uid",
                "host.gid",
                "host.user",
                "host.home",
                "ctx.owd",
                "ctx.runtime_dir",
                "ctx.appdir",
                "ctx.private_home",
                "host.runtime_dir",
                "host.xdg_dirs.desktop",
                "host.xdg_dirs.documents",
                "host.xdg_dirs.downloads",
                "host.xdg_dirs.music",
                "host.xdg_dirs.pictures",
                "host.xdg_dirs.videos",
                "host.sockets.wayland",
                "host.sockets.x11",
                "host.sockets.xauthority",
                "host.sockets.pipewire",
                "host.sockets.pulse",
                "host.sockets.dbus_session",
                "host.sockets.dbus_session_address",
            ],
            "{found:#?}"
        );
    }

    /// A place not made yet counts once a folder above it is there: an
    /// existing runtime folder reports every sample place below it.
    #[test]
    fn real_places_in_sample_finds_places_below_a_real_folder() {
        let m = machine(&["/run/user/1000"], &[], &[]);
        let someone_else = Me {
            uid: 1500,
            gid: 1501,
            names: vec!["runner".into()],
        };
        let found = real_places_in_sample(&old_sample(), &someone_else, &m);
        assert_eq!(
            fields(&found),
            [
                "ctx.runtime_dir",
                "host.runtime_dir",
                "host.sockets.wayland",
                "host.sockets.xauthority",
                "host.sockets.pipewire",
                "host.sockets.pulse",
                "host.sockets.dbus_session",
                "host.sockets.dbus_session_address",
            ],
            "{found:#?}"
        );
        assert!(
            found[0]
                .what
                .contains("/run/user/1000/sam/appimage-hello-1234: /run/user/1000 "),
            "{found:#?}"
        );
    }

    /// The new sample's own places are all checked, and none of them is
    /// one of the shared top folders: a machine with its runtime folder,
    /// home and display reports each of them.
    #[test]
    fn real_places_in_sample_checks_the_samples_own_places() {
        let m = machine(
            &["/run/user/65530", "/home/sam-sample", "/tmp/.X11-unix/X71"],
            &[],
            &[],
        );
        let found = real_places_in_sample(&sample_context(), &first_user(), &m);
        assert_eq!(
            fields(&found),
            [
                "host.home",
                "ctx.owd",
                "ctx.runtime_dir",
                "host.runtime_dir",
                "host.xdg_dirs.desktop",
                "host.xdg_dirs.documents",
                "host.xdg_dirs.downloads",
                "host.xdg_dirs.music",
                "host.xdg_dirs.pictures",
                "host.xdg_dirs.videos",
                "host.sockets.wayland",
                "host.sockets.x11",
                "host.sockets.xauthority",
                "host.sockets.pipewire",
                "host.sockets.pulse",
                "host.sockets.dbus_session",
                "host.sockets.dbus_session_address",
            ],
            "{found:#?}"
        );
    }

    /// The sample meets neither the first user's computer nor its user.
    #[test]
    fn the_sample_meets_no_first_user() {
        for m in [
            first_users_computer(),
            machine(&["/run/user/1000"], &[], &[]),
        ] {
            let found = real_places_in_sample(&sample_context(), &first_user(), &m);
            assert!(found.is_empty(), "{found:#?}");
        }
    }

    /// The files are read as passwd and group files, and a place that cannot
    /// be checked counts as there.
    #[test]
    fn this_machine_reads_its_files_and_counts_unchecked_places() {
        let m = ThisMachine {
            passwd: "root:x:0:0::/root:/bin/sh\ntester:x:1000:1001::/home/tester:/bin/sh\n".into(),
            group: "root:x:0:\ntester:x:1001:\n".into(),
        };
        assert!(m.has_user_id(1000) && m.has_user_name("tester") && m.has_group_id(1001));
        assert!(!m.has_user_id(1001) && !m.has_user_name("x") && !m.has_group_id(1000));
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(m.has_place(&file));
        // Below a file: "not a directory", not "not found".
        assert!(m.has_place(&file.join("below")));
        // A link that leads nowhere is still there.
        let dangling = tmp.path().join("dangling");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &dangling).unwrap();
        assert!(m.has_place(&dangling));
        assert!(!m.has_place(&tmp.path().join("missing")));
    }

    /// The user who runs the tests goes by the name SAM would use and by
    /// each passwd name of their number.
    #[test]
    fn me_has_the_names_sam_and_the_passwd_file_give() {
        let passwd = "root:x:0:0::/root:/bin/sh\n\
                      tester:x:1000:1001::/home/tester:/bin/sh\n\
                      other:x:1001:1001::/home/other:/bin/sh\n";
        let me = me_from(
            1000,
            1001,
            Some("alice".into()),
            Path::new("/home/bob"),
            passwd,
        );
        assert_eq!((me.uid, me.gid), (1000, 1001));
        assert_eq!(me.names, ["alice", "tester"]);
        let me = me_from(1000, 1001, None, Path::new("/home/bob"), passwd);
        assert_eq!(me.names, ["bob", "tester"]);
        let me = me_from(4242, 4242, None, Path::new("/home/bob"), passwd);
        assert_eq!(me.names, ["bob"], "a number without an entry");
    }

    /// The running user's numbers are the ones Linux gives this process.
    #[test]
    fn me_has_this_process_numbers() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let first = |key: &str| -> u32 {
            let line = status.lines().find(|l| l.starts_with(key)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        let me = me(&ThisMachine {
            passwd: String::new(),
            group: String::new(),
        });
        assert_eq!((me.uid, me.gid), (first("Uid:"), first("Gid:")));
    }
}

#[cfg(test)]
mod display_tests {
    use super::*;

    /// Values of variables a person gave the app never reach the shown
    /// command; the names and SAM's own variables stay.
    #[test]
    fn given_environment_values_are_hidden_in_the_shown_command() {
        let c = SandboxCommand {
            program: "bwrap".into(),
            args: [
                "--setenv",
                "OPENAI_API_KEY",
                "sk-secret",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--",
                "app",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),

            exec_env: vec![],
            notes: vec![],
            generated_files: vec![],
            watched_devices: vec![],
            ..Default::default()
        };
        let shown = c.display_hiding(&["OPENAI_API_KEY"]);
        assert!(!shown.contains("sk-secret"), "{shown}");
        assert!(
            shown.contains("OPENAI_API_KEY")
                && shown.contains("<hidden>")
                && shown.contains("C.UTF-8"),
            "{shown}"
        );
        assert!(
            c.display().contains("sk-secret"),
            "display itself is unchanged"
        );
    }
}

#[cfg(test)]
mod appimage_place_tests {
    use super::appimage_inside;
    use std::ffi::OsStr;
    use std::path::Path;

    /// An AppImage file named like one of SAM's own files in the sandbox
    /// gets a folder of its own instead of covering SAM's (audit S-F17),
    /// also one called `home`, the name of the app's own home with the
    /// whole home's reading kind (`/run/sam/home`).
    #[test]
    fn an_appimage_never_covers_sams_own_files() {
        assert_eq!(
            appimage_inside(OsStr::new("Krita.AppImage")),
            Path::new("/run/sam/Krita.AppImage")
        );
        for own in [
            "bin",
            "sam-jail-run",
            "sandbox.json",
            "app",
            "rooms",
            "home",
        ] {
            assert_eq!(
                appimage_inside(OsStr::new(own)),
                Path::new("/run/sam/app").join(own)
            );
        }
    }
}

#[cfg(test)]
mod bwrap_reader_tests {
    use super::*;

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// The options that make or change a place, with the position of the
    /// place among their values, written down here by hand from
    /// Bubblewrap's manual.
    const MAKES_A_PLACE: &[(&str, usize)] = &[
        ("--bind", 1),
        ("--bind-try", 1),
        ("--dev-bind", 1),
        ("--dev-bind-try", 1),
        ("--ro-bind", 1),
        ("--ro-bind-try", 1),
        ("--bind-fd", 1),
        ("--ro-bind-fd", 1),
        ("--file", 1),
        ("--bind-data", 1),
        ("--ro-bind-data", 1),
        ("--symlink", 1),
        ("--chmod", 1),
        ("--dir", 0),
        ("--remount-ro", 0),
        ("--tmpfs", 0),
        ("--proc", 0),
        ("--dev", 0),
        ("--mqueue", 0),
        ("--tmp-overlay", 0),
        ("--ro-overlay", 0),
        ("--overlay", 2),
    ];

    /// The reader takes every option a start may use, with its values as
    /// Bubblewrap reads them, and refuses
    /// none of them (`--file`, `--bind-data`, `--bind-fd`, `--tmp-overlay`
    /// too, which Room service's reader refuses by its own policy): each
    /// option that makes or changes a place gives that place, in order.
    /// Only what no reader can read fails, each with its own reason:
    /// `--args` (more arguments from a descriptor), an unknown option, an
    /// option missing its values. A reading failure stops the start with
    /// its own text, which names the reason.
    #[test]
    fn the_reader_takes_every_option_a_start_may_use() {
        let mut args = Vec::new();
        let mut want = Vec::new();
        for (option, n) in BWRAP_OPTIONS {
            if *option == "--args" {
                continue;
            }
            args.push(option.to_string());
            for k in 0..*n {
                args.push(format!("/{}/v{k}", &option[2..]));
            }
            if let Some((_, k)) = MAKES_A_PLACE.iter().find(|(o, _)| o == option) {
                want.push((option.to_string(), format!("/{}/v{k}", &option[2..])));
            }
        }
        assert_eq!(want.len(), MAKES_A_PLACE.len(), "each is a known option");
        args.extend(s(&["--", "/opt/app/AppRun", "--dir", "/x"]));
        let got: Vec<(String, String)> = bwrap_places(&args)
            .unwrap()
            .into_iter()
            .map(|p| (p.option, p.at))
            .collect();
        assert_eq!(got, want, "the program's own arguments are not read");
        let some = s(&[
            "--file",
            "3",
            "/home/u/f",
            "--bind-data",
            "4",
            "/home/u/d",
            "--bind-fd",
            "5",
            "/home/u/fd",
            "--overlay-src",
            "/a",
            "--tmp-overlay",
            "/home/u/t",
            "--symlink",
            "/data/Docs",
            "/home/u/Documents",
        ]);
        let places = bwrap_places(&some).unwrap();
        let at: Vec<&str> = places.iter().map(|p| p.at.as_str()).collect();
        assert_eq!(
            at,
            [
                "/home/u/f",
                "/home/u/d",
                "/home/u/fd",
                "/home/u/t",
                "/home/u/Documents"
            ]
        );
        assert_eq!(places[4].link_to.as_deref(), Some("/data/Docs"));
        // A word where an option belongs is the program: reading ends.
        assert_eq!(bwrap_places(&s(&["app", "--dir", "/x"])).unwrap(), vec![]);
        for (raw, why, named) in [
            (
                s(&["--dir", "/x", "--args", "3"]),
                BwrapReadError::FromDescriptor("--args".into()),
                "--args reads more arguments from a descriptor",
            ),
            (
                s(&["--nope", "/x"]),
                BwrapReadError::Unknown("--nope".into()),
                "--nope is an option SAM does not know",
            ),
            (
                s(&["-d", "/x"]),
                BwrapReadError::Unknown("-d".into()),
                "-d is an option SAM does not know",
            ),
            (
                s(&["--bind", "/a"]),
                BwrapReadError::Unfinished("--bind".into()),
                "--bind lacks its values",
            ),
        ] {
            assert_eq!(bwrap_places(&raw), Err(why.clone()), "{raw:?}");
            assert_eq!(
                places_in_trees(&raw, &[]),
                Err(TreeReadError::Unreadable(why.clone()))
            );
            let text = arguments_unreadable("Krita", &TreeReadError::Unreadable(why));
            assert!(
                text.starts_with("SAM did not start Krita: it could not read the arguments")
                    && text.contains(named),
                "{text}"
            );
        }
    }

    /// A place below a computer's folder that a mount shows in the home
    /// (a user folder, the fonts) lies in that folder, not in the private
    /// home: it is not judged, while the mount's own place in the private
    /// home is. A later mount at a place covers what earlier mounts showed
    /// there, and a place that is a mount's own root is not walked.
    #[test]
    fn a_place_in_a_host_folder_bound_into_the_home_is_not_judged() {
        let args = s(&[
            "--tmpfs",
            "/home",
            "--bind",
            "/data/homes/app",
            "/home/u",
            "--bind-try",
            "/home/u/Documents",
            "/home/u/Documents",
            "--dir",
            "/home/u/Documents/new",
            "--ro-bind",
            "/data/fonts",
            "/home/u/.fonts",
            "--remount-ro",
            "/home/u/.fonts",
            "--dir",
            "/home/u//.config/x",
            "--tmpfs",
            "/home/u/.cache",
            "--dir",
            "/home/u/.cache/y",
            "--dir",
            "/home/v",
        ]);
        let tops = [PathBuf::from("/data/homes/app")];
        let got: Vec<(usize, Vec<String>)> = places_in_trees(&args, &tops)
            .unwrap()
            .into_iter()
            .map(|p| (p.tree, p.parts))
            .collect();
        let want: Vec<(usize, Vec<String>)> = [
            vec!["Documents"],
            vec![".fonts"],
            vec![".config", "x"],
            vec![".cache"],
        ]
        .into_iter()
        .map(|p| (0, p.into_iter().map(String::from).collect()))
        .collect();
        assert_eq!(got, want);
        // Each place's mount, as read.
        let places = bwrap_places(&args).unwrap();
        let new = places
            .iter()
            .find(|p| p.at == "/home/u/Documents/new")
            .unwrap();
        assert_eq!(
            new.under.as_ref().and_then(|m| m.source.as_deref()),
            Some("/home/u/Documents")
        );
        let home = places.iter().find(|p| p.at == "/home/u").unwrap();
        assert_eq!(
            home.under.as_ref().map(|m| (m.option.as_str(), m.index)),
            Some(("--tmpfs", 0))
        );
        // A later mount covers an earlier one at or below its place, however
        // deep that one lies: a place below both lies in the later one, here
        // the private home, and is walked from its top.
        let later = s(&[
            "--bind",
            "/h/x",
            "/home/u/a",
            "--bind",
            "/data/homes/app",
            "/home/u",
            "--dir",
            "/home/u/a/b",
        ]);
        let got: Vec<(usize, Vec<String>)> = places_in_trees(&later, &tops)
            .unwrap()
            .into_iter()
            .map(|p| (p.tree, p.parts))
            .collect();
        assert_eq!(got, [(0, vec!["a".to_string(), "b".to_string()])]);
        let b = bwrap_places(&later).unwrap().pop().unwrap();
        assert_eq!(
            b.under.map(|m| (m.at, m.index)),
            Some(("/home/u".into(), 3))
        );
    }
}

#[cfg(test)]
mod checked_place_tests {
    use super::*;

    /// The places a start checks reach SAM's helper through the file SAM
    /// writes for it, exactly; a file from an older SAM without them reads
    /// as a start with none, and an older record of a place without its
    /// filesystem and kind reads too. The launcher's handles are never
    /// written: a command read back holds none.
    #[test]
    fn checked_places_travel_to_the_helper_and_handles_never_do() {
        let dir = tempfile::tempdir().unwrap();
        let place = CheckedPlace {
            at: "/home/u/work".into(),
            expect: Expect::MountOf { dev: 41, ino: 7 },
            filesystem: 0x9123_683e,
            folder: true,
        };
        let c = SandboxCommand {
            program: "bwrap".into(),
            checked_places: vec![place.clone()],
            held: HeldPlaces::new(vec![crate::place_check::open_no_link(dir.path()).unwrap()]),
            ..Default::default()
        };
        assert_eq!(c.held.len(), 1);
        let text = serde_json::to_string(&c).unwrap();
        assert!(text.contains("MountOf"), "{text}");
        let back: SandboxCommand = serde_json::from_str(&text).unwrap();
        assert_eq!(back.checked_places, vec![place]);
        assert!(back.held.is_empty(), "handles are never written");
        let older: SandboxCommand = serde_json::from_str(
            r#"{"program":"bwrap","args":[],"notes":[],"generated_files":[]}"#,
        )
        .unwrap();
        assert!(older.checked_places.is_empty());
        let bare: CheckedPlace =
            serde_json::from_str(r#"{"at":"/a","expect":{"MountOf":{"dev":1,"ino":2}}}"#).unwrap();
        assert_eq!(bare.expect, Expect::MountOf { dev: 1, ino: 2 });
        assert!(!bare.folder && bare.filesystem == 0);
        assert!(format!("{:?}", c.held).contains("1 handles"));
        // A cover travels with the folder that holds it, or without one
        // where Bubblewrap makes that folder, and its kind.
        for expect in [
            Expect::CoveredIn {
                parent: Some((41, 9)),
                cover: Cover::Tmpfs,
            },
            Expect::CoveredIn {
                parent: None,
                cover: Cover::DevNull,
            },
        ] {
            let cover = CheckedPlace {
                at: "/home/u/.netrc".into(),
                expect,
                filesystem: 0,
                folder: false,
            };
            let c = SandboxCommand {
                checked_places: vec![cover.clone()],
                ..Default::default()
            };
            let back: SandboxCommand =
                serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
            assert_eq!(back.checked_places, vec![cover]);
        }
    }
}
