//! What the Bubblewrap command builder needs to build a sandbox (`LaunchContext`)
//! and what it produces (`SandboxCommand`).

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::host::HostInfo;
use crate::permissions::PermissionSet;
use crate::place_check::Expect;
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
    /// The original AppImage, if it still exists.
    pub appimage_path: Option<PathBuf>,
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

/// Names SAM itself uses in `/run/sam` inside the sandbox.
const RUN_SAM_OWN: &[&str] = &["bin", "sam-jail-run", "sandbox.json", "app", "rooms"];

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

/// Every option of Bubblewrap 0.11 to 0.13 with the number of values that
/// follow it, as its `--help` lists them. The one list for showing an
/// option with its values on one line, for checking the person's raw
/// arguments (an option missing its values took SAM's own arguments after
/// it) and for reading a room's arguments (a test in `room_rules` keeps its
/// kinds to the same numbers).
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
    /// The host places this start binds as SAM judged them (the extra
    /// writable folders and the files and folders opened with the app),
    /// each with what SAM found there: SAM's helper checks every one inside
    /// the finished sandbox before the app runs, and the start ends when
    /// one is not what SAM chose. In the order Bubblewrap mounts them, one
    /// per place the app reaches it at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_places: Vec<CheckedPlace>,
    /// The launcher's open handles of the places in `checked_places`.
    #[serde(skip)]
    pub held: HeldPlaces,
}

/// A host place this start binds, and what SAM's helper must find at it
/// inside the finished sandbox (`sam_core::place_check::check`): the root
/// of the mount that shows the very file or folder SAM opened, reached
/// without any link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedPlace {
    /// Where the app reaches it, which for these binds is the host place.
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
    MountOf { dev: u64, ino: u64 },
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
        xdg.insert(k.to_string(), PathBuf::from(format!("/home/tester/{v}")));
    }
    let host = HostInfo {
        uid: 1000,
        // Not the same number as the user's, so a mix-up shows.
        gid: 1001,
        user: "tester".into(),
        home: "/home/tester".into(),
        runtime_dir: Some("/run/user/1000".into()),
        session_type: "wayland".into(),
        desktop: "KDE".into(),
        arch: "x86_64".into(),
        sockets: Sockets {
            wayland: Some("/run/user/1000/wayland-0".into()),
            wayland_display: "wayland-0".into(),
            x11: Some("/tmp/.X11-unix/X0".into()),
            x11_display: Some(":0".into()),
            xauthority: Some("/run/user/1000/xauth_abc".into()),
            pipewire: Some("/run/user/1000/pipewire-0".into()),
            pulse: Some("/run/user/1000/pulse/native".into()),
            dbus_session_address: Some("unix:path=/run/user/1000/bus".into()),
            dbus_session: Some("/run/user/1000/bus".into()),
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
        appimage_path: Some("/home/tester/Applications/Hello.AppImage".into()),
        owd: "/home/tester".into(),
        args: vec![],
        permissions: PermissionSet::strict_gui(),
        host,
        private_home: "/data/homes/appimage-hello-1234".into(),
        runtime_dir: "/run/user/1000/sam/appimage-hello-1234".into(),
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
    /// gets a folder of its own instead of covering SAM's (audit S-F17).
    #[test]
    fn an_appimage_never_covers_sams_own_files() {
        assert_eq!(
            appimage_inside(OsStr::new("Krita.AppImage")),
            Path::new("/run/sam/Krita.AppImage")
        );
        for own in ["bin", "sam-jail-run", "sandbox.json", "app", "rooms"] {
            assert_eq!(
                appimage_inside(OsStr::new(own)),
                Path::new("/run/sam/app").join(own)
            );
        }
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
    }
}
