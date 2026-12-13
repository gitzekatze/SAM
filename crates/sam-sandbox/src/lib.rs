//! The Bubblewrap command builder.
//!
//! Sandbox layout:
//!
//! ```text
//! /opt/app              extracted AppImage payload, read-only
//! /usr/lib, /usr/bin    host runtime, read-only (all of /usr in compatibility mode)
//! /usr/share/<x>        whitelisted shared data (fonts, icons, locale, ...)
//! /etc/<x>              whitelisted configuration, generated passwd/group
//! /var/cache/fontconfig the system's font cache, read-only
//! /tmp, /var/tmp        private tmpfs
//! /run/user/<uid>       only the sockets that are granted
//! $HOME                 private per-app home (or tmpfs), plus granted folders
//! ```

// The privacy check (crates/sam-jail-cli/tests/network_use.rs): every way
// this program could reach the network or start a program is an #[expect]
// listed there (clippy.toml: disallowed-methods, disallowed-types).
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::disallowed_types))]

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use sam_core::permissions::*;
use sam_core::place_check::Cover;
use sam_core::places::{protected_places, resolve, sensitive_places, UserFolderRefused};
use sam_core::util::expand_home;
use sam_core::{BubblewrapStatus, HostInfo, LaunchContext, SandboxCommand};

pub mod answers;
pub mod page_answers;
pub mod plan;

use plan::{Grant, Origin, StartPlan, Why};

pub struct Bubblewrap;

/// Host programs that ask a service outside the sandbox to start a program
/// (which would then run unsandboxed). Inside every sandbox each is
/// replaced by a stand-in from `TOOL_SHIMS` (see the /usr binding).
pub const HIDDEN_HOST_TOOLS: &[&str] = &["/usr/bin/systemd-run", "/usr/bin/flatpak-spawn"];

/// For each host tool that exists: its name and the file to cover with
/// the stand-in, which is the file a link (or a chain of links) leads to.
fn hidden_tool_targets(tools: &[&str]) -> Vec<(std::ffi::OsString, PathBuf)> {
    tools
        .iter()
        .filter_map(|t| {
            let real = fs::canonicalize(t).ok().filter(|r| r.is_file())?;
            Some((Path::new(t).file_name()?.to_os_string(), real))
        })
        .collect()
}

/// Covers each of `tools` that exists with its stand-in from
/// `<runtime_dir>/tools` (written by [`write_identity_files`]).
fn cover_host_tools(a: &mut Args, runtime_dir: &Path, tools: &[&str]) {
    for (name, target) in hidden_tool_targets(tools) {
        a.op2("--ro-bind", runtime_dir.join("tools").join(name), target);
    }
}

/// The Bubblewrap arguments with which every sandbox covers the host tools
/// `tools` by their stand-ins ([`HIDDEN_HOST_TOOLS`] in every sandbox; a
/// test passes tools of its own, since not every computer has them all).
pub fn host_tool_stand_in_args(runtime_dir: &Path, tools: &[&str]) -> Vec<String> {
    let mut a = Args::default();
    cover_host_tools(&mut a, runtime_dir, tools);
    a.v
}

/// Stand-ins, written by `write_identity_files` into `<runtime>/tools`.
/// `systemd-run [options] CMD...` runs CMD directly, so it stays in the
/// sandbox; some AppRun scripts use systemd-run whenever it exists (e.g.
/// KeePassXC's, for a separate scope). `flatpak-spawn` refuses.
pub const TOOL_SHIMS: &[(&str, &str)] = &[
    (
        "systemd-run",
        r#"#!/bin/sh
# SAM: inside the sandbox, systemd-run runs the command directly (sandboxed).
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break ;;
    -u|-p|-E|-M|-H|-C|--unit|--property|--slice|--description|--setenv|--uid|--gid|--nice|--working-directory|--machine|--host|--capsule|--service-type|--job-mode|--on-active|--on-boot|--on-startup|--on-unit-active|--on-unit-inactive|--on-calendar|--timer-property|--path-property|--socket-property|--background|--json|--expand-environment|-g|--group|-D|--chdir|--area|--shell-prefix|--lightweight) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "systemd-run: not available in SAM's sandbox" >&2; exit 1; }
exec "$@"
"#,
    ),
    (
        "flatpak-spawn",
        "#!/bin/sh\necho \"flatpak-spawn: not available in SAM's sandbox\" >&2\nexit 1\n",
    ),
];

/// `/usr/share` entries exposed in minimal runtime mode. Safe, read-only data.
const SHARE_BASE: &[&str] = &[
    // Which OpenGL/EGL driver to load: without these, an app that draws
    // with OpenGL (Flutter, GTK's GL area) finds no EGL at all, even for
    // drawing in software when it has no GPU access.
    "glvnd",
    "egl",
    "fonts",
    "fontconfig",
    "icons",
    // Image loaders of GTK (gdk-pixbuf 2.44+): without their configuration
    // GTK finds no loader and aborts at the first icon.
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
    // Keyboard layouts for xkbcommon. Newer distributions keep them here and
    // make /usr/share/X11/xkb a symlink to it; without it GTK and Electron
    // abort with "Failed to create XKB keymap".
    "xkeyboard-config-2",
    "xkeyboard-config",
];
const SHARE_GPU: &[&str] = &["vulkan", "drirc.d", "libdrm", "nvidia"];
const SHARE_AUDIO: &[&str] = &["alsa", "pipewire", "pulseaudio"];
const SHARE_DBUS: &[&str] = &["dbus-1"];

/// `/etc` entries always exposed (read-only).
const ETC_BASE: &[&str] = &[
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "fonts",
    "ssl",
    "ca-certificates",
    "pki",
    "crypto-policies",
    "localtime",
    "locale.conf",
    "locale.alias",
    "os-release",
    "xdg",
    "mime.types",
    "nsswitch.conf",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "timezone",
    "drirc",
    "glvnd",
    // Debian/Ubuntu: /usr/bin/java etc. are symlinks into /etc/alternatives.
    "alternatives",
];
const ETC_NETWORK: &[&str] = &[
    "resolv.conf",
    "hosts",
    "gai.conf",
    "services",
    "protocols",
    "host.conf",
];
const ETC_GPU: &[&str] = &["vulkan", "OpenCL", "nvidia"];
const ETC_AUDIO: &[&str] = &["alsa", "asound.conf", "pulse", "pipewire"];

/// The places of the computer the sandbox of an app with the permissions
/// `p` binds at their own place inside the folders it makes itself (`/etc`,
/// `/run`, `/dev`, `/sys`, and `/usr` where only part of it is shown), from
/// the lists the sandbox binds them from: the parts of `/etc` and of a
/// partly shown `/usr` with the places links there lead to ([`ro_follow`],
/// read from this computer), the name service's folder, the processor and
/// device trees and the device folders. Not single files the sandbox binds
/// there by other lists (sockets, device nodes). The sandbox check makes no
/// probe of a folder set there.
pub fn system_places(p: &PermissionSet) -> Vec<PathBuf> {
    let d = &p.devices;
    let net = p.network.mode == NetworkMode::Full;
    let audio = p.audio.enabled || p.audio.alsa_raw;
    let mut etc: Vec<&str> = ETC_BASE.to_vec();
    if net {
        etc.extend(ETC_NETWORK);
    }
    if d.gpu {
        etc.extend(ETC_GPU);
    }
    if audio {
        etc.extend(ETC_AUDIO);
    }
    // Each part bound with the places the links in it lead to (`ro_follow`).
    let followed = |at: PathBuf| {
        let targets = followed_targets(&at);
        std::iter::once(at).chain(targets)
    };
    let mut out: Vec<PathBuf> = etc
        .iter()
        .flat_map(|e| followed(Path::new("/etc").join(e)))
        .collect();
    if p.advanced.host_runtime == HostRuntime::Minimal {
        for u in [
            "/usr/lib",
            "/usr/bin",
            "/usr/lib64",
            "/usr/lib32",
            "/usr/libexec",
            "/usr/sbin",
        ] {
            out.push(PathBuf::from(u));
        }
        let mut share: Vec<&str> = SHARE_BASE.to_vec();
        if d.gpu {
            share.extend(SHARE_GPU);
        }
        if audio {
            share.extend(SHARE_AUDIO);
        }
        if p.dbus.session.mode != DbusMode::None {
            share.extend(SHARE_DBUS);
        }
        out.extend(
            share
                .iter()
                .flat_map(|s| followed(Path::new("/usr/share").join(s))),
        );
    }
    if net {
        out.push(PathBuf::from("/run/systemd/resolve"));
    }
    out.push(PathBuf::from("/sys/devices/system/cpu"));
    if d.gpu || d.usb || d.input || d.gamepads || d.webcam {
        for s in [
            "/sys/dev",
            "/sys/devices",
            "/sys/bus",
            "/sys/class",
            "/run/udev/data",
        ] {
            out.push(PathBuf::from(s));
        }
    }
    if d.gpu {
        out.push(PathBuf::from("/dev/dri"));
        out.extend(gpu_module_dirs(Path::new("/sys/module")));
    }
    if p.audio.alsa_raw {
        out.push(PathBuf::from("/dev/snd"));
    }
    if d.input {
        out.push(PathBuf::from("/dev/input"));
    }
    if d.usb {
        out.push(PathBuf::from("/dev/bus/usb"));
    }
    out
}

/// Where the sandbox shows SAM's helper, read-only, which runs the app.
pub const HELPER_INSIDE: &str = "/run/sam/sam-jail-run";

/// Protected paths created (empty) before a start that shows them writable
/// when they are missing, so they can be mounted read-only: an app could
/// create them otherwise. Not while another launch watches one as empty
/// ([`prepare_home_protection_alongside`]). Only where an empty one behaves
/// like a missing one (not `.bash_profile`, which hides `.profile`,
/// `.xinitrc` or `.vimrc`).
const PROTECTED_CREATE_DIRS: &[&str] = &[
    ".local/share/applications",
    ".config/autostart",
    ".config/systemd",
    ".config/environment.d",
    ".local/bin",
    ".local/share/dbus-1",
    ".local/share/kwin",
    // An empty settings folder behaves like a missing one for these programs.
    ".config/fish",
    ".config/plasma-workspace",
    ".local/share/plasma",
    ".local/share/kservices5",
    ".local/share/kio/servicemenus",
    ".local/share/nautilus/scripts",
    ".config/git",
    ".config/nvim",
    ".config/tmux",
];
const PROTECTED_CREATE_FILES: &[&str] = &[
    ".bashrc",
    ".profile",
    ".gitconfig",
    ".config/mimeapps.list",
    // An empty one behaves like a missing one (`xdg-user-dir` answers the
    // home folder for both), and an app cannot create its own (checked for
    // audit S-F16, which assumed otherwise). Made also where it follows
    // `XDG_CONFIG_HOME` ([`prepare_home_protection_alongside`]).
    ".config/user-dirs.dirs",
];

/// `XDG_CONFIG_HOME` or `XDG_DATA_HOME` when its name is not valid text or
/// holds `..`: the start places below it could not be named, or not
/// without `..`, which a record of them may not hold, so they would go
/// unprotected (independent reviews of PR 131 and PR 134).
pub fn odd_config_folder(config: Option<&Path>, data: Option<&Path>) -> Option<PathBuf> {
    [config, data]
        .into_iter()
        .flatten()
        .find(|d| d.to_str().is_none() || d.components().any(|c| matches!(c, Component::ParentDir)))
        .map(Path::to_path_buf)
}

/// [`StartPlan::writes_start_places`] of a plan decided for `ctx` alone.
#[cfg(test)]
fn writes_start_places(ctx: &LaunchContext) -> bool {
    StartPlan::decide(ctx, plan::Mode::Hold).writes_start_places()
}

/// Whether the sandbox shows `p` writable at any place.
fn shown_writable(views: &Views, p: &Path) -> bool {
    views.seen_at(p).iter().any(|c| views.writable(c))
}

/// The places whose appearance makes the computer run something later:
/// the start places, the folders above them, and the key folders the app
/// was not given (a planted ~/.ssh/authorized_keys or
/// ~/.gnupg/gpg-agent.conf would act later). Not the places hidden for
/// holding secrets: a browser creating its profile is fine. The start
/// places and the folders above them are the list "your files" keeps an
/// entry read-only by ([`sam_core::places::TopRules`]), so an entry that
/// holds one never makes this start write a start place.
fn watched_places(p: &PermissionSet, home: &Path) -> Vec<String> {
    let fs = &p.filesystem;
    let keys = [(".ssh", fs.ssh_given()), (".gnupg", fs.gnupg_given())]
        .into_iter()
        .filter(|(_, granted)| !granted)
        .map(|(k, _)| k.to_string());
    sam_core::places::start_places_and_folders_above(home)
        .into_iter()
        .chain(keys)
        .collect()
}

/// [`prepare_home_protection_alongside`] for a start of `ctx` alone, with
/// a plan of its own.
#[cfg(test)]
fn prepare_home_protection(ctx: &LaunchContext) -> anyhow::Result<()> {
    prepare_home_protection_alongside(ctx, &StartPlan::decide(ctx, plan::Mode::Hold), &[])
}

/// Creates the missing protected paths of `PROTECTED_CREATE_*` in the real
/// home, and `user-dirs.dirs` where it follows `XDG_CONFIG_HOME` inside
/// the home, that this start shows writable, as its plan `plan` decided it
/// ([`StartPlan::writes_start_places`]), so they can be mounted read-only;
/// called by the launcher while other launches that watch the same home
/// are running (`running`). An error stops the start: a name of SAM's
/// programs it cannot guard ([`program_name_stop`]).
///
/// A place that one of the running launches saw empty at its start is not
/// made: their watch moves whatever appears there aside, SAM's own empty
/// folder too. The new launch would then lose its read-only mount at once,
/// and the person would be told of something moved aside that no app had
/// made (review B2 R52). Such a place stays empty and watched by every
/// launch, as the places SAM never makes (`.bash_profile`) are. Also SAM's
/// program names missing beside the running program, whatever the start
/// shows of the home ([`prepare_program_names`]); a name there that SAM
/// cannot guard ends the start with its error, before the start places are
/// made.
///
/// A plan that only looks ([`plan::Mode::Look`]: `sam-jail command`, the
/// app page) makes nothing at all, so a page view changes nothing in the
/// home; it still stops at a link at a name of SAM's programs, which it
/// only reads.
pub fn prepare_home_protection_alongside(
    ctx: &LaunchContext,
    plan: &StartPlan,
    running: &[HomeWatch],
) -> anyhow::Result<()> {
    let home = &ctx.host.home;
    // A folder above the place counts too: a record from an older SAM may
    // not name every place this one makes.
    let watched_empty = |place: &str| {
        running.iter().any(|r| {
            &r.home == home
                && r.absent
                    .iter()
                    .any(|a| a == place || place.starts_with(&format!("{a}/")))
        })
    };
    prepare_program_names(ctx, plan, &watched_empty)?;
    if plan.mode() == plan::Mode::Look || !plan.writes_start_places() {
        return Ok(());
    }
    let views = &plan.base;
    for d in PROTECTED_CREATE_DIRS {
        let path = home.join(d);
        if fs::symlink_metadata(&path).is_err() && shown_writable(views, &path) && !watched_empty(d)
        {
            let _ = fs::create_dir_all(&path);
        }
    }
    // The file SAM reads the user folders from also where it follows
    // `XDG_CONFIG_HOME` (`~/cfg/user-dirs.dirs`, or `~/user-dirs.dirs` when
    // the variable names the home): only an existing one is locked, and
    // one the app wrote while it was missing told a start running at the
    // same time where Documents is.
    let user_dirs = protected_places(home)
        .into_iter()
        .filter(|p| Path::new(p).file_name() == Some("user-dirs.dirs".as_ref()));
    let files: Vec<String> = PROTECTED_CREATE_FILES
        .iter()
        .map(|f| f.to_string())
        .chain(user_dirs)
        .collect();
    for f in &files {
        let path = home.join(f);
        if fs::symlink_metadata(&path).is_err() && shown_writable(views, &path) && !watched_empty(f)
        {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path);
        }
    }
    Ok(())
}

/// Makes each of SAM's program names that is missing beside the running
/// program ([`sam_core::util::own_program_names`] in
/// [`LaunchContext::sam_program_folder`]) an empty file that cannot run,
/// where this start shows that place writable, as the start's plan `plan`
/// judges it (its views, the files opened with the app and SAM's own binds
/// included): the start then locks it read-only like SAM's programs
/// ([`programs_to_guard`]). SAM runs these names from beside its program,
/// outside the sandbox: menu entries `sam-jail-run`, the window `sam-jail`
/// and `sam-jail-run`, a menu start's notice the window `sam-jail-gui`, and
/// a start with filtered D-Bus SAM's own D-Bus filter, the unpacker's
/// sandbox `sam-jail` (owner decision of 2026-11-30: SAM brings its own
/// fixed D-Bus filter). Its list of its programs holds only those that
/// exist ([`sam_core::util::own_programs`]), so an app that may write the
/// folder could otherwise put a program of its own under a missing name,
/// and SAM would run it unsandboxed. Every lookup of these names takes
/// only a program that can run ([`sam_core::util::beside_program`]), so
/// such a file counts as missing there.
///
/// - Made with `create_new` (`O_CREAT | O_EXCL`), which never follows a
///   link at the name and makes nothing where anything is already there:
///   a program, a folder or a link stays as it is. A folder or any other
///   file there that is not a link is locked like a program
///   ([`programs_to_guard`]); the lookups take it for missing.
/// - A link at one of these names (also one that leads nowhere) then ends
///   the start ([`program_name_stop`]; owner decision of 2026-11-30, "stop
///   the start"): a start cannot lock a link itself, so the app could
///   replace it with a program of its own, which SAM would run as its own.
///   SAM leaves the link as it is: the person removes it, or takes back
///   the app's write access to that folder.
/// - A name SAM cannot make (no space left, a folder of this user's it may
///   not write now, any error but "it is there already") ends the start
///   the same way, naming the place: the start never goes on with the name
///   unguarded where the app could put a program there.
/// - Where neither SAM nor the app can write the folder
///   ([`beyond_the_apps_reach`]: a read-only filesystem, or a folder of
///   another user, such as `/usr/bin` with `/usr` granted), the start goes
///   on as before SAM guarded these names: nothing is made there, and a
///   link there stops nothing. Where the start does not show the folder
///   writable (a system-wide install), nothing is tried and nothing
///   changes.
/// - Nothing is made where a launch of the same home that is running
///   watches the place as empty (`watched_empty`), as for the start
///   places: its watch would move the file aside at once.
/// - Read-only for everyone (mode 0444, set on the open file after it is
///   made, so the umask cannot take more away): `install`, as
///   `make install` runs it, puts the real program in its place (contract
///   `install-replaces-the-empty-file`), as does Cargo's build.
/// - A plan that only looks ([`plan::Mode::Look`]) makes nothing: it only
///   stops at a link at one of these names, as a start does.
fn prepare_program_names(
    ctx: &LaunchContext,
    plan: &StartPlan,
    watched_empty: &dyn Fn(&str) -> bool,
) -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let Some(folder) = &ctx.sam_program_folder else {
        return Ok(());
    };
    let views = &plan.views;
    let shown: Vec<PathBuf> = sam_core::util::own_program_names()
        .iter()
        .map(|name| folder.join(name))
        .filter(|path| shown_writable(views, path))
        .collect();
    let owner = fs::metadata(folder).ok().map(|m| m.uid());
    let out_of_reach =
        |refused: &std::io::Error| beyond_the_apps_reach(refused, owner, ctx.host.uid);
    let homes = [ctx.host.home.clone(), resolve(&ctx.host.home)];
    let make = plan.mode() == plan::Mode::Hold;
    for path in shown.iter().filter(|_| make) {
        let in_home = homes
            .iter()
            .find_map(|h| path.strip_prefix(h).ok())
            .and_then(Path::to_str);
        if in_home.is_some_and(watched_empty) {
            continue;
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(path)
        {
            // The mode given above passes through the umask (0440 with
            // umask 027): set it again on the open file (`fchmod`). Where
            // that fails, the file is still neither writable nor runnable.
            Ok(made) => {
                let _ = made.set_permissions(fs::Permissions::from_mode(0o444));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            // The app cannot put a program there either: as before.
            Err(e) if out_of_reach(&e) => {}
            Err(e) => return Err(program_name_stop(path, Some(&e))),
        }
    }
    // After the names are made, so that a link made meanwhile is found
    // too, and at every name this start shows writable, also one a
    // running launch watches; not where the app cannot write the folder
    // either, so it cannot replace the link.
    match shown
        .iter()
        .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
    {
        Some(link) if !sam_core::util::write_refused(folder).is_some_and(|e| out_of_reach(&e)) => {
            Err(program_name_stop(link, None))
        }
        _ => Ok(()),
    }
}

/// Whether a start may go on without guarding a name of SAM's programs in
/// their folder where the system refused SAM writing there (`refused`, for
/// making the name or, at a link, for the folder), as SAM did before it
/// guarded these names: only where the app could not write there either.
/// The app runs as the same user as SAM (`me`) and gains no right over
/// the folder outside its sandbox, so that holds for a read-only
/// filesystem (`EROFS`) and for no permission (`EACCES`, `EPERM`) in a
/// folder that belongs to another user (`owner`, such as `/usr/bin` with
/// `/usr` granted). Everything else stops the start
/// ([`program_name_stop`]): a folder of this user's that it may not write
/// now (mode 0555), since the app, as its owner, could make it writable
/// again; no space left (`ENOSPC`) or no quota left (`EDQUOT`), which can
/// change; a folder that is gone (`ENOENT`); an owner SAM could not read;
/// any other error.
fn beyond_the_apps_reach(refused: &std::io::Error, owner: Option<u32>, me: u32) -> bool {
    match refused.kind() {
        std::io::ErrorKind::ReadOnlyFilesystem => true,
        std::io::ErrorKind::PermissionDenied => owner.is_some_and(|o| o != me),
        _ => false,
    }
}

/// The error that ends a start which shows the folder holding SAM's
/// programs writable where SAM cannot guard one of their names `at` and
/// the app could write that folder ([`prepare_program_names`],
/// [`beyond_the_apps_reach`]): a link lies there (`error` is `None`), or
/// SAM could not make its empty file there (`error`). It names the place
/// and what the person can do, and ends the start as a place that changed
/// does ([`sam_core::error::ChangedPlace`], marked as a program name): the
/// app's record keeps its last start that ran and holds this try beside
/// it, and nothing is offered to repair or to start anyway, since only
/// removing the link, fixing what the error names, or taking back the
/// app's write access to that folder helps (owner decision of 2026-11-30).
pub fn program_name_stop(at: &Path, error: Option<&std::io::Error>) -> anyhow::Error {
    let path = sam_core::util::tildify(at);
    let folder = at.parent().map(sam_core::util::tildify).unwrap_or_default();
    let message = match error {
        None => sam_core::i18n::trf(
            "SAM did not start the app: {path} is a link at the name of one of SAM's programs, in a folder this start would let the app write. The app could replace the link with a program of its own, which SAM would run outside the sandbox. Remove the link, or take back the app's write access to {folder}.",
            &[("path", &path), ("folder", &folder)],
        ),
        Some(e) => sam_core::i18n::trf(
            "SAM did not start the app: it could not make an empty file at {path}, the name of one of SAM's programs, in a folder this start would let the app write ({error}). The app could put a program of its own there, which SAM would run outside the sandbox. Fix what the error names, or take back the app's write access to {folder}.",
            &[("path", &path), ("error", e), ("folder", &folder)],
        ),
    };
    anyhow::Error::new(sam_core::error::ChangedPlace {
        place: at.to_path_buf(),
        message,
        own_link: None,
        moved_aside: Vec::new(),
        program_name: true,
        moved_folders: Vec::new(),
    })
}

/// SAM's programs this start keeps out of the app's reach: those SAM found
/// before it ([`LaunchContext::sam_programs`]) and whatever lies at each of
/// its program names in the folder of the running program now, without
/// following a link: a file, a folder or anything else that is not a
/// link. That list was made before the preparation made the missing names
/// ([`prepare_program_names`]), so without the second part such a file
/// would be made but never locked. A folder there counts too: the lookups
/// take it for missing, so an app that may write the folder could remove
/// an empty one and put a program of its own in its place; locked, it is a
/// mount point that cannot be removed or renamed, with nothing inside
/// writable. A link is not added here: a start cannot lock the link
/// itself, and the lookups take a link at these names for missing
/// ([`sam_core::util::beside_program`]); where the start shows the folder
/// writable and the app could write it, such a link has stopped it
/// already ([`program_name_stop`]).
/// Where it leads is locked only
/// when SAM's list of its programs held it already (links followed, as
/// SAM always kept them), never a place that appears there afterwards,
/// which another program may have chosen.
fn programs_to_guard(ctx: &LaunchContext) -> Vec<PathBuf> {
    let mut out = ctx.sam_programs.clone();
    if let Some(folder) = &ctx.sam_program_folder {
        for name in sam_core::util::own_program_names() {
            let p = folder.join(name);
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink())
                && !out.contains(&p)
            {
                out.push(p);
            }
        }
    }
    out
}

/// The folders between the home and each protected path and each hidden
/// credential store (`.config`, `.local`, `.local/share`,
/// `.local/share/kio`, …), parents first: they are pinned so that nothing
/// under them can be renamed away.
fn protected_ancestors(home: &Path) -> Vec<String> {
    let places = protected_places(home);
    let stores = sensitive_places(home);
    sam_core::places::ancestors_of(places.iter().chain(&stores).map(String::as_str))
}

/// What a writable home held before a start, for the places whose mere
/// presence makes the computer run something and the links to protected
/// places. A mount cannot protect a file that does not exist yet (making
/// the mount point would create it), nor a link the app can replace: so
/// SAM looks again after the start ([`HomeWatch::settle`]).
#[derive(Debug, Default, Clone)]
pub struct HomeWatch {
    home: PathBuf,
    /// Protected paths that did not exist.
    absent: Vec<String>,
    /// Protected paths (and their parents) that were links: (path, target).
    links: Vec<(String, PathBuf)>,
}

/// Something an app left in a protected place, and where SAM moved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedAside {
    /// The place in the home, e.g. `.bash_profile`.
    pub place: String,
    /// Where it is now.
    pub to: PathBuf,
    /// How, when it could not go into SAM's folder: renamed in place,
    /// deleted, or (it must be said loudly) still there.
    pub how: Aside,
}

/// How something an app left in a protected place was taken out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aside {
    /// Moved into SAM's moved-aside folder.
    Moved,
    /// SAM's folder could not take it (another drive, a full disk): renamed
    /// next to where it was, to a name nothing reads.
    Renamed,
    /// Neither worked: deleted.
    Deleted,
    /// Nothing worked: it is still in its place and may act outside the
    /// sandbox.
    Failed,
}

impl HomeWatch {
    /// [`HomeWatch::before_alongside`] for a start of `ctx` alone, with a
    /// plan of its own.
    #[cfg(test)]
    pub(crate) fn before(ctx: &LaunchContext) -> Option<HomeWatch> {
        HomeWatch::before_alongside(ctx, &StartPlan::decide(ctx, plan::Mode::Hold), &[])
    }

    /// The snapshot before a start that can write a start place, as its
    /// plan `plan` decided it ([`StartPlan::writes_start_places`]); `None`
    /// otherwise. Taken while other launches that watch the same home are
    /// running (`running`, oldest first): what they saw at their start
    /// is taken over, not what is there now: a place that was empty then
    /// stays empty, a link stays the link it was. Otherwise a second launch
    /// took a link another app had planted while it ran for the user's own,
    /// and put it back each time it was moved aside (review 2026-11-23 F1).
    pub fn before_alongside(
        ctx: &LaunchContext,
        plan: &StartPlan,
        running: &[HomeWatch],
    ) -> Option<HomeWatch> {
        if !plan.writes_start_places() {
            return None;
        }
        let home = &ctx.host.home;
        let mut w = HomeWatch {
            home: home.to_path_buf(),
            ..Default::default()
        };
        let running: Vec<&HomeWatch> = running.iter().filter(|r| &r.home == home).collect();
        for rel in watched_places(&ctx.permissions, home) {
            if running.iter().any(|r| r.absent.contains(&rel)) {
                w.absent.push(rel);
                continue;
            }
            if let Some(t) = running
                .iter()
                .find_map(|r| r.links.iter().find(|(l, _)| l == &rel).map(|(_, t)| t))
            {
                w.links.push((rel, t.clone()));
                continue;
            }
            let path = home.join(&rel);
            match fs::symlink_metadata(&path) {
                Err(_) => w.absent.push(rel),
                Ok(m) if m.file_type().is_symlink() => {
                    if let Ok(t) = fs::read_link(&path) {
                        w.links.push((rel, t));
                    }
                }
                Ok(_) => {}
            }
        }
        // The way a protected place leads, inside the home: every further
        // link on it, and the first part of it that does not exist. The
        // app could replace such a link (`~/.profile` to `cfg/profile`,
        // `~/cfg` a link of its own) or create the missing part
        // (`~/.zshrc` to `.dotfiles/zshrc`, no `~/.dotfiles`): the
        // protected link stays as it was and leads to the app's file
        // outside the sandbox (review B2 S3, R51). Taken over from running
        // launches as above.
        let real_home = resolve(home);
        let in_home = |p: &Path| -> Option<String> {
            [home, real_home.as_path()]
                .iter()
                .find_map(|h| p.strip_prefix(h).ok())
                .filter(|r| !r.as_os_str().is_empty())
                .and_then(|r| r.to_str().map(String::from))
        };
        for rel in watched_places(&ctx.permissions, home) {
            let (links, missing) = way_to(&home.join(&rel));
            let found = links
                .into_iter()
                .filter_map(|(at, t)| Some((in_home(&at)?, Some(t))))
                .chain(missing.and_then(|m| Some((in_home(&m)?, None))));
            for (r, target) in found {
                if w.absent.contains(&r) || w.links.iter().any(|(l, _)| l == &r) {
                    continue;
                }
                if running.iter().any(|o| o.absent.contains(&r)) {
                    w.absent.push(r);
                } else if let Some(t) = running
                    .iter()
                    .find_map(|o| o.links.iter().find(|(l, _)| l == &r).map(|(_, t)| t))
                {
                    w.links.push((r, t.clone()));
                } else if let Some(t) = target {
                    w.links.push((r, t));
                } else {
                    w.absent.push(r);
                }
            }
        }
        // And every other place a launch alongside recorded: what the app
        // there already changed (a link replaced, a missing place made) is
        // no longer on today's way, yet must stay watched here as well.
        for o in &running {
            for a in &o.absent {
                if !w.absent.contains(a) && !w.links.iter().any(|(l, _)| l == a) {
                    w.absent.push(a.clone());
                }
            }
            for (l, t) in &o.links {
                if !w.absent.contains(l) && !w.links.iter().any(|(x, _)| x == l) {
                    w.links.push((l.clone(), t.clone()));
                }
            }
        }
        Some(w)
    }

    /// The home this watch is of.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The watch as lines of text, for keeping it on disk while the app
    /// runs: SAM can then still look again when its launcher was killed.
    /// Paths are written as hex, so any name survives.
    pub fn to_lines(&self) -> Vec<String> {
        use std::os::unix::ffi::OsStrExt;
        let hex = |p: &Path| -> String {
            p.as_os_str()
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let mut out = vec![format!("home {}", hex(&self.home))];
        for a in &self.absent {
            out.push(format!("absent {}", hex(Path::new(a))));
        }
        for (l, t) in &self.links {
            out.push(format!("link {} {}", hex(Path::new(l)), hex(t)));
        }
        out
    }

    /// A watch read back from [`HomeWatch::to_lines`]; lines of other kinds
    /// are left out. `None` without a home or with a line that is damaged.
    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Option<HomeWatch> {
        use std::os::unix::ffi::OsStringExt;
        let unhex = |s: &str| -> Option<PathBuf> {
            if !s.len().is_multiple_of(2) {
                return None;
            }
            let bytes = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
                .collect::<Option<Vec<u8>>>()?;
            Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
        };
        // A place is always below the home: `home.join` of an absolute
        // path would leave it, and of an empty one is the home itself.
        // Only plain names are acted on: one with `..` would let `settle`
        // rename or delete outside the home (review B2 R54). An older SAM
        // wrote such names for an `XDG_CONFIG_HOME` holding `..`, so that
        // line alone is left out (`Some(None)`) and the rest of the record
        // still counts (independent review of PR 134); any other damage
        // makes the whole record unreadable (`None`).
        let place = |p: PathBuf| -> Option<Option<String>> {
            let all = |ok: fn(&Component) -> bool| {
                !p.as_os_str().is_empty() && p.components().all(|c| ok(&c))
            };
            if all(|c| matches!(c, Component::Normal(_))) {
                return Some(Some(p.to_str()?.to_string()));
            }
            all(|c| matches!(c, Component::Normal(_) | Component::ParentDir)).then_some(None)
        };
        let mut home = None;
        let mut w = HomeWatch::default();
        for line in lines {
            let mut parts = line.split(' ');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("home"), Some(h), None, None) => home = Some(unhex(h)?),
                (Some("absent"), Some(a), None, None) => w.absent.extend(place(unhex(a)?)?),
                (Some("link"), Some(l), Some(t), None) => {
                    let target = unhex(t)?;
                    w.links.extend(place(unhex(l)?)?.map(|l| (l, target)));
                }
                (Some("home" | "absent" | "link"), ..) => return None,
                _ => {}
            }
        }
        w.home = home.filter(|h| h.is_absolute())?;
        Some(w)
    }

    /// The folders that hold the watched places: a change in one of them is
    /// the moment to look again (SAM's launcher watches them while the app
    /// runs, so a new startup file is moved aside at once, not only when the
    /// app ends).
    pub fn watched_dirs(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for rel in self.absent.iter().chain(self.links.iter().map(|(r, _)| r)) {
            if let Some(parent) = self.home.join(rel).parent() {
                let parent = parent.to_path_buf();
                if parent.is_dir() && !dirs.contains(&parent) {
                    dirs.push(parent);
                }
            }
        }
        dirs
    }

    /// After the start: whatever appeared in a place that was empty, and
    /// whatever replaced a link, is moved into `aside` (keeping its place
    /// in the name), and the links are put back. Returns what was moved.
    pub fn settle(&self, aside: &Path) -> Vec<MovedAside> {
        self.settle_with_links(aside).0
    }

    /// [`HomeWatch::settle`], and each watched link it found changed or
    /// gone and put back (relative to the home), also one with nothing at
    /// its name to move aside.
    pub fn settle_with_links(&self, aside: &Path) -> (Vec<MovedAside>, Vec<String>) {
        let mut moved = Vec::new();
        let mut put_back = Vec::new();
        // The protected places themselves (and the folders above them, and
        // the key folders): what cannot be moved from them is deleted. A
        // place only on the way a link leads (`~/Sync`, which the person's
        // sync tool may create while an app runs) is never deleted: it is
        // moved aside or said to be still there (review of PR 128).
        let named: Vec<String> = sam_core::places::start_places_and_folders_above(&self.home)
            .into_iter()
            .chain([".ssh".to_string(), ".gnupg".to_string()])
            .collect();
        // A folder on the way to a watched place that is now a link: the app
        // renamed the folder and put a link of its own in its place, so a
        // link it holds with the same text, or a place it made, leads where
        // the app chooses (review of PR 128). Moved aside first, so that
        // the way leads nowhere rather than into the app's folder. At
        // the start every folder before a watched place was a real folder
        // or a watched link (the way is recorded as Linux follows it).
        let mut swapped: Vec<String> = Vec::new();
        for rel in self.absent.iter().chain(self.links.iter().map(|(r, _)| r)) {
            let parts: Vec<Component> = Path::new(rel).components().collect();
            let mut at = PathBuf::new();
            for c in parts.iter().take(parts.len().saturating_sub(1)) {
                at.push(c);
                let Some(p) = at.to_str() else {
                    break;
                };
                if self.links.iter().any(|(l, _)| l == p) {
                    break;
                }
                if fs::symlink_metadata(self.home.join(&at))
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    if !swapped.iter().any(|s| s == p) {
                        swapped.push(p.to_string());
                    }
                    break;
                }
            }
        }
        for rel in &swapped {
            if let Some((to, how)) = put_aside(&self.home, aside, rel, false) {
                moved.push(MovedAside {
                    place: rel.clone(),
                    to,
                    how,
                });
            }
        }
        for rel in &self.absent {
            // Inside a link's target or a moved folder only once.
            if fs::symlink_metadata(self.home.join(rel)).is_ok()
                && !self
                    .absent
                    .iter()
                    .any(|o| o != rel && rel.starts_with(&format!("{o}/")))
            {
                if let Some((to, how)) = put_aside(&self.home, aside, rel, named.contains(rel)) {
                    moved.push(MovedAside {
                        place: rel.clone(),
                        to,
                        how,
                    });
                }
            }
        }
        for (rel, target) in &self.links {
            let path = self.home.join(rel);
            let same = fs::read_link(&path).is_ok_and(|t| &t == target);
            if !same {
                if fs::symlink_metadata(&path).is_ok() {
                    if let Some((to, how)) = put_aside(&self.home, aside, rel, named.contains(rel))
                    {
                        moved.push(MovedAside {
                            place: rel.clone(),
                            to,
                            how,
                        });
                    }
                }
                let _ = std::os::unix::fs::symlink(target, &path);
                put_back.push(rel.clone());
            }
        }
        (moved, put_back)
    }
}

/// Takes what is at `rel` in `home` out of its place: into `aside`
/// (keeping its place in the name), else renamed next to it to a name
/// nothing reads, else (`may_delete`) deleted; `None` when nothing is there
/// any more. Never gives up silently (regression, audit L-F2: after 1000
/// names per place, with SAM's folder on another drive or a full disk, the
/// file simply stayed, and nothing said so). A place that is already empty
/// when SAM moves it is not reported: another launch's look took it a
/// moment before, and said so in its own record; before, this look then
/// reported it as deleted, or as still there in capitals.
fn put_aside(home: &Path, aside: &Path, rel: &str, may_delete: bool) -> Option<(PathBuf, Aside)> {
    let from = home.join(rel);
    let name = rel.replace('/', "__");
    // A free name in `dir`; the same place moved again keeps both.
    let free = |dir: &Path, base: &str| {
        (0u64..)
            .map(|n| {
                dir.join(if n == 0 {
                    base.to_string()
                } else {
                    format!("{base}.{n}")
                })
            })
            .find(|p| fs::symlink_metadata(p).is_err())
    };
    if fs::create_dir_all(aside).is_ok() {
        if let Some(to) = free(aside, &name) {
            if fs::rename(&from, &to).is_ok() {
                return Some((to, Aside::Moved));
            }
        }
    }
    // SAM's folder cannot take it: a name nothing reads, next to it.
    if let (Some(dir), Some(base)) = (from.parent(), from.file_name()) {
        let base = format!("{}.sam-moved-aside", base.to_string_lossy());
        if let Some(to) = free(dir, &base) {
            if fs::rename(&from, &to).is_ok() {
                return Some((to, Aside::Renamed));
            }
        }
    }
    // Gone, not refused: only "not found" counts. Any other error (a folder
    // the app made unreadable) still ends in deleting it or saying so.
    if matches!(fs::symlink_metadata(&from), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return None;
    }
    Some(if may_delete && remove_any(&from) {
        (from, Aside::Deleted)
    } else {
        (from, Aside::Failed)
    })
}

/// The way to `p` as Linux follows it, link by link: every link met (its
/// place and its target), and the first place on the way that does not
/// exist. Stops after 40 links, as Linux does.
fn way_to(p: &Path) -> (Vec<(PathBuf, PathBuf)>, Option<PathBuf>) {
    let mut links = Vec::new();
    let mut todo: Vec<OsString> = Vec::new();
    let add = |todo: &mut Vec<OsString>, path: &Path| {
        for c in path.components().rev() {
            match c {
                Component::Normal(n) => todo.push(n.to_os_string()),
                Component::ParentDir => todo.push("..".into()),
                _ => {}
            }
        }
    };
    add(&mut todo, p);
    let mut at = PathBuf::from("/");
    while let Some(c) = todo.pop() {
        if c == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&c);
        match fs::symlink_metadata(&next) {
            Err(_) => return (links, Some(next)),
            Ok(m) if m.file_type().is_symlink() => {
                let Ok(target) = fs::read_link(&next) else {
                    return (links, None);
                };
                if links.len() >= 40 {
                    return (links, None);
                }
                if target.is_absolute() {
                    at = PathBuf::from("/");
                }
                add(&mut todo, &target);
                links.push((next, target));
            }
            Ok(_) => at = next,
        }
    }
    (links, None)
}

/// Removes whatever is at `p`: a folder with all in it, a file, or a link
/// (never what it points to). True when nothing is left there.
fn remove_any(p: &Path) -> bool {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p).is_ok(),
        Ok(_) => fs::remove_file(p).is_ok(),
        Err(_) => true,
    }
}

/// The places of the home SAM shows an app on its own, read-only, each
/// only where neither it nor a folder on its way in the home is a link
/// ([`sam_core::places::own_home_places`]). SAM's sandbox check takes the
/// same list.
pub use sam_core::places::own_home_places;

/// Files inside the theme folders ([`sam_core::places::THEME_FILES`])
/// that are not theme settings: the
/// file chooser's bookmarks and server list name the person's folders and
/// servers. With only the theme settings shown, they stay out (an empty
/// file); a grant that shows them anyway (the whole home, the folder
/// itself) keeps them.
const THEME_PRIVATE_FILES: &[&str] = &[
    ".config/gtk-3.0/bookmarks",
    ".config/gtk-3.0/servers",
    ".config/gtk-4.0/bookmarks",
    ".config/gtk-4.0/servers",
];

/// The value a forwarded variable gets inside the sandbox. When SAM's
/// window shows a language of its own, `LANGUAGE` is the system's from
/// before, so an app started from the window keeps the user's language.
fn forwarded_value(key: &str, get: impl Fn(&str) -> Option<String>) -> Option<String> {
    if key == "LANGUAGE" {
        if let Some(system) = get(sam_core::i18n::SYSTEM_LANGUAGE_VAR) {
            return (!system.is_empty()).then_some(system);
        }
    }
    get(key)
}

/// Host env vars forwarded by default (locale, scaling, theming).
const ENV_FORWARD: &[&str] = &[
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

#[derive(Default)]
struct Args {
    v: Vec<String>,
    /// Paths of required mounts that are not valid UTF-8: Bubblewrap's
    /// arguments are text here, and a replaced character would name another
    /// file (audit S-F15), so the start is refused instead.
    bad: Vec<PathBuf>,
    /// Every mount, in the order Bubblewrap makes it: where the record of
    /// the places SAM's helper checks comes from ([`checked_places`]).
    mounts: Vec<Mount>,
    /// Places SAM judged that could not be bound as judged
    /// ([`Args::bind_held`]): a link now lies on the way, the place cannot
    /// be opened, or a place the sandbox cannot do without is not there.
    /// The start stops, naming the first.
    changed: Vec<(PathBuf, std::io::Error)>,
    /// Only counting the places SAM's helper checks ([`places_to_check`]):
    /// each judged place is opened and noted as for a start, and its
    /// handle is given back at once, so counting never holds more than one
    /// file open (apart from the handles the start's plan holds). Not the
    /// plan's look ([`plan::Mode::Look`]), which builds the whole command.
    count_only: bool,
    /// While only counting: the judged places that are not there now, and
    /// that the start's own preparation may make before the build (an
    /// extra writable `~/.config` on a fresh home): counted as places to
    /// check, as SAM's helper must come for them.
    expected: usize,
    /// Every link SAM makes in the sandbox (`--symlink`), at its place, in
    /// the order Bubblewrap makes them ([`reached_without_link`]).
    links: Vec<PathBuf>,
    /// Links the app left in the home SAM keeps for it between starts, on
    /// the way to the folder holding a cover there ([`settle_covers`]): the
    /// start stops, naming the first as the app's own.
    own_links: Vec<PathBuf>,
    /// Folders that held a cover when SAM decided to hide a place there and
    /// are gone when it takes them ([`settle_covers`]): the start stops,
    /// naming the first.
    covers_gone: Vec<PathBuf>,
    /// Places that are no longer what SAM chose for this start, with no
    /// link on their way now: the place the start's plan holds was removed
    /// and something else put at its name, or a link on the way to a
    /// cover's folder in the app's own home was gone again while SAM looked
    /// for it. The start stops, naming the first, as a place that changed.
    swapped: Vec<PathBuf>,
}

// The mounts the last command built in this thread noted, for the test
// that compares them with the command itself.
#[cfg(test)]
thread_local! {
    static NOTED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// One mount of the sandbox ([`Args::mounts`]).
struct Mount {
    /// Where the sandbox shows it.
    at: PathBuf,
    /// A bind of the host place `at` onto itself (a pin, a lock, a grant):
    /// it shows the same place as an earlier bind of it.
    onto_itself: bool,
    /// What the sandbox shows at and below `at` ([`reached_without_link`]).
    shows: Shows,
    /// The place SAM judged and holds open, for a bind made by
    /// [`Args::bind_held`]; for a cover ([`Args::cover`]), what SAM's
    /// helper checks there, once [`settle_covers`] has found the folder
    /// that holds it.
    held: Option<Held>,
    /// The cover SAM put here to hide the place ([`Args::cover`]).
    cover: Option<Cover>,
}

/// What a mount shows ([`Mount::shows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// A place of the computer, bound by its path.
    Computer,
    /// An empty folder of the sandbox's own (`--tmpfs`).
    Empty,
    /// Anything else (`/dev`, `/proc`, an overlay, data or a descriptor SAM
    /// passes): what lies below it SAM cannot tell.
    Other,
}

impl Shows {
    /// What the mount option `option` shows.
    fn of(option: &str) -> Shows {
        match option {
            "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try" | "--dev-bind"
            | "--dev-bind-try" => Shows::Computer,
            "--tmpfs" => Shows::Empty,
            _ => Shows::Other,
        }
    }
}

/// A judged place as SAM found it when it bound it, and SAM's open handle
/// of it ([`Args::bind_held`]); no handle when SAM only counts the places
/// ([`Args::count_only`]).
struct Held {
    place: sam_core::sandbox::CheckedPlace,
    handle: Option<std::os::fd::OwnedFd>,
}

/// What [`Args::bind_held`] did with a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldBind {
    /// Bound and recorded for SAM's helper.
    Bound,
    /// Not there (also a link that leads nowhere, or a file without a name
    /// left and nothing at its name) for a bind the sandbox can do without
    /// (`-try`): not bound.
    Missing,
    /// Left out as any optional bind is (a name that is not valid text), as
    /// before.
    Skipped,
    /// A link lies on its way now, it cannot be opened, or a place the
    /// sandbox cannot do without (a bind without `-try`: the home, a pin,
    /// SAM's own binds) is not there: the start stops
    /// ([`Args::changed`]).
    Refused,
}

/// Where a mount option of Bubblewrap mounts something, from its values,
/// and whether it binds a place onto itself; `None` for an option that
/// makes no mount (`--dir`, `--symlink`, `--file`, `--remount-ro`, …).
fn mount_of(option: &str, values: &[String]) -> Option<(PathBuf, bool)> {
    let at = |i: usize| values.get(i).map(PathBuf::from);
    match option {
        "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try" | "--dev-bind"
        | "--dev-bind-try" => Some((at(1)?, values.first() == values.get(1))),
        "--bind-fd" | "--ro-bind-fd" | "--bind-data" | "--ro-bind-data" => Some((at(1)?, false)),
        "--tmpfs" | "--proc" | "--dev" | "--mqueue" | "--tmp-overlay" | "--ro-overlay" => {
            Some((at(0)?, false))
        }
        "--overlay" => Some((at(2)?, false)),
        _ => None,
    }
}

impl Args {
    fn push<S: Into<String>>(&mut self, s: S) -> &mut Self {
        self.v.push(s.into());
        self
    }
    /// Notes the mount `option` with `values` makes, if it makes one, and
    /// the link it makes (`--symlink`).
    fn note_mount(&mut self, option: &str, values: &[String]) {
        if let Some((at, onto_itself)) = mount_of(option, values) {
            self.mounts.push(Mount {
                at,
                onto_itself,
                shows: Shows::of(option),
                held: None,
                cover: None,
            });
        } else if option == "--symlink" {
            self.links.extend(values.get(1).map(PathBuf::from));
        }
    }
    fn op2(&mut self, op: &str, a: impl AsRef<Path>, b: impl AsRef<Path>) {
        // Optional binds: skip sources that cannot be mounted, e.g. files that
        // were unlinked while still open (link count 0).
        if op.ends_with("-try") {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(a.as_ref()).is_ok_and(|m| m.nlink() == 0) {
                return;
            }
        }
        let (Some(sa), Some(sb)) = (a.as_ref().to_str(), b.as_ref().to_str()) else {
            // An optional mount is left out, so the app sees nothing there;
            // a required one stops the start.
            if !op.ends_with("-try") {
                let odd = if a.as_ref().to_str().is_none() {
                    a.as_ref()
                } else {
                    b.as_ref()
                };
                self.bad.push(odd.to_path_buf());
            }
            return;
        };
        self.v.push(op.into());
        self.v.push(sa.to_string());
        self.v.push(sb.to_string());
        self.note_mount(op, &[sa.to_string(), sb.to_string()]);
    }
    /// An option with one path (`--tmpfs`, `--proc`, `--dev`), as
    /// `push(op).path(p)`, noting its mount.
    fn op1(&mut self, op: &str, p: impl AsRef<Path>) {
        self.push(op);
        let before = self.v.len();
        self.path(p);
        if self.v.len() > before {
            let at = self.v[before..].to_vec();
            self.note_mount(op, &at);
        }
    }
    /// The person's own Bubblewrap arguments (`advanced.extra_bwrap_args`,
    /// checked by [`raw_problem`]), word by word as given, each mount they
    /// make noted: a later one covers what was mounted below its place.
    fn raw(&mut self, words: &[String]) {
        let mut i = 0;
        while let Some(option) = words.get(i) {
            let n = sam_core::sandbox::bwrap_values(option).unwrap_or(0);
            let end = (i + 1 + n).min(words.len());
            self.v.extend(words[i..end].iter().cloned());
            self.note_mount(option, &words[i + 1..end]);
            i = end;
        }
    }
    /// Binds the host place `src` at `dest` with `op` as SAM judged it,
    /// and notes what SAM finds there now for SAM's helper, which checks it
    /// at `dest` inside the finished sandbox before the app runs
    /// (`Bubblewrap::build`, [`checked_places`]). The one function that
    /// emits a host bind SAM judged, for every kind: the AppImage file, the
    /// home, the app's own home kept between starts, the user folders, the fonts and theme
    /// files, the extra folders, the files and folders opened with the
    /// app, the pins and locks, SAM's own binds and the extra sockets.
    ///
    /// The place is opened as its decision accepted it: below `accepted`
    /// (the home, or one of SAM's own folders) the links that hold
    /// `accepted` itself count as part of its real place, as every
    /// decision about the home takes them (`/home/u` a link to `/data/u`,
    /// or Fedora Atomic's `/home` a link to `/var/home`), and below that
    /// real place no link at all; anywhere else no link at all. So the
    /// record names what Bubblewrap mounts. A folder is opened as
    /// Bubblewrap mounts it (an automount point is mounted first), and its
    /// handle is held until SAM's helper has checked it, so its inode
    /// number stays what SAM noted also where a filesystem makes them up.
    ///
    /// A place that is not there (or a link that leads nowhere) is not
    /// bound where the bind may be left out (`-try`): nothing is there to
    /// check, and a second program could make it a link before Bubblewrap
    /// mounts it. One the sandbox cannot do without (the home, a pin,
    /// SAM's own binds) stops the start, naming it, where Bubblewrap would
    /// have ended it. One reached through a link now, or that cannot be
    /// opened, stops the start: it is no longer the place SAM judged.
    fn bind_held(&mut self, op: &str, src: &Path, dest: &Path, accepted: &Path) -> HeldBind {
        let required = !op.ends_with("-try");
        let (Some(_), Some(_)) = (src.to_str(), dest.to_str()) else {
            // As every bind ([`Args::op2`]): an optional one is left out, a
            // required one stops the start.
            if required {
                self.bad
                    .push(if src.to_str().is_none() { src } else { dest }.to_path_buf());
            }
            return HeldBind::Skipped;
        };
        let open_at = judged_place(src, accepted);
        let opened = open_judged(&open_at);
        let not_there = |e: &std::io::Error| {
            e.raw_os_error() == Some(ENOENT)
                // A link that leads nowhere: not there either.
                || (e.raw_os_error() == Some(ELOOP)
                    && fs::metadata(&open_at)
                        .is_err_and(|m| m.kind() == std::io::ErrorKind::NotFound))
        };
        let handle = match opened {
            Ok(h) => h,
            Err(e) if not_there(&e) && !required => {
                // Counting only: the start's preparation may still make it
                // (a missing extra writable `~/.config` gets its
                // `autostart`), and SAM's helper must then come.
                if self.count_only {
                    self.expected += 1;
                }
                return HeldBind::Missing;
            }
            Err(e) if not_there(&e) => {
                self.changed
                    .push((src.to_path_buf(), std::io::Error::from_raw_os_error(ENOENT)));
                return HeldBind::Refused;
            }
            Err(e) => {
                self.changed.push((src.to_path_buf(), e));
                return HeldBind::Refused;
            }
        };
        after_open(src);
        self.bind_opened(op, src, dest, &open_at, handle)
    }
    /// Binds the grant `g` as the start's plan `plan` decided it, and notes
    /// it for SAM's helper. Where the plan holds the place
    /// ([`StartPlan::hold`]), from a copy of that very handle
    /// ([`Args::bind_opened`]): its path is not walked again, so the record
    /// carries what SAM found when it opened it, and a place swapped since
    /// for another, also for a real folder of the same name, ends the start
    /// when SAM's helper checks it. One the plan does not hold (not there
    /// when SAM opened the places, which the start's preparation may make)
    /// as every judged bind ([`Args::bind_held`]). A place the plan holds
    /// that has no name left since SAM opened it (deleted) while another file or
    /// folder is at its name now (a folder removed and made again, a file
    /// an editor saved by renaming another over it, a link) is a place that
    /// changed: the start stops, naming it ([`Args::swapped`]), as for any
    /// swap, so a grant that narrows access (a read-only folder in a
    /// writable home) is never left out while the app reaches the new place
    /// through another grant; this holds for the grants the sandbox cannot
    /// do without too (the home, the home SAM keeps for the app, SAM's own
    /// binds). The rest is [`Args::bind_opened`]'s, for the place as the
    /// decision judged it: the held one itself still at its name (its
    /// device and inode) is bound as any held place, also on a file system
    /// that counts no links for a live place (some FUSE file systems may;
    /// [`no_name_left`]), and one with nothing at its name now is not bound
    /// where the sandbox may do without it, as one that is not there. One
    /// the plan could not hold although it was there, because SAM could
    /// open no more files, stops the start, naming it.
    fn bind_grant(&mut self, plan: &StartPlan, g: &Grant) -> HeldBind {
        let op = g.op();
        // There, but not held for lack of open files: never bound unheld.
        if let Some(e) = g.unheld() {
            self.changed.push((g.source.clone(), e));
            return HeldBind::Refused;
        }
        match plan.handle_of(g) {
            None => self.bind_held(op, &g.source, &g.dest, &g.accepted),
            Some(Err(e)) => {
                self.changed.push((g.source.clone(), e));
                HeldBind::Refused
            }
            Some(Ok(handle)) => {
                let name = judged_place(&g.source, &g.accepted);
                let gone =
                    sam_core::place_check::metadata(&handle).is_ok_and(|m| no_name_left(&m, &name));
                if gone && fs::symlink_metadata(&name).is_ok() {
                    self.swapped.push(g.source.clone());
                    return HeldBind::Refused;
                }
                self.bind_opened(op, &g.source, &g.dest, &name, handle)
            }
        }
    }
    /// Binds `src` at `dest` with `op` and notes the file or folder SAM
    /// already opened at `name` (`handle`; `src` as the decision judged
    /// it) for SAM's helper, which checks at `dest` that Bubblewrap mounted
    /// this very one ([`Args::bind_held`]). For the AppImage file, the
    /// launcher's handle of the file it checked
    /// ([`sam_core::sandbox::AppImageFile`]): its path is not walked again
    /// between that check and the record.
    fn bind_opened(
        &mut self,
        op: &str,
        src: &Path,
        dest: &Path,
        name: &Path,
        handle: std::os::fd::OwnedFd,
    ) -> HeldBind {
        use sam_core::place_check;
        use std::os::unix::fs::MetadataExt;
        let required = !op.ends_with("-try");
        let (Some(src_text), Some(dest_text)) = (src.to_str(), dest.to_str()) else {
            if required {
                self.bad
                    .push(if src.to_str().is_none() { src } else { dest }.to_path_buf());
            }
            return HeldBind::Skipped;
        };
        let meta = match place_check::metadata(&handle) {
            Ok(m) => m,
            Err(e) => {
                self.changed.push((src.to_path_buf(), e));
                return HeldBind::Refused;
            }
        };
        // An optional bind with no name left and nothing at its name now is
        // not bound, as one that is not there. Another file or folder at its
        // name (saved over since SAM opened it) is a place that changed: the
        // start stops, naming it, so a lock or a read-only grant is never
        // left out while the app reaches the new place through a writable
        // one. The very one still at its name is bound ([`no_name_left`]):
        // left out where its file system counts no links for a live place,
        // a read-only folder in a writable home was writable through it.
        if !required && no_name_left(&meta, name) {
            if fs::symlink_metadata(name).is_ok() {
                self.swapped.push(src.to_path_buf());
                return HeldBind::Refused;
            }
            if self.count_only {
                self.expected += 1;
            }
            return HeldBind::Missing;
        }
        self.v
            .extend([op.to_string(), src_text.to_string(), dest_text.to_string()]);
        let filesystem = place_check::filesystem_type(&handle).unwrap_or(0);
        self.mounts.push(Mount {
            at: dest.to_path_buf(),
            onto_itself: src == dest,
            shows: Shows::Computer,
            held: Some(Held {
                place: sam_core::sandbox::CheckedPlace {
                    at: dest.to_path_buf(),
                    expect: place_check::Expect::MountOf {
                        dev: meta.dev(),
                        ino: meta.ino(),
                    },
                    filesystem,
                    folder: meta.is_dir(),
                },
                // Counting only: given back at once.
                handle: (!self.count_only).then_some(handle),
            }),
            cover: None,
        });
        HeldBind::Bound
    }
    /// Puts the cover `cover` over the place `at` to hide it: an empty
    /// folder (`--tmpfs`) or `/dev/null` (`--ro-bind /dev/null`), with
    /// exactly the arguments SAM always gave for it, and notes the cover for
    /// SAM's helper, which checks it inside the finished sandbox before the
    /// app runs: that the folder holding `at` is the one SAM judged, and
    /// that `at` is a mount of that cover, reached without any link
    /// ([`sam_core::place_check::Expect::CoveredIn`]). The one function that
    /// emits a cover, for every kind: SAM's own folders hidden with an empty
    /// folder (in the home's protections and again with the sockets), the
    /// key folders with an empty folder, the other credential stores and
    /// the theme files' private parts with `/dev/null`.
    ///
    /// The folder that holds the place is taken once every mount is noted
    /// ([`settle_covers`]), below the very folder SAM holds for the bind
    /// that shows it there: a theme file's cover is made apart from its
    /// folder's bind and merged with it by depth, so only the whole order
    /// says which mount shows the folder holding a cover.
    fn cover(&mut self, cover: Cover, at: &Path) {
        let before = self.mounts.len();
        match cover {
            Cover::Tmpfs => self.op1("--tmpfs", at),
            Cover::DevNull => self.op2("--ro-bind", "/dev/null", at),
        }
        if self.mounts.len() > before {
            if let Some(m) = self.mounts.last_mut() {
                m.cover = Some(cover);
            }
        }
    }
    /// A path as one argument. A name that is not valid text stops the
    /// start, as for a required mount: written with a replaced character it
    /// named another place, so an empty folder meant to hide SAM's own or a
    /// key folder landed elsewhere and the real one stayed visible (review
    /// B2 R57).
    fn path(&mut self, p: impl AsRef<Path>) -> &mut Self {
        match p.as_ref().to_str() {
            Some(s) => self.v.push(s.to_string()),
            None => self.bad.push(p.as_ref().to_path_buf()),
        }
        self
    }
    fn ro(&mut self, p: impl AsRef<Path>) {
        let p = p.as_ref();
        self.op2("--ro-bind-try", p, p);
    }
    /// Read-only onto itself, as a protection: a name that is not valid
    /// text stops the start, where [`Args::ro`] would leave the place out
    /// and so writable (review B2 R57). Bound as SAM judged it and checked
    /// by SAM's helper before the app runs ([`Args::bind_held`], the links
    /// that hold the home `home` counting as its real place): a lock
    /// displaced while the start is prepared (its place renamed away for
    /// a decoy, or a folder on its way swapped for a link) ends the start.
    fn lock(&mut self, p: impl AsRef<Path>, home: &Path) -> HeldBind {
        let p = p.as_ref();
        if p.to_str().is_none() {
            self.bad.push(p.to_path_buf());
            return HeldBind::Skipped;
        }
        self.bind_held("--ro-bind-try", p, p, home)
    }
    fn setenv(&mut self, k: &str, v: impl AsRef<str>) {
        self.v.extend([
            "--setenv".to_string(),
            k.to_string(),
            v.as_ref().to_string(),
        ]);
    }
}

/// `ENOENT`, `ENOTDIR`, `ENOSYS`, `ELOOP` and `ESTALE`: the same numbers on
/// every processor SAM is built for (sam-sandbox has no C library binding
/// of its own). `ESTALE` here: what SAM holds is no longer the kind of
/// place the plan decided on.
const ENOENT: i32 = 2;
const ENOTDIR: i32 = 20;
const ENOSYS: i32 = 38;
const ELOOP: i32 = 40;
pub(crate) const ESTALE: i32 = 116;

/// Where SAM opens the place `src` that a decision judged with the links
/// holding `accepted` taken as its real place ([`Args::bind_held`]): below
/// `accepted` (the home, the home SAM keeps for the app, or one of SAM's
/// own folders) at `accepted`'s real place, anywhere else as it is.
fn judged_place(src: &Path, accepted: &Path) -> PathBuf {
    match src.strip_prefix(accepted) {
        Ok(rel) if rel.as_os_str().is_empty() => resolve(accepted),
        Ok(rel) => resolve(accepted).join(rel),
        Err(_) => src.to_path_buf(),
    }
}

/// Opens the place `at` ([`judged_place`]) as Bubblewrap mounts it,
/// without following any link: a folder as a folder (an automount point is
/// mounted first), anything else as it is.
fn open_judged(at: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use sam_core::place_check;
    match place_check::open_folder_no_link(at) {
        Err(e) if e.raw_os_error() == Some(ENOTDIR) => place_check::open_no_link(at),
        other => other,
    }
}

/// The places SAM's helper checks, from the mounts in the order Bubblewrap
/// makes them, worked out once at the end of `build`: each judged bind
/// ([`Args::bind_held`]) that the app still reaches through its own mount.
/// One that a later mount covers is left out: a mount at a folder above
/// it hides it, and another mount at its place replaces it, except a bind
/// of the same host place onto itself (a pin or a lock of it), which shows
/// the same place again. So of two judged binds at one place the last one
/// counts (a lock after the grant at its place, both bound onto
/// themselves), and a place is checked once. A mount below a place covers
/// nothing of it: the home's record stays beside the locks and pins
/// inside it, and a pin's beside the lock below it. A cover
/// ([`Args::cover`]) is the same: a later mount at a folder above it,
/// the folder holding it among them, hides it, and any later mount at its
/// place replaces it (a bind onto itself there would show the hidden
/// place again), so of SAM's own folder hidden twice the second cover
/// counts; a mount below it leaves it as it is. Returns the records and
/// the handles to hold, in the same order (no handles where SAM only
/// counts the places, [`Args::count_only`], and none for a cover in a folder
/// Bubblewrap makes, [`settle_covers`]).
fn checked_places(
    mounts: Vec<Mount>,
) -> (
    Vec<sam_core::sandbox::CheckedPlace>,
    Vec<std::os::fd::OwnedFd>,
) {
    let covered = |i: usize| {
        let m = &mounts[i];
        mounts[i + 1..].iter().any(|later| {
            if later.at == m.at {
                m.cover.is_some() || later.held.is_some() || !later.onto_itself
            } else {
                m.at.starts_with(&later.at)
            }
        })
    };
    let keep: Vec<bool> = (0..mounts.len())
        .map(|i| mounts[i].held.is_some() && !covered(i))
        .collect();
    let mut places = Vec::new();
    let mut handles = Vec::new();
    for (m, keep) in mounts.into_iter().zip(keep) {
        if let (true, Some(h)) = (keep, m.held) {
            places.push(h.place);
            handles.extend(h.handle);
        }
    }
    (places, handles)
}

/// Whether the sandbox reaches `p` with no link on its way when Bubblewrap
/// mounts there after the mounts and links `a` has noted so far, in the
/// order it makes them (no reading of the arguments back), as far as SAM
/// can tell: `p` and each folder above it is the place of a mount, lies
/// in a folder Bubblewrap makes itself or in an empty one (`--tmpfs`)
/// where SAM put no link (`--symlink`), or lies in a bind of the
/// computer's same place where the computer holds no link. In the app's
/// own home kept between starts (a bind of another folder at the home
/// `home`), SAM's look at the places Bubblewrap makes there stops the
/// start at a link first (sam-runner's `refuse_planted_links`). Below
/// anything else (`/dev`, `/proc`, a bind of another place) SAM cannot
/// tell, and answers no: SAM's helper opens the place without following
/// any link, so a place it cannot reach that way would end every such
/// start. Asked for the binds whose place in the sandbox differs from the
/// computer's (the AppImage file, SAM's own binds, an extra socket at the
/// name it is listed by); every other place SAM checks is one the sandbox
/// reaches without a link by how it is found ([`Views::mount_points`], a
/// path with its links resolved, the home's own place).
fn reached_without_link(a: &Args, home: &Path, p: &Path) -> bool {
    reached_without_link_after(&a.mounts, &a.links, home, p)
}

/// [`reached_without_link`] after the mounts `mounts` and the links
/// `links` SAM noted, in the order Bubblewrap makes them.
fn reached_without_link_after(mounts: &[Mount], links: &[PathBuf], home: &Path, p: &Path) -> bool {
    let link_here = |q: &Path| links.iter().any(|l| l == q);
    p.ancestors().filter(|q| q.parent().is_some()).all(|q| {
        // The last mount at or above `q`, as noted in the order Bubblewrap
        // makes them, decides what is there.
        match mounts.iter().rev().find(|m| q.starts_with(&m.at)) {
            Some(m) if m.at == q => true,
            Some(m) if m.shows == Shows::Computer && m.onto_itself => {
                !fs::symlink_metadata(q).is_ok_and(|m| m.file_type().is_symlink())
            }
            Some(m) if m.shows == Shows::Computer => m.at == home,
            Some(m) if m.shows == Shows::Empty => !link_here(q),
            Some(_) => false,
            None => !link_here(q),
        }
    })
}

// A test's step in [`settle_covers`] right after a link on the way to a
// cover's folder in the app's own home refused the open, before SAM looks
// for it: where the app would take the link away again.
#[cfg(test)]
thread_local! {
    static AFTER_ELOOP: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs a test's step set in `AFTER_ELOOP`; outside the tests, nothing.
fn after_eloop() {
    #[cfg(test)]
    AFTER_ELOOP.with(|step| {
        if let Some(step) = step.borrow().as_ref() {
            step();
        }
    });
}

// A test's step between SAM's open of a place it binds as it judged it and
// its look at what it opened ([`Args::bind_held`]), given that place: where
// another program could save over it.
#[cfg(test)]
type OpenStep = Option<Box<dyn Fn(&Path)>>;
#[cfg(test)]
thread_local! {
    static AFTER_OPEN: std::cell::RefCell<OpenStep> = const { std::cell::RefCell::new(None) };
}

/// Runs a test's step set in `AFTER_OPEN` for the place `place`; outside
/// the tests, nothing.
fn after_open(place: &Path) {
    #[cfg(test)]
    AFTER_OPEN.with(|step| {
        if let Some(step) = step.borrow().as_ref() {
            step(place);
        }
    });
    #[cfg(not(test))]
    let _ = place;
}

// A test's stand-in for the link count a file system reports for the places
// the plan holds ([`link_count`]): a file system that counts no links for
// a live place.
#[cfg(test)]
thread_local! {
    static LINKS_REPORTED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The link count of the place `m` describes, as its file system reports
/// it ([`no_name_left`]); in a test, `LINKS_REPORTED` where one is set.
fn link_count(m: &fs::Metadata) -> u64 {
    #[cfg(test)]
    if let Some(n) = LINKS_REPORTED.with(std::cell::Cell::get) {
        return n;
    }
    std::os::unix::fs::MetadataExt::nlink(m)
}

/// Whether the place SAM opened (`opened`, what its handle says) has no
/// name left: no link counted, and not that very place (its device and
/// inode) at `name`, where SAM opened it. A file system that counts no
/// links for a live place (some FUSE file systems may) still has it at its
/// name.
fn no_name_left(opened: &fs::Metadata, name: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let same = |now: fs::Metadata| (now.dev(), now.ino()) == (opened.dev(), opened.ino());
    link_count(opened) == 0 && !fs::symlink_metadata(name).is_ok_and(same)
}

/// Completes what SAM's helper checks at each cover ([`Args::cover`]) once
/// every mount is noted, from the order Bubblewrap makes them: the last
/// mount before the cover at or above the folder that holds it decides
/// what the sandbox shows at that folder.
/// - A bind of a place SAM judged and holds ([`Args::bind_held`]; the home,
///   the app's own home kept between starts, a user folder, an extra
///   folder, a folder SAM pins, one of SAM's own binds): the folder is
///   opened below the very folder SAM holds for that bind, without
///   following any link, so it is found as that bind's decision took it
///   (the links that hold the home count as its real place, a key folder
///   kept as a link is covered where the link leads), and its device and
///   inode are recorded; its handle is held like the bind's. Below a bind
///   of a place onto itself, SAM's decision found that folder where the
///   sandbox shows it: a link on the way there now, or that folder gone,
///   stops the start, naming it, since the cover would land elsewhere and
///   the place it hides would stay visible. Below a bind of another place
///   (the app's own home kept between starts at the home, a bind of SAM's
///   own at another path) the decision looked at the computer's place of
///   that name, never at the bound folder: a folder not there yet there
///   (`.config` on the app's first start) is one Bubblewrap would make on
///   disk, where a running copy of the app can write, so SAM makes it
///   itself, below the very folder it holds, following no link, and
///   records it as any other, so a swap for another folder ends the start.
///   A link on the way in the app's own home (`own`, bound at the home) is
///   the app's own: the start stops right here, naming that link in the
///   home SAM keeps for the app with the words SAM's look at the places
///   Bubblewrap makes there uses (sam-runner's `refuse_planted_links`,
///   owner decision of 2026-11-30), so a link kept there only while SAM
///   takes the folder, and a real folder put back before that look, end
///   the start too ([`Args::own_links`]). A link below a bind of SAM's own
///   at another path stops the start, naming the folder.
/// - An empty folder of the sandbox's own (`--tmpfs`), or no mount at all
///   (the folders Bubblewrap makes itself on the way to another mount): no
///   program outside the sandbox can change that folder, so the cover's
///   kind, its mount and the way to it without a link are checked, where
///   SAM can tell that the sandbox reaches it without a link
///   ([`reached_without_link`]), and no folder is named.
/// - Anything else (a bind SAM does not check, `/dev`, an overlay, the
///   person's own raw arguments): SAM cannot tell what the sandbox shows
///   there, and checked, the cover would end every such start, so it stays
///   unchecked, as before.
///
/// While SAM only counts the places ([`Args::count_only`]) nothing is opened
/// (the binds' handles were given back at once): the record then names no
/// folder, and only the count is used.
fn settle_covers(a: &mut Args, home: &Path, own: &Path) {
    use sam_core::place_check::{self, Expect};
    for i in 0..a.mounts.len() {
        let Some(cover) = a.mounts[i].cover else {
            continue;
        };
        let at = a.mounts[i].at.clone();
        let Some(folder) = at.parent() else {
            continue;
        };
        let before = &a.mounts[..i];
        let shows = before.iter().rev().find(|m| folder.starts_with(&m.at));
        let (parent, handle) = match shows {
            Some(m) if m.cover.is_none() && m.held.is_some() => {
                match m.held.as_ref().and_then(|h| h.handle.as_ref()) {
                    // Counting only.
                    None => (None, None),
                    Some(h) => {
                        let rel = folder.strip_prefix(&m.at).unwrap_or(Path::new(""));
                        let opened = if rel.as_os_str().is_empty() {
                            h.try_clone()
                        } else if m.onto_itself {
                            place_check::open_folder_beneath(h, rel)
                        } else {
                            place_check::make_folders_beneath(h, rel)
                        };
                        match opened.and_then(|fd| place_check::identity(&fd).map(|id| (fd, id))) {
                            Ok((fd, id)) => (Some(id), Some(fd)),
                            Err(e)
                                if !m.onto_itself
                                    && m.at == home
                                    && e.raw_os_error() == Some(ELOOP) =>
                            {
                                // The first part of the way that is a link,
                                // where it lies in the app's own home. Never
                                // one of SAM's own links from an earlier
                                // start (`--symlink`, at a user folder's
                                // name): such a link on the way to a cover's
                                // folder also lies on the way to the cover
                                // itself, a place Bubblewrap makes in that
                                // home, where SAM's look at those places
                                // (sam-runner's `refuse_planted_links`)
                                // stops at every link but the place itself,
                                // SAM's own as well, with these words. So
                                // this stop adds none.
                                after_eloop();
                                let mut way = PathBuf::new();
                                let mut link = None;
                                for part in rel.components() {
                                    way.push(part);
                                    let opened = place_check::open_folder_beneath(h, &way);
                                    if opened.is_err_and(|e| e.raw_os_error() == Some(ELOOP)) {
                                        link = Some(way.clone());
                                        break;
                                    }
                                }
                                match link {
                                    Some(link) => a.own_links.push(own.join(link)),
                                    // Gone again while SAM looked for it: a
                                    // place that changed while the start was
                                    // prepared, which trying again clears,
                                    // named where it lies in the app's own home.
                                    None => a.swapped.push(own.join(rel)),
                                }
                                continue;
                            }
                            // The folder that holds the cover is gone since
                            // SAM decided to hide a place in it.
                            Err(e) if e.raw_os_error() == Some(ENOENT) => {
                                a.covers_gone.push(folder.to_path_buf());
                                continue;
                            }
                            Err(e) => {
                                a.changed.push((folder.to_path_buf(), e));
                                continue;
                            }
                        }
                    }
                }
            }
            Some(m) if m.shows != Shows::Empty => continue,
            _ if reached_without_link_after(before, &a.links, home, &at) => (None, None),
            _ => continue,
        };
        a.mounts[i].held = Some(Held {
            place: sam_core::sandbox::CheckedPlace {
                at,
                expect: Expect::CoveredIn { parent, cover },
                filesystem: 0,
                folder: cover == Cover::Tmpfs,
            },
            handle,
        });
    }
}

/// Bind a whitelisted host path read-only, plus the targets of symlinks
/// that point outside it (the path itself, or entries one level inside).
/// Example: `/usr/share/X11/xkb -> /usr/share/xkeyboard-config-2`; without
/// the target, xkbcommon finds no keymaps and GTK/Electron abort.
fn ro_follow(a: &mut Args, path: &Path) {
    a.ro(path);
    for t in followed_targets(path) {
        if !a
            .v
            .windows(2)
            .any(|w| w[0] == "--ro-bind-try" && Path::new(&w[1]) == t)
        {
            a.ro(&t);
        }
    }
}

/// The targets of links [`ro_follow`] binds besides `path`: where `path`
/// leads if it is a link, or where each link directly in the folder
/// `path` leads outside it, each one [`may_follow`] lets through.
fn followed_targets(path: &Path) -> Vec<PathBuf> {
    let Ok(md) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    if md.file_type().is_symlink() {
        targets.extend(fs::canonicalize(path).ok());
    } else if md.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_symlink()) {
                    if let Ok(t) = fs::canonicalize(e.path()) {
                        if !t.starts_with(path) {
                            targets.push(t);
                        }
                    }
                }
            }
        }
    }
    targets.retain(|t| fs::metadata(t).is_ok_and(|m| may_follow(t, m.file_type())));
    targets
}

/// Whether the target `t` of a link found in /etc may be shown as well:
/// only shared data and settings (/usr/lib and /usr/bin are shown
/// already), and only plain files and folders. In /run only plain files
/// (`resolv.conf` → /run/NetworkManager/resolv.conf). Never a socket or a
/// device: Debian's `/etc/alternatives/php-fpm.sock` points to the PHP
/// server's socket in /run/php, and every app's sandbox showed it (found
/// by a test on CI, 2026-11-19).
fn may_follow(t: &Path, kind: fs::FileType) -> bool {
    if t.starts_with("/run") {
        return kind.is_file();
    }
    (t.starts_with("/usr/share") || t.starts_with("/etc")) && (kind.is_file() || kind.is_dir())
}

/// Small helper scripts placed at `/run/sam/bin` (first on `$PATH`):
/// `xdg-open` and friends ask the desktop portal to open links and files
/// **outside** the sandbox, in the user's normal browser or app, instead of
/// starting a second, empty browser inside it.
pub const OPEN_SHIM: &str = r#"#!/bin/sh
# SAM: open URLs and files outside the sandbox via the desktop portal.
# Local files go through OpenURI.OpenFile with a file descriptor, so the
# host opens exactly this file (a path inside the sandbox means something
# else on the host). URLs go through OpenURI.OpenURI.
target="$1"
[ -n "$target" ] || { echo "usage: $(basename "$0") URL|FILE" >&2; exit 1; }
case "$target" in
  file://*) target="${target#file://}" ;;
esac
if [ "$(basename "$0")" = xdg-email ] && [ "${target#mailto:}" = "$target" ] && [ ! -e "$target" ]; then target="mailto:$target"; fi
if [ -e "$target" ]; then
  if command -v python3 >/dev/null 2>&1 && python3 - "$target" <<'PY' 2>/dev/null; then exit 0; fi
import os, sys
from gi.repository import Gio, GLib
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC)
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
bus.call_with_unix_fd_list_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
    "org.freedesktop.portal.OpenURI", "OpenFile", GLib.Variant("(sha{sv})", ("", 0, {})), None, 0, -1,
    Gio.UnixFDList.new_from_array([fd]), None)
PY
  echo "sam: cannot open $target outside the sandbox (needs python3-gobject in the host system)" >&2
  exit 3
fi
# Web and mail links open in the person's browser or mail program; any
# other kind (steam://, vscode://, a program's own scheme) starts whatever
# program handles it, so the portal asks first, with its app chooser.
case "$target" in
  http://*|https://*|mailto:*) gopts="@a{sv} {}"; bopts="0" ;;
  *) gopts="{'ask': <true>}"; bopts="1 ask b true" ;;
esac
if command -v gdbus >/dev/null 2>&1 && gdbus call --session --dest org.freedesktop.portal.Desktop \
     --object-path /org/freedesktop/portal/desktop --method org.freedesktop.portal.OpenURI.OpenURI \
     "" "$target" "$gopts" >/dev/null 2>&1; then exit 0; fi
# shellcheck disable=SC2086
if command -v busctl >/dev/null 2>&1 && busctl --user call org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop \
     org.freedesktop.portal.OpenURI OpenURI 'ssa{sv}' "" "$target" $bopts >/dev/null 2>&1; then exit 0; fi
echo "sam: could not open $target: the desktop portal is not reachable (session D-Bus off?)" >&2
exit 3
"#;
pub const OPEN_SHIM_NAMES: &[&str] = &[
    "xdg-open",
    "xdg-email",
    "kde-open",
    "kde-open5",
    "kde-open6",
    "gnome-open",
    "sensible-browser",
    "x-www-browser",
    "www-browser",
];

/// The system every sandbox SAM builds rests on, after `/usr`: the
/// top-level links and folders (`/lib` → `usr/lib` …), the library folders
/// the system's loader searches outside /usr, and the basic files of /etc.
/// Shared by the apps' sandbox and the helpers SAM holds in a sandbox of
/// their own (the sound relay), so both see the same system on every
/// distribution.
fn common_system(a: &mut Args, host: &HostInfo) {
    for d in ["/bin", "/sbin", "/lib", "/lib64", "/lib32"] {
        mirror(a, d);
    }
    // Library folders the system's loader searches outside /usr (CUDA in
    // /opt/cuda/lib64, /usr/local/lib): /etc/ld.so.cache points there,
    // and SAM's analysis counts libraries found there as present.
    for d in &host.extra_lib_dirs {
        a.ro(d);
    }
    for e in ETC_BASE {
        ro_follow(a, &Path::new("/etc").join(e));
    }
    // openSUSE (and others following the "hermetic /usr" idea) keep the
    // vendor defaults of these files in /usr/etc and leave /etc for the
    // administrator's changes; glibc reads them from there. Only these
    // files, never all of /usr/etc (contract etc-identity-and-names).
    for e in [
        "nsswitch.conf",
        "services",
        "protocols",
        "gai.conf",
        "host.conf",
    ] {
        ro_follow(a, &Path::new("/usr/etc").join(e));
    }
}

/// The system part of a sandbox for one of SAM's own helpers (the sound
/// relay): `/usr` read-only and [`common_system`]. Nothing of the home, of
/// SAM's folders or of the devices; the caller adds what the helper needs.
pub fn helper_system_args(host: &HostInfo) -> Vec<String> {
    let mut a = Args::default();
    a.op2("--ro-bind", "/usr", "/usr");
    common_system(&mut a, host);
    a.v
}

/// Replicate a top-level path from the host: symlink stays a symlink,
/// a real directory is bound read-only.
fn mirror(a: &mut Args, path: &str) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            if let Ok(t) = fs::read_link(path) {
                a.op2("--symlink", t, path);
            }
        }
        Ok(m) if m.is_dir() => a.ro(path),
        _ => {}
    }
}

impl Bubblewrap {
    fn runtime_dir(ctx: &LaunchContext) -> String {
        format!("/run/user/{}", ctx.host.uid)
    }
}

/// Where the sandbox shows the host's files: every grant (the home, the
/// user folders, extra folders, opened files, SAM's own binds), as the
/// paths they are mounted at, and whether each is writable, as a start's
/// plan decided them ([`StartPlan`]). The checks below ask "is this host
/// path visible, and writable?" through it, comparing resolved paths:
/// Bubblewrap follows links, so comparing path text missed a grant of
/// `/data` when `/home` is a link to `/data/home` (regression, audit
/// S-F3).
#[derive(Debug, Clone)]
pub struct Views {
    grants: Vec<(PathBuf, bool)>,
}

#[cfg(test)]
impl Views {
    /// Every grant of a plan decided for `ctx` alone, including files
    /// opened with the app and SAM's binds.
    fn of(ctx: &LaunchContext) -> Views {
        StartPlan::decide(ctx, plan::Mode::Look).views
    }

    /// The grants of the permissions alone, as a plan decided for `ctx`
    /// alone takes them: the home, the user folders and extra folders
    /// (what the files opened with the app are judged against).
    fn base(ctx: &LaunchContext) -> Views {
        StartPlan::decide(ctx, plan::Mode::Look).base
    }
}

/// Where the app reaches host path `p` inside a sandbox, one part after
/// the other as Linux reads a path ([`Views::reached_through`]): a link the
/// sandbox makes itself (`made`: its target at a place) is followed
/// wherever it lies, and a link of the computer where a grant shows the
/// folder it lies in (`grant`: the place of the deepest grant that shows a
/// place) (a grant's own place is a mount point inside, never a link).
/// `None` when the way ends outside what the sandbox shows, or loops. The
/// plan's views and the indexed answers of a check
/// ([`answers::Lookup`]) ask this one walk, each finding the link and the
/// grant at a place in its own way.
pub(crate) fn follow<'m, 'g>(
    p: &Path,
    made: impl Fn(&Path) -> Option<&'m PathBuf>,
    grant: impl Fn(&Path) -> Option<&'g Path>,
) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    // The parts still to read, the next one last.
    let mut todo: Vec<OsString> = Vec::new();
    let add = |todo: &mut Vec<OsString>, path: &Path| {
        for c in path.components().rev() {
            match c {
                Component::Normal(n) => todo.push(n.to_os_string()),
                Component::ParentDir => todo.push("..".into()),
                _ => {}
            }
        }
    };
    add(&mut todo, p);
    let mut at = PathBuf::from("/");
    // As many links as Linux follows in one path.
    let mut links = 0;
    while let Some(c) = todo.pop() {
        if c == ".." {
            at.pop();
            continue;
        }
        at.push(&c);
        let own = made(&at);
        let inside = grant(&at).is_some_and(|g| at != g);
        if own.is_none() && !inside {
            continue;
        }
        if let Some(target) = own.cloned().or_else(|| fs::read_link(&at).ok()) {
            links += 1;
            if links > 40 {
                return None;
            }
            at.pop();
            if target.is_absolute() {
                at = PathBuf::from("/");
            }
            add(&mut todo, &target);
        }
    }
    grant(&at).is_some().then_some(at)
}

impl Views {
    /// The deepest grant that shows `p`, if any (a later, deeper mount wins).
    fn grant_of(&self, p: &Path) -> Option<&(PathBuf, bool)> {
        self.grants
            .iter()
            .filter(|(g, _)| p.starts_with(g))
            .max_by_key(|(g, _)| g.components().count())
    }

    pub fn visible(&self, p: &Path) -> bool {
        self.grant_of(p).is_some()
    }

    pub fn writable(&self, p: &Path) -> bool {
        self.grant_of(p).is_some_and(|(_, rw)| *rw)
    }

    /// Whether the sandbox shows `p`, or anything inside it.
    fn shows_any_of(&self, p: &Path) -> bool {
        self.visible(p) || self.grants.iter().any(|(g, _)| g.starts_with(p))
    }

    /// Every place in the sandbox where host path `p` is shown: its own path,
    /// its resolved one and, for a grant kept behind a link (the home, when
    /// `/home/u` is a link to `/data/u`), the resolved one under the grant's
    /// own name, where the sandbox mounts it. A link naming the home's real
    /// path (`~/.config` to `/data/u/dots/config`) leads nowhere inside, yet
    /// the app reaches its target as `/home/u/dots/config`: without that
    /// place autostart there stayed writable and a linked key folder shown
    /// (review of SB-6 and SB-2).
    pub fn seen_at(&self, p: &Path) -> Vec<PathBuf> {
        let real = resolve(p);
        let mut cands = vec![p.to_path_buf(), real.clone()];
        for (g, _) in &self.grants {
            let rg = resolve(g);
            if rg != *g {
                if let Ok(rel) = real.strip_prefix(&rg) {
                    cands.push(g.join(rel));
                }
            }
        }
        let mut out = Vec::new();
        for c in cands {
            if self.visible(&c) && !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }

    /// Where the app reaches host path `p` inside the sandbox, one part
    /// after the other as Linux reads a path: a link is followed where a
    /// grant shows the folder it lies in (a grant's own place is a mount
    /// point inside, never a link). `None` when the way ends outside what
    /// the sandbox shows, or loops.
    fn reached_at(&self, p: &Path) -> Option<PathBuf> {
        self.reached_through(p, &[])
    }

    /// [`Views::reached_at`] with the links the sandbox makes itself
    /// (`made`: where each lies and its target as the link holds it, such
    /// as a user folder's link where the app looks for it in a private
    /// home): such a link is followed wherever it lies, since the sandbox
    /// puts it there whatever the computer holds at that name.
    fn reached_through(&self, p: &Path, made: &[(PathBuf, PathBuf)]) -> Option<PathBuf> {
        follow(
            p,
            |at| made.iter().rev().find(|(l, _)| l == at).map(|(_, t)| t),
            |at| self.grant_of(at).map(|(g, _)| g.as_path()),
        )
    }

    /// The places to mount on to cover host path `p` inside the sandbox:
    /// every place the app reaches it ([`Views::seen_at`], with links
    /// followed as the app follows them). None of them is or leads through
    /// a link: Bubblewrap refuses to mount on a link, or through one that
    /// leads nowhere inside, so `~/.config` as a link stopped every start
    /// with the whole home granted; and a pin through a relative one landed
    /// on the folder it points to, writable over a read-only grant
    /// (security review 2026-11-23, SB-6).
    fn mount_points(&self, p: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for c in self.seen_at(p) {
            if let Some(r) = self.reached_at(&c) {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
        out
    }

    /// Where SAM binds `target`, the place a link at a font or theme
    /// place leads to (links resolved), read-only: every place the app
    /// reaches it ([`Views::mount_points`]) that lies strictly inside a
    /// writable grant, never on the grant's own place, the home or a folder
    /// above it. The bind only takes write access away; it shows nothing a
    /// grant does not show. With a read-only home, an extra writable
    /// `~/dotfiles` and your own link `~/.config/fontconfig` to
    /// `dotfiles/fontconfig`, the app cannot change the link, yet it could
    /// write the font settings there that programs outside the sandbox
    /// load.
    ///
    /// None where a place SAM would bind the target at has a name that is
    /// not valid text (always so for a target by such a name, since each
    /// place is the target under one of its names): Bubblewrap cannot be
    /// given such a name, and
    /// stopping the start instead let anyone who can write next to the
    /// target (another app with the whole home writable) stop every start
    /// with a planted link. The link is then only named, as every other
    /// skipped link, the start runs, and no note says the target is kept
    /// read-only ([`sam_core::places::GrantsShown::keeps_read_only`]
    /// answers alike).
    fn read_only_targets(&self, home: &Path, target: &Path) -> Vec<PathBuf> {
        let real_home = resolve(home);
        let out: Vec<PathBuf> = self
            .mount_points(target)
            .into_iter()
            .filter(|m| {
                !(home.starts_with(m) || real_home.starts_with(m))
                    && self.grant_of(m).is_some_and(|(g, rw)| *rw && g != m)
            })
            .collect();
        if out.iter().any(|m| m.to_str().is_none()) {
            return Vec::new();
        }
        out
    }
}

/// Where SAM binds a place of the home it shows on its own
/// ([`sam_core::places::OwnBind::Bind`]), read-only: wherever the app
/// reaches it through a grant ([`Views::mount_points`], never on a link),
/// also at the home's real place when an extra folder is recorded there
/// (`/data/u/.config` with `/home/u` a link to `/data/u`), and at its name
/// when no grant shows that name (the sandbox's own home, where the app
/// looks for it).
fn own_mount_points(views: &Views, named: &Path) -> Vec<PathBuf> {
    let mut out = views.mount_points(named);
    if !views.visible(named) && !out.iter().any(|m| m == named) {
        out.push(named.to_path_buf());
    }
    out
}

/// Why a user folder (Documents, Downloads, …) is not shown.
#[derive(Debug, Clone, PartialEq)]
enum NotShown {
    Missing,
    /// It is the home, a folder above it, a system folder, a credential
    /// store, a start place or one of SAM's folders.
    Refused(PathBuf),
    /// It is a folder in `/tmp` where programs outside the sandbox listen.
    Sockets(PathBuf),
    /// The way to it (the first path) holds a link (the second) in a
    /// folder the app can change, which the app could have put there.
    Link(PathBuf, PathBuf),
    /// Its way (as `user-dirs.dirs` names it) leads through a link the app
    /// could have planted, or to where programs outside the sandbox listen
    /// ([`sam_core::places::user_folder_left_out`]).
    LeftOut(PathBuf, sam_core::places::LeftOut),
    /// Only "your files" grants it, and the rule for passwords, keys and
    /// SAM's folders leaves it out: it is,
    /// holds or lies in a place where passwords, keys, other programs'
    /// settings or SAM's own folders are kept
    /// ([`sam_core::places::files_user_folder_rule`]).
    Files(PathBuf, sam_core::places::TopEntry),
}

/// A granted user folder as it is bound: where `user-dirs.dirs` says it is,
/// with links resolved (what the app sees, as for extra folders). Never a
/// place that would show more than the folder: `user-dirs.dirs` is a plain
/// text file, and a line like `XDG_DOCUMENTS_DIR="/"` or one pointing at a
/// link to `/home` granted the whole computer or every home, without the
/// protections inside (audit S-F11). The same place the list of what a
/// start shows takes ([`sam_core::places::user_folder_place`]), which
/// decides about SAM's folders by name, and never in SAM's folders.
///
/// Nor one reached through a link the app could have put there, in a
/// folder this start lets it change
/// ([`sam_core::places::user_folder_link_the_app_can_change`]): with the
/// whole home writable, `ln -s /tmp ~/Downloads` in one start showed the
/// host's `/tmp` in the next. Nor a folder in `/tmp` where programs outside
/// the sandbox listen, which also the person may have set.
///
/// Nor one whose way leads through a link the app could have planted out
/// of what it is shown, also in a folder only this start shows writable,
/// nor one that leads to where programs outside the sandbox listen
/// ([`sam_core::places::user_folder_left_out`]): with `~/Sync` writable
/// and `XDG_DOCUMENTS_DIR` set to `~/Sync/Documents`, not made yet, the
/// app made it a link to `/tmp/tmux-1000`, and the next start bound the
/// host's tmux sockets over the sandbox's own `/tmp`. Each rule refuses
/// on its own, so the folder is shown only where both let it.
///
/// Where both rules refuse a folder, the rule for planted links and
/// listening programs decides what the start says ([`NotShown::LeftOut`]):
/// its note names the danger (a link to where programs outside the sandbox
/// listen) or the link and that it leads out of what the home shows, and
/// tells the person how to show the folder if they made the link
/// themselves. The note for a link the app can change
/// ([`NotShown::Link`]) is left for the links only that rule refuses: in
/// a folder the app can change, to a place the home shows anyway.
///
/// Decided once per start, by its plan ([`StartPlan::decide`]), with SAM's
/// folders `sams` and what the start adds to its permissions `this`, which
/// the plan works out once too.
fn user_dir_in(
    ctx: &LaunchContext,
    key: &str,
    sams: &[PathBuf],
    this: &sam_core::places::ThisStart,
) -> std::result::Result<PathBuf, NotShown> {
    let dir = ctx.host.xdg_dir(key).ok_or(NotShown::Missing)?;
    // In the order the app page asks too, so it names the folder with the
    // words of the launch note ([`sam_core::places::user_folder_refused`]).
    match sam_core::places::user_folder_refused(&ctx.permissions, &ctx.host, key, this) {
        Some(UserFolderRefused::LeftOut(why)) => {
            return Err(NotShown::LeftOut(dir.to_path_buf(), why))
        }
        Some(UserFolderRefused::Link(link)) => return Err(NotShown::Link(dir.to_path_buf(), link)),
        Some(UserFolderRefused::Sockets) => return Err(NotShown::Sockets(dir.to_path_buf())),
        Some(UserFolderRefused::Files(rule)) => {
            return Err(NotShown::Files(dir.to_path_buf(), rule))
        }
        None => {}
    }
    match sam_core::places::user_folder_place(dir, &ctx.host.home) {
        Some(real) if !sam_core::places::inside_sams_folders(&real, sams) => Ok(real),
        _ => Err(NotShown::Refused(dir.to_path_buf())),
    }
}

/// [`user_dir_in`] for a start of `ctx` alone.
#[cfg(test)]
fn user_dir(ctx: &LaunchContext, key: &str) -> std::result::Result<PathBuf, NotShown> {
    let sams = sams_folders(ctx);
    user_dir_in(ctx, key, &sams, &this_start_with(ctx, &sams))
}

/// What the start says about the user folder `key` that it does not show;
/// `write`: the folder is set to read/write.
fn user_folder_note(key: &str, why: &NotShown, write: bool) -> String {
    match why {
        NotShown::Missing => sam_core::i18n::trf(
            "{key} folder does not exist on the host; not bound",
            &[("key", &key)],
        ),
        NotShown::Refused(dir) => sam_core::i18n::trf(
            "{key} folder is set to {path}, which shows more than a user folder (the home, a folder above it, a system or SAM folder, or a protected place); not bound",
            &[("key", &key), ("path", &dir.display())],
        ),
        // The words the app page and `sam-jail info` take as well.
        NotShown::Sockets(dir) => refused_note(key, dir, UserFolderRefused::Sockets, write),
        NotShown::Link(dir, link) => {
            refused_note(key, dir, UserFolderRefused::Link(link.clone()), write)
        }
        NotShown::LeftOut(dir, why) => {
            refused_note(key, dir, UserFolderRefused::LeftOut(why.clone()), write)
        }
        NotShown::Files(dir, rule) => {
            refused_note(key, dir, UserFolderRefused::Files(rule.clone()), write)
        }
    }
}

/// [`sam_core::places::user_folder_refused_note`].
fn refused_note(key: &str, dir: &Path, why: UserFolderRefused, write: bool) -> String {
    sam_core::places::user_folder_refused_note(key, dir, &why, write)
}

/// Whether the whole home, mounted at `home`, already shows the user folder
/// that really is at `real` exactly at its own access (`rw`): the deepest
/// grant above it is the home (as named, or as reached when the home is
/// kept behind a link), at that same access. Then the folder needs no
/// mount of its own; otherwise it gets one (read-only in a writable home,
/// writable in a read-only one, below another grant, or outside the home),
/// so the mounts give the answer the views give (the plan's views record
/// every granted user folder at its own access).
fn home_shows_exactly(views: &Views, home: &Path, real: &Path, rw: bool) -> bool {
    let real_home = resolve(home);
    let above = |g: &Path| real.starts_with(g) || (g == home && real.starts_with(&real_home));
    views
        .grants
        .iter()
        .filter(|(g, _)| g != real && above(g))
        .max_by_key(|(g, _)| g.components().count())
        .is_some_and(|(g, g_rw)| g == home && *g_rw == rw)
}

/// SAM's own folders in this start: where this SAM keeps its own
/// (`ctx.sam_dirs`) and the folders named like them (`~/.config/sam`,
/// `~/.local/share/sam`, also under `XDG_CONFIG_HOME` and `XDG_DATA_HOME`)
/// that count as SAM's for what this start shows
/// ([`sam_core::places::sams_folders`]): hidden wherever a grant would
/// show them, links followed, unless hiding one would cover too much (the
/// home, or a link to a folder of which the start shows only parts).
/// Decided here from the start itself, so no caller can leave out a
/// folder by those names (always hidden by name before), and SAM's
/// sandbox check and a terminal app's start line take the same list
/// (independent reviews of decision 9).
pub fn sams_folders(ctx: &LaunchContext) -> Vec<PathBuf> {
    let mut shown = sam_core::places::shown_folders(&ctx.permissions, &ctx.host);
    // SAM's own binds count as showing what they hold: a folder by those
    // names that one of them shows stays hidden.
    shown.extend(ctx.extra_binds.iter().map(|(h, _, _)| resolve(h)));
    sam_core::places::sams_folders(&ctx.host.home, &ctx.sam_dirs, &shown)
}

/// Why this start leaves out the extra read-only folder `c` (as the
/// person wrote it), if it does: reached through a link the app could have
/// planted, out of what it is shown, or through a link to where programs
/// outside the sandbox listen ([`sam_core::places::linked_place_left_out`]).
/// With the whole home writable, an extra folder not made yet was turned
/// into a link to `/tmp/tmux-1000` in one start, and the next start bound
/// the host's tmux sockets. Decided once per start, by its plan, with what
/// the start adds to its permissions `this`.
fn read_grant_left_out_with(
    ctx: &LaunchContext,
    c: &str,
    this: &sam_core::places::ThisStart,
) -> Option<sam_core::places::LeftOut> {
    sam_core::places::linked_place_left_out(
        &ctx.permissions,
        &ctx.host,
        &expand_home(c),
        false,
        this,
    )
}

/// [`read_grant_left_out_with`] for a start of `ctx` alone.
#[cfg(test)]
fn read_grant_left_out(ctx: &LaunchContext, c: &str) -> Option<sam_core::places::LeftOut> {
    read_grant_left_out_with(ctx, c, &this_start(ctx))
}

/// [`this_start_with`] for a start of `ctx` alone.
#[cfg(test)]
fn this_start(ctx: &LaunchContext) -> sam_core::places::ThisStart {
    this_start_with(ctx, &sams_folders(ctx))
}

/// What this start adds to its permissions for the binds SAM makes where
/// their links lead ([`sam_core::places::ThisStart`]), with SAM's folders
/// `sams` of this start; decided once per start, by its plan:
/// - the folders it shows writable besides them, as the extra writable
///   folders' decision counts them: SAM's writable binds and, when opened
///   files are writable, every
///   folder opened with the app, judged against no grant at all (a folder
///   another grant already shows counts too, which leaves out more, never
///   less; judged against the grants, they would depend on this answer);
/// - SAM's runtime folders: this start's own (`<base>/<app>/<start>`) and
///   the two folders above it that hold every app's and every start's,
///   never a folder at the top of the computer (`/tmp`) or one that holds
///   the home;
/// - SAM's own folders `sams`, which "your files" never shows.
///
/// The plan adds the places outside the home that "your files" shows
/// writable where a link at the top of the home leads, once it has decided
/// them (`StartPlan::decide`).
fn this_start_with(ctx: &LaunchContext, sams: &[PathBuf]) -> sam_core::places::ThisStart {
    let mut writable: Vec<PathBuf> = ctx
        .extra_binds
        .iter()
        .filter(|(_, _, rw)| *rw)
        .map(|(h, _, _)| resolve(h))
        .collect();
    if ctx.permissions.filesystem.opened_files == Access::Rw {
        let none = Views { grants: Vec::new() };
        writable.extend(
            opened_paths_in(ctx, &none, sams)
                .into_iter()
                .map(|(p, _)| p),
        );
    }
    let homes = [ctx.host.home.clone(), resolve(&ctx.host.home)];
    let sam_runtime = ctx
        .runtime_dir
        .ancestors()
        .take(3)
        .filter(|a| a.components().count() > 2 && !homes.iter().any(|h| h.starts_with(a)))
        .map(Path::to_path_buf)
        .collect();
    sam_core::places::ThisStart {
        writable,
        sam_runtime,
        sams: sams.to_vec(),
        // Found by the plan's one listing of the top ("your files").
        hidden_links: Vec::new(),
    }
}

/// The places bound read-only that the views do not record (the fonts, the
/// font settings, the theme files), and every place bound writable below
/// the home, mounted after them where deeper: together they say where a
/// read-only bind is still the topmost mount ([`pins`]).
struct ReadOnlyBinds<'a> {
    places: &'a [PathBuf],
    writable_mounts: &'a [PathBuf],
}

/// Step 1 of the protections inside the shown parts of the real home: the
/// folders above protected places, above SAM's own folders (`sam_dirs`:
/// [`sams_folders`], with the folders that `SAM_CONFIG_DIR` and
/// `SAM_DATA_DIR` name) and above SAM's
/// own programs that the sandbox shows writable. Each becomes a mount point
/// of its own (bound onto itself, in the depth order of the other mounts),
/// so it cannot be renamed away together with the protection (`mv
/// ~/.local/share ~/.local/s2` moved SAM's records; regression, audit
/// S-F4). Each where the app reaches it, never through a link
/// ([`Views::mount_points`]): a link itself is no folder to pin, and a pin
/// through a relative one landed on the folder it points to, writable,
/// over a read-only grant (security review 2026-11-23, SB-6).
///
/// Also every folder above the place where a guard lands (`guarded`, SAM's
/// folders and programs, and a font or theme place SAM keeps read-only
/// behind a link in a folder the app cannot change): a protected place or credential store kept
/// through a link (dotfiles, `stow`) is guarded where the link leads, below
/// folders that are not above its name. Renamed (`mv ~/dotfiles ~/y`), the
/// guard moved along, and a new `~/dotfiles/bashrc` ran outside the sandbox
/// at the next shell while the link `~/.bashrc` stayed as it was (review
/// B2 S3, R50). A grant's own place is a mount point already.
///
/// Never where a place bound read-only that the views do not record
/// (`read_only.places`: the fonts, the font settings and the theme files,
/// each only where no writable place is bound after it at its own place)
/// is still the topmost mount: on it, or inside it with no place bound
/// writable (`read_only.writable_mounts`) between it and the folder. The
/// app cannot rename anything there, and a pin, bound after the read-only
/// bind at equal depth or deeper, made it writable (`~/.fonts` above an
/// extra read-only folder `~/.fonts/licensed` with the whole home
/// writable). Judged from what is mounted, not from the views: a writable
/// user folder inside `~/.fonts` that the writable home already shows
/// has no mount of its own, so the read-only bind still covers it. Inside
/// a place bound writable within such a place (`~/.fonts/work`) the app
/// can rename, so the folders there are pinned as everywhere: skipped on
/// or inside the whole place, a start file kept as a link into
/// `~/.fonts/work/dots` lost the pin of `dots`.
fn pins(
    home: &Path,
    views: &Views,
    guarded: &[PathBuf],
    sam_dirs: &[PathBuf],
    programs: &[PathBuf],
    read_only: &ReadOnlyBinds,
) -> Vec<PathBuf> {
    // The read-only bind is the topmost mount at `c`: it shows `c`, and no
    // place bound writable deeper than it does (mounted after it, by
    // depth). Judged from the mounts, never from the views: a writable
    // user folder inside `~/.fonts` that the writable whole home already
    // shows gets no mount of its own, so the read-only bind still covers
    // it, and a pin there made the font folder writable.
    let read_only_on_top = |c: &Path| {
        read_only.places.iter().any(|r| {
            c.starts_with(r)
                && !read_only
                    .writable_mounts
                    .iter()
                    .any(|g| g != r && g.starts_with(r) && c.starts_with(g))
        })
    };
    let mut pins: Vec<PathBuf> = Vec::new();
    let mut pin = |p: &Path| {
        for c in views.mount_points(p) {
            // Never `/` or one folder below it: those are not renamed.
            if views.writable(&c)
                && !read_only_on_top(&c)
                && c.components().count() > 2
                && fs::metadata(&c).is_ok_and(|m| m.is_dir())
                && !pins.contains(&c)
            {
                pins.push(c);
            }
        }
    };
    for d in protected_ancestors(home) {
        pin(&home.join(d));
    }
    // A grant's own place (the whole home above `~/.config/sam`) is a
    // mount point already, and not bound a second time.
    for d in sam_dirs {
        for anc in d.ancestors().skip(1) {
            if !views.grants.iter().any(|(g, _)| g == anc) {
                pin(anc);
            }
        }
    }
    // Also under the home's name when the home is kept behind a link
    // (`Views::seen_at`): SAM's own path names the real place.
    for p in programs {
        for anc in p.ancestors().skip(1) {
            pin(anc);
        }
    }
    for place in guarded.iter().chain(sam_dirs).chain(programs) {
        for c in views.mount_points(place) {
            for anc in c.ancestors().skip(1) {
                if !views.grants.iter().any(|(g, _)| g == anc) {
                    pin(anc);
                }
            }
        }
    }
    pins
}

/// The credential stores in the home that this start hides: the key
/// folders not given, and the other stores unless hidden files are, also
/// under `XDG_CONFIG_HOME` and `XDG_DATA_HOME` inside the home
/// ([`sensitive_places`]: with `XDG_CONFIG_HOME=~/cfg`, Git's passwords in
/// `~/cfg/git/credentials` stayed readable with the whole home).
/// "Given" counts only with the whole home
/// ([`FilesystemPerms::ssh_given`]): a switch stored "on" without it showed
/// the keys wherever a granted extra folder showed them, though the window
/// greys the switch out and the sandbox check expected them hidden.
fn masked_places(home: &Path, fsp: &FilesystemPerms) -> Vec<String> {
    let mut masks: Vec<String> = Vec::new();
    if !fsp.ssh_given() {
        masks.push(".ssh".into());
    }
    if !fsp.gnupg_given() {
        masks.push(".gnupg".into());
    }
    if !fsp.hidden_files_given() {
        masks.extend(sensitive_places(home));
    }
    masks
}

/// Every place in the home that [`guard_home`] guards in this start: the
/// protected places and the hidden credential stores.
fn guarded_places(home: &Path, fsp: &FilesystemPerms) -> Vec<PathBuf> {
    protected_places(home)
        .iter()
        .map(|p| home.join(p))
        .chain(masked_places(home, fsp).iter().map(|m| home.join(m)))
        .collect()
}

/// Step 3, after every mount: SAM's own programs (its AppImage file, the
/// `sam-jail-run` that menu entries run) read-only wherever the sandbox
/// shows them writable. Bound onto themselves, they can be neither
/// written nor renamed or deleted (a mount point), and the folders above
/// them are pinned (step 1): an app could otherwise put its own program in
/// their place, run unsandboxed at the next click on any menu entry
/// (security review 2026-11-23, SB-1). The same for the empty files SAM
/// made at its program names missing beside them
/// ([`prepare_program_names`]), so an app cannot put a program there, and
/// for a folder or anything else at such a name ([`programs_to_guard`]):
/// whatever is there, not only a file, so that it cannot be removed to
/// make room for a program. Each lock is checked by SAM's helper before
/// the app runs ([`Args::lock`]; the links that hold the home `home` count
/// as its real place).
fn guard_programs(a: &mut Args, programs: &[PathBuf], views: &Views, home: &Path) {
    for p in programs {
        for c in views.mount_points(p) {
            if views.writable(&c) && c.exists() {
                a.lock(&c, home);
            }
        }
    }
}

/// What step 2 of the protections ([`guard_home`]) does at one place the
/// sandbox shows a start place at ([`start_place_guards`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StartPlaceGuard {
    /// SAM's own folder by its name: hidden with an empty folder.
    Hide(PathBuf),
    /// A start place shown writable: locked read-only.
    Lock(PathBuf),
}

/// Step 2 of the protections, after every mount (a later mount covers an
/// earlier one: a grant of `/home` or `~/.local` after them showed `~/.ssh`
/// and made autostart writable again; regression, audit S-F2): start files
/// and menu entries read-only, SAM's own folders replaced by an empty
/// folder, and last the credential stores hidden, whatever kind of file
/// they are, at every place the sandbox shows them. Never a cover at a
/// place the start's rebuilt read-only home leaves out (`gone`,
/// [`StartPlan::rebuilt_left_out`]): nothing is there to hide, and the
/// cover would only make an empty place where the app finds none.
fn guard_home(
    a: &mut Args,
    home: &Path,
    fsp: &FilesystemPerms,
    views: &Views,
    sams: &[PathBuf],
    gone: &[PathBuf],
) {
    for guard in start_place_guards(home, views, sams) {
        match guard {
            // Checked by SAM's helper before the app runs ([`Args::cover`]).
            StartPlaceGuard::Hide(c) if !gone.contains(&c) => a.cover(Cover::Tmpfs, &c),
            StartPlaceGuard::Hide(_) => {}
            // Checked by SAM's helper before the app runs ([`Args::lock`]).
            StartPlaceGuard::Lock(c) => {
                a.lock(&c, home);
            }
        }
    }
    // The credential stores last: a later bind of a folder above one
    // covers the hiding. With `~/.git-credentials` a link into
    // `~/.config/git`, the protected place bound read-only after it showed
    // the real file again (mutation run 2026-11-23). Each checked by SAM's
    // helper before the app runs ([`Args::cover`]).
    for (c, cover) in store_covers(home, fsp, views) {
        if !gone.contains(&c) {
            a.cover(cover, &c);
        }
    }
}

/// What [`guard_home`] does at the start places, in its order: SAM's own
/// folders by their names hidden, every other start place the sandbox
/// shows writable locked.
fn start_place_guards(home: &Path, views: &Views, sams: &[PathBuf]) -> Vec<StartPlaceGuard> {
    let mut out = Vec::new();
    for prot in protected_places(home) {
        let path = home.join(&prot);
        // Never on a link (dotfiles kept elsewhere): what it points to is
        // locked, and the link itself is put back after the start if the
        // app replaces it (regression: with `~/.bashrc` a link and the
        // whole home granted, Bubblewrap refused and no app started; the
        // same with `~/.config` a link, SB-6).
        // SAM's own folders by name, also under `XDG_CONFIG_HOME` and
        // `XDG_DATA_HOME` (`~/cfg/sam`): an empty folder wherever the app
        // reaches them, links followed, when they are in this start's list
        // of SAM's folders (`sams`, [`sams_folders`]), which the sandbox
        // check and the start line read too. `~/cfg/sam` was only locked
        // read-only, so the app could read SAM's settings there; and with
        // every link taken for an ordinary start place, another SAM's
        // `~/.local/share/sam` kept as a link to `~/Sync/sam` showed its
        // settings with the whole home. One whose hiding would cover too
        // much (the home, or a planted link to a folder of which the start
        // shows only parts) is locked read-only like any protected place
        // (independent reviews of decision 9). Anything there that is not
        // a folder stays read-only too. A place that really is the home
        // (`~/.config/sam` planted as a link to it) is locked where the app
        // reaches it, which is the whole home: with the whole home
        // writable, the app sees it read-only, as the start's note, the
        // sandbox check and the app page say
        // ([`sam_core::places::protected_place_at_home`]).
        let hide = sams.contains(&path);
        for c in views.mount_points(&path) {
            if hide && c.is_dir() {
                out.push(StartPlaceGuard::Hide(c));
            } else if views.writable(&c) && c.exists() {
                out.push(StartPlaceGuard::Lock(c));
            }
        }
    }
    out
}

/// Where [`guard_home`] hides the credential stores this start hides
/// ([`masked_places`]), and with what: every place the sandbox shows one,
/// an empty folder over a folder and `/dev/null` over anything else.
fn store_covers(home: &Path, fsp: &FilesystemPerms, views: &Views) -> Vec<(PathBuf, Cover)> {
    let mut out = Vec::new();
    for m in masked_places(home, fsp) {
        let path = home.join(m);
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        // A link (dotfiles kept elsewhere, `stow`): hidden where it points,
        // also when only the folder it points into is granted (security
        // review 2026-11-23, SB-2: `~/.gnupg` a link to `~/Sync/gnupg` and
        // `~/Sync` granted showed the keys, writable).
        let mut places = views.mount_points(&path);
        if md.file_type().is_symlink() && views.visible(&path) {
            if let Ok(target) = fs::canonicalize(&path) {
                if !places.contains(&target) {
                    places.push(target);
                }
            }
        }
        for c in places {
            match fs::metadata(&c) {
                Ok(t) if t.is_dir() => out.push((c, Cover::Tmpfs)),
                // A file, and also a named pipe or a socket: `~/.netrc` as
                // a pipe a password manager feeds stayed readable
                // (mutation run 2026-11-23).
                Ok(_) => out.push((c, Cover::DevNull)),
                Err(_) => {}
            }
        }
    }
    out
}

/// Every place where today's protections of the home hide something in
/// this start, from the views `views` and SAM's folders `sams`: SAM's own
/// folders by their names ([`start_place_guards`]), the credential stores
/// and key folders this start hides ([`store_covers`]), and SAM's own
/// folders wherever a grant shows them ([`sams_hiding`]). The one
/// answer to "what does this start hide where", which the rebuilt
/// read-only home leaves out instead of covering
/// ([`StartPlan::rebuilt_left_out`]): no second list, no second rule for
/// what is a password file.
fn hidden_places(
    home: &Path,
    fsp: &FilesystemPerms,
    views: &Views,
    sams: &[PathBuf],
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let named = start_place_guards(home, views, sams)
        .into_iter()
        .filter_map(|g| match g {
            StartPlaceGuard::Hide(c) => Some(c),
            StartPlaceGuard::Lock(_) => None,
        });
    let stores = store_covers(home, fsp, views).into_iter().map(|(c, _)| c);
    let sams_shown = sams_hiding(views, sams).into_iter().flat_map(|(_, p)| p);
    for c in named.chain(stores).chain(sams_shown) {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// SAM's own folders `sams` that the sandbox shows, each with the places
/// where it hides that folder with an empty folder (the second hiding,
/// with the sockets): where the app reaches it, never through a link
/// ([`Views::mount_points`]: with `~/.config` a link to a place nothing
/// grants, the empty folder on `~/.config/sam` stopped every start with
/// the whole home granted; security review 2026-11-23, SB-6), and also
/// where a grant shows only something inside it (audit S-F13: a folder
/// granted inside SAM's moved folder was shown; no grant shows a folder
/// above that place, so the way there leads through no link inside). A
/// folder inside another hidden one is hidden with it, and one that is no
/// folder is not hidden here.
fn sams_hiding(views: &Views, sams: &[PathBuf]) -> Vec<(PathBuf, Vec<PathBuf>)> {
    let mut out = Vec::new();
    for d in sams {
        let nested = sams.iter().any(|o| o != d && d.starts_with(o));
        if nested || !d.is_dir() {
            continue;
        }
        let mut places = views.mount_points(d);
        for c in [d.clone(), resolve(d)] {
            if !views.visible(&c) && views.shows_any_of(&c) && !places.contains(&c) {
                places.push(c);
            }
        }
        out.push((d.clone(), places));
    }
    out
}

/// Files and folders named on the command line ("Open with", or typed in a
/// terminal: `hx notes.txt`, `hx .`), granted for this launch only, like a
/// document portal; `true` means writable (`filesystem.opened_files`).
/// With "No access" (`none`) nothing is granted this way.
/// Relative names count from the folder the app was started in.
///
/// Never granted this way: options (`-x`), a path
/// [`sam_core::places::RefusedForOpened`] refuses (docs/security.md,
/// *Files named on the command line*: the home or a folder above it, a
/// system folder, a key folder, a start place, a credential store,
/// `~/.config`, `~/.local` and the folders `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` name, as written, where it leads and at each link on its
/// way, also where a key folder, start place or credential store really
/// leads: one leading to the home or a folder above it refuses all of
/// it), anything inside SAM's own folders wherever they are; and a
/// folder also never when it holds such a place or the home, or lies
/// outside the home and the mounted drives. Each is judged on one walk,
/// and the path judged is the one bound: with `~/.bashrc` a link into
/// `~/dotfiles`, opening `~/dotfiles` would share the real start file
/// (audit D-M2, S-F13). Bubblewrap follows that path again when it
/// mounts it; a second program that swaps a part of the way for a link
/// in between ends the start before the app runs, as SAM's helper checks
/// each place bound this way first ([`Args::bind_held`], docs/security.md).
///
/// From a plan of its own ([`StartPlan::decide`], nothing opened), for a
/// question outside a start; a start reads its own plan
/// ([`opened_paths_of`]).
pub fn opened_paths(ctx: &LaunchContext) -> Vec<(PathBuf, bool)> {
    StartPlan::decide(ctx, plan::Mode::Look).opened
}

/// What the start of `plan` shows writable besides the home, the user
/// folders ([`writable_user_folders`]) and the extra writable folders
/// ([`writable_extra_folders`]), for Landlock, from the start's own plan
/// (the launcher's, never a second one): the files and folders opened with the app writable
/// ([`opened_paths`]), and what "your files" shows writable: each entry at
/// the top of the home (in a read-only whole home the only way to write
/// there) and each place outside the home where a link at the top leads.
/// Read from the permissions alone, Landlock refused a write the mount
/// allowed; read from a plan of its own, the top of the home was listed
/// twice per start.
pub fn writable_this_start(plan: &StartPlan) -> Vec<PathBuf> {
    let targets = plan
        .grants_from(Origin::Entry)
        .chain(plan.grants_from(Origin::EntryTarget))
        .filter(|g| g.writable && g.bound())
        .map(|g| g.dest.clone());
    plan.opened
        .iter()
        .filter(|(_, rw)| *rw)
        .map(|(p, _)| p.clone())
        .chain(targets)
        .collect()
}

/// Each user folder the start of `plan` shows writable, where the app
/// looks for it (`user-dirs.dirs`), for Landlock: the plan's one answer
/// ([`sam_core::places::user_folder_access`] with this start's SAM
/// folders, and [`user_dir_in`]), never worked out a second time from the
/// settings. Two set to one place at different access are both read-only
/// there; one only "your files" grants follows its rules.
pub fn writable_user_folders(ctx: &LaunchContext, plan: &StartPlan) -> Vec<PathBuf> {
    plan.user_folders
        .iter()
        .filter(|(_, acc, shown)| *acc == Access::Rw && shown.is_ok())
        .filter_map(|(key, _, _)| ctx.host.xdg_dir(key).map(Path::to_path_buf))
        .collect()
}

/// Each extra writable folder (`filesystem.custom_write`) that the start
/// of `plan` shows writable, at the place the sandbox shows it (where its
/// links lead, as the plan found it once), for Landlock: the plan's one
/// answer, never worked out a second time from the settings. None that the
/// start leaves out (reached through a link the app could have planted or
/// to where programs outside the sandbox listen, leading elsewhere than
/// where it led when the person granted it, inside SAM's own folders, or
/// below another folder granted read and write: the one the app can change
/// keeps its rule, one the start leaves out has none), and none that it
/// shows read-only (a start place). Read from the settings, each of them
/// got a rule at the path as written, which Landlock follows inside the
/// sandbox, also where the sandbox showed nothing writable, and one
/// reached through a link got its rule only at the link: where the sandbox
/// does not show that link, the app could not write in the folder the
/// sandbox showed writable.
pub fn writable_extra_folders(plan: &StartPlan) -> Vec<PathBuf> {
    plan.grants_from(Origin::ExtraWrite)
        .filter(|g| g.writable && g.bound())
        .map(|g| g.dest.clone())
        .collect()
}

/// The extra folders (`filesystem.custom_read`, then `custom_write`, as
/// the person wrote them) that this start shows the app, for what SAM
/// tells the person: one inside SAM's own folders is left out, as the
/// sandbox leaves it out (a writable one is not bound, a read-only one is
/// covered by the empty folder in place of SAM's). Listed anyway, a
/// terminal app's start line named a folder the app never sees
/// (independent review of decision 9). From a plan of its own, as
/// [`opened_paths`]; a start reads its own ([`shown_extra_folders_of`]).
pub fn shown_extra_folders(ctx: &LaunchContext) -> Vec<String> {
    shown_extra_folders_of(&StartPlan::decide(ctx, plan::Mode::Look))
}

/// [`shown_extra_folders`] as the start of `plan` decided them.
pub fn shown_extra_folders_of(plan: &StartPlan) -> Vec<String> {
    let reads = plan
        .grants_from(Origin::ExtraRead)
        .filter(|g| g.why == Why::Granted && !page_answers::read_covered_as_sams(plan, g));
    let writes = plan
        .grants_from(Origin::ExtraWrite)
        .filter(|g| !matches!(g.why, Why::InsideSam | Why::LeftOut(_) | Why::Moved(_)));
    reads.chain(writes).map(|g| g.written.clone()).collect()
}

/// The user folders (Documents, Downloads, …) that this start shows the
/// app, where the app looks for them (`user-dirs.dirs`), for what SAM tells
/// the person: every granted one the sandbox does not refuse
/// ([`user_dir_in`]: the home, a folder above it, a system or key folder, a
/// start place or one inside SAM's folders) and that is there to mount,
/// with or without the whole home, inside the home or outside it: with
/// "your files" every user folder counts as granted, and one that does not
/// exist is not named. From a plan of its own, as [`opened_paths`]; a
/// start reads its own ([`shown_user_folders_of`]).
pub fn shown_user_folders(ctx: &LaunchContext) -> Vec<PathBuf> {
    shown_user_folders_of(ctx, &StartPlan::decide(ctx, plan::Mode::Look))
}

/// [`shown_user_folders`] as the start of `plan` decided them.
pub fn shown_user_folders_of(ctx: &LaunchContext, plan: &StartPlan) -> Vec<PathBuf> {
    plan.user_folders
        .iter()
        .filter(|(_, _, shown)| shown.as_ref().is_ok_and(|real| real.exists()))
        .filter_map(|(key, _, _)| ctx.host.xdg_dir(key).map(Path::to_path_buf))
        .collect()
}

/// The files and folders opened with the app that the start of `plan`
/// shares, each writable or not ([`opened_paths`]).
pub fn opened_paths_of(plan: &StartPlan) -> &[(PathBuf, bool)] {
    &plan.opened
}

/// The files and folders named on the command line that the start of
/// `plan` does not share ([`withheld_opened_paths`]).
pub fn withheld_opened_paths_of(plan: &StartPlan) -> &[PathBuf] {
    &plan.withheld
}

/// [`opened_paths`] against the grants `views` worked out once for this
/// start, with SAM's folders `sams` of this start.
fn opened_paths_in(ctx: &LaunchContext, views: &Views, sams: &[PathBuf]) -> Vec<(PathBuf, bool)> {
    // "No access" shares nothing named on the command line, not even
    // read-only: it used to share like "Read-only", so the setting said
    // less than the sandbox gave.
    let rw = match ctx.permissions.filesystem.opened_files {
        Access::None => return Vec::new(),
        Access::Ro => false,
        Access::Rw => true,
    };
    shareable_paths_in(ctx, views, rw, sams)
}

/// The files and folders named on the command line that SAM would share
/// but does not, because files opened with the app are set to "No access"
/// (`filesystem.opened_files = "none"`): what the start line and the
/// launch log name, so that a person learns why the app cannot open the
/// file. A file the app sees anyway (inside a granted folder) is not
/// named, and nothing is named under "Read-only" or "Read & write". From a
/// plan of its own, as [`opened_paths`].
pub fn withheld_opened_paths(ctx: &LaunchContext) -> Vec<PathBuf> {
    StartPlan::decide(ctx, plan::Mode::Look).withheld
}

/// [`withheld_opened_paths`] against the grants `views`, with SAM's
/// folders `sams` of this start.
fn withheld_opened_paths_in(ctx: &LaunchContext, views: &Views, sams: &[PathBuf]) -> Vec<PathBuf> {
    if ctx.permissions.filesystem.opened_files != Access::None {
        return Vec::new();
    }
    shareable_paths_in(ctx, views, false, sams)
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

/// Every file and folder named on the command line that may be shared
/// (the rules of [`opened_paths`]), each with `rw`; what the setting
/// allows of them decides the caller.
fn shareable_paths_in(
    ctx: &LaunchContext,
    views: &Views,
    rw: bool,
    sams: &[PathBuf],
) -> Vec<(PathBuf, bool)> {
    let refused = sam_core::places::refused_for_opened(&ctx.host.home);
    shareable_paths_with(ctx, views, rw, &refused, sams)
}

/// [`shareable_paths_in`] against the places `refused`, built once per
/// call.
fn shareable_paths_with(
    ctx: &LaunchContext,
    views: &Views,
    rw: bool,
    refused: &sam_core::places::RefusedForOpened,
    sams: &[PathBuf],
) -> Vec<(PathBuf, bool)> {
    let home = &ctx.host.home;
    let on_drive = |p: &Path| {
        ["/media", "/mnt", "/run/media"]
            .iter()
            .any(|d| p.starts_with(d))
    };
    // SAM's folders, as named and where they really are. A folder holding
    // one of them may be opened (SAM's folder is hidden inside it); one
    // holding a start place, a credential store or the home not
    // (`refused.holds`).
    let sam: Vec<PathBuf> = sams
        .iter()
        .flat_map(|p| {
            let r = resolve(p);
            [p.clone(), r]
        })
        .collect();
    let mut out: Vec<(PathBuf, bool)> = Vec::new();
    for arg in &ctx.args {
        if arg.is_empty() || arg.starts_with('-') {
            continue;
        }
        let given = Path::new(arg);
        let joined = if given.is_absolute() {
            given.to_path_buf()
        } else {
            ctx.owd.join(given)
        };
        // One walk: the path judged is the path bound (Bubblewrap
        // follows it again when it mounts it).
        let way = sam_core::places::follow(&joined);
        if refused.refuses(&joined, &way) {
            continue;
        }
        let real = way.leads;
        let Ok(meta) = fs::metadata(&real) else {
            continue;
        };
        if views.visible(&real)
            || sam.iter().any(|d| real.starts_with(d))
            || (meta.is_dir() && refused.holds(&real))
        {
            continue;
        }
        if meta.is_dir() {
            if resolve(home).starts_with(&real)
                || !(real.starts_with(resolve(home)) || on_drive(&real))
            {
                continue;
            }
        } else if !meta.is_file() {
            continue;
        }
        if !out.iter().any(|(p, _)| real.starts_with(p)) {
            out.retain(|(p, _)| !p.starts_with(&real));
            out.push((real, rw));
        }
    }
    out
}

impl Bubblewrap {
    /// Whether Bubblewrap is installed and can create sandboxes here.
    pub fn status(&self, host: &HostInfo) -> BubblewrapStatus {
        let tool = host.tools.bwrap.as_ref();
        let mut notes = vec![];
        let installed = tool.is_some();
        if !installed {
            notes.push(sam_core::i18n::tr(
                "Bubblewrap is not installed. Install the 'bubblewrap' package.",
            ));
        }
        if !host.userns.usable() {
            notes.push(host.userns.explain());
        }
        if host.tools.xdg_dbus_proxy.is_none() {
            notes.push(sam_core::i18n::tr(sam_core::warnings::missing_dbus_filter(
                sam_core::util::DbusProxySource::of_this_build(),
                sam_core::warnings::FilterTextPlace::Status,
            )));
        }
        BubblewrapStatus {
            installed,
            path: tool.map(|t| t.path.clone()),
            version: tool.and_then(|t| t.version.clone()),
            usable: installed && host.userns.usable(),
            notes,
        }
    }

    /// The bwrap command line for `ctx` alone, from a plan of its own that
    /// holds nothing ([`StartPlan::decide`]): for the benchmark, a check of
    /// SAM's setup and the tests. A start builds its command from its one
    /// plan ([`Bubblewrap::build_from`]).
    pub fn build(&self, ctx: &LaunchContext) -> Result<SandboxCommand> {
        self.build_from(ctx, &StartPlan::decide(ctx, plan::Mode::Look))
    }

    /// The bwrap command line for the start of `ctx`, from the start's plan
    /// `plan`, which decided what the start shows of the computer's files:
    /// the command reads its grants, its views and SAM's folders and
    /// decides none of them again. Each grant the plan holds is bound from
    /// a copy of the plan's handle ([`Args::bind_grant`]). The protections
    /// (pins, locks, covers, SAM's program locks, the theme files' masks,
    /// the fonts and theme folders shown on their own) are worked out here,
    /// from the plan's views, after the start's preparation made the
    /// missing start places.
    pub fn build_from(&self, ctx: &LaunchContext, plan: &StartPlan) -> Result<SandboxCommand> {
        self.build_with(ctx, plan, false).map(|(cmd, _)| cmd)
    }

    /// [`Bubblewrap::build_from`], with the number of judged places SAM
    /// opens for it, each held while the command is built; with
    /// `count_only`, only to count them ([`places_to_check`]): every step
    /// is taken as for the start, and no handle is held but the plan's.
    fn build_with(
        &self,
        ctx: &LaunchContext,
        plan: &StartPlan,
        count_only: bool,
    ) -> Result<(SandboxCommand, usize)> {
        // The person's raw arguments come right before SAM's last ones
        // (`--remount-ro /`, then its helper): an option there missing its
        // values would take them, and a word where an option belongs would
        // run instead of the app; either way the root would stay writable
        // without a word (review B2 R58, independent review of PR 133).
        // `--args` hides more arguments in a descriptor, where SAM's look
        // at the places Bubblewrap makes cannot read them (owner decision
        // of 2026-11-30, part B).
        if let Some(problem) = raw_problem(&ctx.permissions.advanced.extra_bwrap_args) {
            anyhow::bail!(
                "{}",
                match problem {
                    RawProblem::Unfinished(option) => sam_core::i18n::trf(
                        "the extra Bubblewrap arguments end with {option}, which needs more values; SAM does not start the app until the setting is complete",
                        &[("option", &option)]
                    ),
                    RawProblem::NotAnOption(word) => sam_core::i18n::trf(
                        "the extra Bubblewrap arguments hold {word} where an option belongs, which Bubblewrap would run instead of the app; SAM does not start the app until the setting is fixed",
                        &[("word", &word)]
                    ),
                    RawProblem::Unknown(option) => sam_core::i18n::trf(
                        "the extra Bubblewrap arguments hold {option}, an option SAM does not know; SAM does not start the app until the setting is changed",
                        &[("option", &option)]
                    ),
                    RawProblem::FromDescriptor(option) => sam_core::sandbox::arguments_unreadable(
                        &ctx.app_name,
                        &sam_core::sandbox::TreeReadError::Unreadable(
                            sam_core::sandbox::BwrapReadError::FromDescriptor(option)
                        )
                    ),
                }
            );
        }
        let var = |v: &str| std::env::var_os(v).map(PathBuf::from);
        if let Some(odd) = odd_config_folder(
            var("XDG_CONFIG_HOME").as_deref(),
            var("XDG_DATA_HOME").as_deref(),
        ) {
            if odd.to_str().is_none() {
                anyhow::bail!(
                    "{}",
                    sam_core::i18n::trf(
                        "SAM cannot pass on {path}: its name is not valid text. Rename it, then start the app again.",
                        &[("path", &odd.display())]
                    )
                );
            }
            anyhow::bail!(
                "{}",
                sam_core::i18n::trf(
                    "SAM cannot pass on {path}: its name holds \"..\". Set the folder without \"..\", then start the app again.",
                    &[("path", &odd.display())]
                )
            );
        }
        // Without a real home folder, "the home" is `/` or a relative path:
        // full home access would then bind the whole computer (audit S-F12).
        let home = &ctx.host.home;
        if !home.is_absolute() || home.components().count() < 2 {
            anyhow::bail!(
                "{}",
                sam_core::i18n::trf(
                    "the home folder is not set (HOME is \"{home}\"); SAM does not start apps without one",
                    &[("home", &home.display())]
                )
            );
        }
        let bwrap = ctx
            .host
            .tools
            .bwrap
            .as_ref()
            .context(sam_core::i18n::tr("bubblewrap (bwrap) is not installed"))?;
        // Each step adds its part of the Bubblewrap command, in this order,
        // reading the start's plan for what it shows of the computer's
        // files.
        let mut s = Section {
            ctx,
            plan,
            a: Args {
                count_only,
                ..Args::default()
            },
            notes: Vec::new(),
            exec_env: Vec::new(),
            watched_devices: Vec::new(),
        };
        s.namespaces();
        s.system();
        s.identity_app_sys();
        s.home();
        s.display();
        s.audio();
        s.devices();
        s.dbus();
        s.sockets();
        s.environment();
        s.finish_command();
        if let Some(odd) = s.a.bad.first() {
            anyhow::bail!(
                "{}",
                sam_core::i18n::trf(
                    "SAM cannot pass on {path}: its name is not valid text. Rename it, then start the app again.",
                    &[("path", &odd.display())]
                )
            );
        }
        // What SAM's helper checks at each cover, now that every mount is
        // noted ([`settle_covers`]).
        settle_covers(&mut s.a, home, &ctx.private_home);
        if let Some((place, e)) = s.a.changed.first() {
            return Err(changed_place_error(place, e));
        }
        if let Some(place) = s.a.swapped.first() {
            return Err(place_swapped_error(place));
        }
        if let Some(folder) = s.a.covers_gone.first() {
            return Err(cover_folder_gone(folder));
        }
        // A link the app left in its own home on the way to a cover's
        // folder: the app's own, named in the home SAM keeps for it, as SAM's
        // look at the places Bubblewrap makes there names one.
        if let Some(link) = s.a.own_links.first() {
            return Err(anyhow::Error::new(sam_core::error::ChangedPlace {
                place: link.clone(),
                message: sam_core::sandbox::link_in_own_home(&ctx.app_name, link),
                own_link: Some(link.clone()),
                moved_aside: Vec::new(),
                program_name: false,
                moved_folders: Vec::new(),
            }));
        }
        let generated_files = vec![
            ctx.runtime_dir.join("passwd"),
            ctx.runtime_dir.join("group"),
            ctx.runtime_dir.join("hosts"),
        ];
        #[cfg(test)]
        NOTED.with(|n| *n.borrow_mut() = s.a.mounts.iter().map(|m| m.at.clone()).collect());
        // Every judged place SAM opened for this command, and every cover
        // SAM's helper checks (the folder holding each, where SAM names
        // one): until the record below drops those a later mount covers,
        // SAM holds a handle of each. While only counting, also each one
        // not there yet, which the start's preparation may make before the
        // build.
        let opened = s.a.mounts.iter().filter(|m| m.held.is_some()).count() + s.a.expected;
        // Worked out once, from every mount in the order Bubblewrap makes
        // them ([`checked_places`]).
        let (checked_places, handles) = checked_places(std::mem::take(&mut s.a.mounts));
        Ok((
            SandboxCommand {
                program: bwrap.path.clone(),
                args: s.a.v,
                exec_env: s.exec_env,
                notes: s.notes,
                generated_files,
                watched_devices: s.watched_devices,
                checked_places,
                held: sam_core::sandbox::HeldPlaces::new(handles),
            },
            opened,
        ))
    }
}

/// The note for a place SAM would bind and check but that is not there
/// when SAM binds it ([`Args::bind_held`]): `place` as the person wrote it
/// or named it.
fn not_there_note(place: &str) -> String {
    sam_core::i18n::trf(
        "SAM did not bind {path}: it did not exist when SAM prepared the start.",
        &[("path", &place)],
    )
}

/// The error that stops the build at a place SAM could not bind as it
/// judged it ([`Args::changed`]): a link on its way now, or an entry of
/// "your files" that is no folder or file now, ends the start as a place
/// that changed ([`sam_core::error::ChangedPlace`]), which the launcher
/// keeps as a stopped try (owner decision A); any other reason (no access
/// on the way, a kernel without `openat2`) stays a failed start.
pub fn changed_place_error(place: &Path, e: &std::io::Error) -> anyhow::Error {
    let message = changed_place_refusal(place, e);
    if matches!(e.raw_os_error(), Some(ELOOP | ESTALE)) {
        anyhow::Error::new(sam_core::error::ChangedPlace {
            place: place.to_path_buf(),
            message,
            ..Default::default()
        })
    } else {
        anyhow::anyhow!("{message}")
    }
}

/// The error that stops the build at `place`, which is no longer what SAM
/// chose for this start and has no link on its way now ([`Args::swapped`]):
/// a place that changed while the start was prepared, which the launcher
/// keeps as a stopped try (owner decision A) and which trying again clears.
fn place_swapped_error(place: &Path) -> anyhow::Error {
    anyhow::Error::new(sam_core::error::ChangedPlace {
        place: place.to_path_buf(),
        message: sam_core::i18n::trf(
            "SAM did not start the app: {path} is not the place SAM chose for this start; something changed it while the start was prepared. Try again.",
            &[("path", &sam_core::util::tildify(place))],
        ),
        ..Default::default()
    })
}

/// The error that stops the build at the folder `folder` that held a cover
/// when SAM decided to hide a place there and is gone when SAM takes it
/// ([`Args::covers_gone`]): a failed start, which trying again clears.
fn cover_folder_gone(folder: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{}",
        sam_core::i18n::trf(
            "SAM did not start the app: {path} is not there any more, though SAM chose to hide a place in it for this start; something changed it while the start was prepared. Try again.",
            &[("path", &sam_core::util::tildify(folder))],
        )
    )
}

/// Why the start stops when a place SAM judged could not be bound as
/// judged ([`Args::changed`]): a link lies on its way now, it cannot be
/// opened, or a place the sandbox cannot do without is not there.
fn changed_place_refusal(place: &Path, e: &std::io::Error) -> String {
    let place = sam_core::util::tildify(place);
    // A kernel before Linux 5.6 has no `openat2`.
    if e.raw_os_error() == Some(ENOSYS) {
        return sam_core::i18n::trf(
            "SAM did not start the app: this kernel cannot open {path} without following links, which the check of the places SAM binds needs (Linux 5.8 or newer is needed).",
            &[("path", &place)],
        );
    }
    // The home, a pin or one of SAM's own binds, where Bubblewrap would
    // have ended the start.
    if e.raw_os_error() == Some(ENOENT) {
        return sam_core::i18n::trf(
            "SAM did not start the app: {path} is not there, and the app's sandbox cannot be built without it.",
            &[("path", &place)],
        );
    }
    if e.raw_os_error() == Some(ELOOP) {
        sam_core::i18n::trf(
            "SAM did not start the app: {path} is not the place SAM chose for this start; a link lies on its way there now, so something changed it while the start was prepared. Try again.",
            &[("path", &place)],
        )
    } else if e.raw_os_error() == Some(ESTALE) {
        sam_core::i18n::trf(
            "SAM did not start the app: {path} is not the place SAM chose for this start; something changed it while the start was prepared. Try again.",
            &[("path", &place)],
        )
    } else {
        sam_core::i18n::trf(
            "SAM did not start the app: it could not open {path} to check it ({error}).",
            &[("path", &place), ("error", &e)],
        )
    }
}

/// How many places the start of `ctx` binds for SAM's helper to check, as
/// its command is built from its plan `plan` now: the command is worked
/// out by the very steps of [`Bubblewrap::build_from`], each judged place
/// opened and noted as for the start and given back at once (a place the
/// plan holds, from a copy of its handle), and the places it opens are
/// counted, so the answer never takes a decision of its own. That is each
/// place SAM's helper checks, and any bind a later one covers (a grant and
/// the lock at its place): SAM holds one handle of each while the sandbox
/// is built, so the launcher makes room for that many open files before
/// the plan holds its places, and again after it prepared the home (the
/// start places it makes there are locked too). A judged place that is not
/// there yet counts too: the preparation may make it (an extra writable
/// `~/.config` on a fresh home gets its `autostart`), so the answer asked
/// before the preparation, which decides whether SAM's helper comes
/// (nearly every start binds such a place: the AppImage file, the home,
/// the app's own home kept between starts, the fonts), is never zero where
/// the build will hold a place: whatever the preparation makes lies in a
/// place this start shows writable, itself a judged place. A command SAM
/// would refuse to build counts none; the start then stops when it is
/// built.
pub fn places_to_check(ctx: &LaunchContext, plan: &StartPlan) -> usize {
    Bubblewrap
        .build_with(ctx, plan, true)
        .map_or(0, |(_, opened)| opened)
}

/// The Bubblewrap command, one part per method (see `Bubblewrap::build`).
struct Section<'c> {
    ctx: &'c LaunchContext,
    /// What the start shows of the computer's files, decided once
    /// ([`StartPlan`]).
    plan: &'c StartPlan,
    a: Args,
    notes: Vec<String>,
    /// The app's own variables, for SAM's helper to set ([`SandboxCommand::exec_env`]).
    exec_env: Vec<(String, String)>,
    /// Devices shown by name ([`SandboxCommand::watched_devices`]).
    watched_devices: Vec<sam_core::sandbox::WatchedDevice>,
}

/// How the home's section adds a mount at a place: its depth sorts it.
type MountAt<'m> = dyn FnMut(&Path, &dyn Fn(&mut Args)) + 'm;

impl Section<'_> {
    /// Namespaces, ids and process hygiene.
    fn namespaces(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let a = &mut self.a;
        // Namespaces & process hygiene.
        a.push("--die-with-parent");
        if !ctx.own_terminal {
            a.push("--new-session");
        }
        a.push("--unshare-user")
            .push("--unshare-pid")
            .push("--unshare-uts")
            .push("--unshare-cgroup-try");
        // X11 apps share the IPC namespace (as with Flatpak's --share=ipc):
        // X11's shared-memory extension (MIT-SHM) needs the X server to see
        // the app's SysV shared memory, or GTK and Electron apps die with
        // BadAccess. X11 itself already exposes far more than that.
        if !(p.display.x11 && h.sockets.x11.is_some()) {
            a.push("--unshare-ipc");
        }
        // The user's own ids, also when bwrap runs inside pasta's namespace
        // (This computer only), where it would otherwise map to root: apps
        // then refuse to run (Electron) and the D-Bus proxy rejects them.
        a.push("--uid")
            .push(ctx.host.uid.to_string())
            .push("--gid")
            .push(ctx.host.gid.to_string());
        match p.network.mode {
            NetworkMode::Full => {}
            NetworkMode::None => {
                a.push("--unshare-net");
            }
            NetworkMode::Localhost => {
                // The launcher starts bwrap inside a pasta loopback-only
                // namespace (sam-runner netns.rs), so no --unshare-net here.
            }
        }
        if !p.advanced.allow_userns {
            a.push("--disable-userns");
        }
        // No --hostname: sethostname() is blocked by seccomp on some hardened
        // hosts and nested sandboxes; the UTS namespace alone is sufficient.
        a.push("--cap-drop").push("ALL");
        a.push("--clearenv");
    }

    /// The read-only system: /usr, selected /etc and /var, hidden host tools.
    fn system(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let run = Bubblewrap::runtime_dir(ctx);
        let a = &mut self.a;
        // Base filesystem.
        a.op1("--proc", "/proc");
        a.op1("--dev", "/dev");
        a.op1("--tmpfs", "/tmp");
        a.op1("--tmpfs", "/var/tmp");
        a.push("--dir").push("/run");
        a.push("--perms").push("0700");
        a.op1("--tmpfs", &run);

        match p.advanced.host_runtime {
            HostRuntime::Full => a.op2("--ro-bind", "/usr", "/usr"),
            HostRuntime::Minimal => {
                a.op2("--ro-bind", "/usr/lib", "/usr/lib");
                a.op2("--ro-bind-try", "/usr/bin", "/usr/bin");
                for d in ["/usr/lib64", "/usr/lib32", "/usr/libexec", "/usr/sbin"] {
                    mirror(a, d);
                }
                let mut share: Vec<&str> = SHARE_BASE.to_vec();
                if p.devices.gpu {
                    share.extend(SHARE_GPU);
                }
                if p.audio.enabled || p.audio.alsa_raw {
                    share.extend(SHARE_AUDIO);
                }
                if p.dbus.session.mode != DbusMode::None {
                    share.extend(SHARE_DBUS);
                }
                for s in share {
                    ro_follow(a, &Path::new("/usr/share").join(s));
                }
            }
        }
        common_system(a, &ctx.host);
        // Tools that ask a service outside the sandbox to start a program
        // (systemd, Flatpak). They would run it unsandboxed if the service
        // is reachable, and otherwise fail: some AppRun scripts use
        // systemd-run whenever it exists, so hiding it lets them start
        // normally. Each is covered by its stand-in from `TOOL_SHIMS`.
        // Bubblewrap cannot mount over a link, so the stand-in goes over the
        // file a link leads to (audit S-F14: a systemd-run that was a link
        // stayed the real one).
        cover_host_tools(a, &ctx.runtime_dir, HIDDEN_HOST_TOOLS);

        // /etc, beyond the basic files of `common_system`.
        let mut etc: Vec<&str> = Vec::new();
        if p.network.mode == NetworkMode::Full {
            etc.extend(ETC_NETWORK);
            a.ro("/run/systemd/resolve");
        }
        // ro_follow below also binds symlink targets, e.g. resolv.conf ->
        // /run/NetworkManager/resolv.conf on NetworkManager systems.
        if p.devices.gpu {
            etc.extend(ETC_GPU);
        }
        if p.audio.enabled || p.audio.alsa_raw {
            etc.extend(ETC_AUDIO);
        }
        if p.dbus.session.mode != DbusMode::None || p.dbus.system.mode != DbusMode::None {
            etc.push("machine-id");
        }
        for e in etc {
            ro_follow(a, &Path::new("/etc").join(e));
        }
        // The system's font cache: only names, paths and properties of the
        // fonts above. Without it every app builds its own on its first
        // start, which takes half a minute with many fonts (WezTerm: 35 s
        // before its window appeared).
        a.ro("/var/cache/fontconfig");
    }

    /// Generated passwd/group, the app folder (read-only or an overlay) and /sys.
    fn identity_app_sys(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let a = &mut self.a;
        // Synthetic passwd/group with only the current user.
        let passwd = ctx.runtime_dir.join("passwd");
        let group = ctx.runtime_dir.join("group");
        a.op2("--ro-bind-try", &passwd, "/etc/passwd");
        a.op2("--ro-bind-try", &group, "/etc/group");
        // Without the network, the real /etc/hosts stays hidden, but
        // "localhost" must still resolve: apps talk to their own helpers
        // and, with "This computer only", to local servers by that name.
        // Distributions without the myhostname module (Ubuntu, Debian)
        // resolve it only through /etc/hosts.
        if p.network.mode != NetworkMode::Full {
            a.op2("--ro-bind-try", ctx.runtime_dir.join("hosts"), "/etc/hosts");
        }

        // The app payload: read-only, or an overlay that keeps the app's own
        // changes in a separate per-app layer.
        match &ctx.appdir_overlay {
            Some(base) if p.advanced.writable_appdir => {
                a.push("--overlay-src").path(&ctx.appdir);
                a.push("--overlay")
                    .path(base.join("upper"))
                    .path(base.join("work"))
                    .path(&ctx.sandbox_appdir);
                let values = [
                    base.join("upper"),
                    base.join("work"),
                    ctx.sandbox_appdir.clone(),
                ]
                .map(|v| v.to_string_lossy().into_owned());
                a.note_mount("--overlay", &values);
            }
            _ => a.op2("--ro-bind", &ctx.appdir, &ctx.sandbox_appdir),
        }
        // Bundled libraries replaced by the system's copy, read-only; the
        // notes name each one SAM had to leave the app's own.
        let (binds, left) = system_library_plan(ctx);
        for (host, inside) in binds {
            a.op2("--ro-bind", host, inside);
        }
        self.notes.extend(left);
        // The AppImage file itself, read-only at a place of SAM's, only as
        // the launcher found it: the file at the AppImage's place, reached
        // through the links on its way as Bubblewrap reached it before, that
        // is the AppImage SAM unpacked by its fingerprint
        // ([`sam_core::sandbox::AppImageFile`]). A key or any other file
        // there, whoever put it there, is not shown. Bound at its real place
        // and noted for SAM's helper from the launcher's own handle of the
        // checked file, so a file put there after the check ends the start;
        // once the launcher gave that handle back, not bound at all. Where
        // SAM cannot tell that the sandbox reaches that place without a
        // link, bound as before, unchecked.
        if let Some(img) = &ctx.appimage {
            if reached_without_link(a, &ctx.host.home, &img.inside) {
                match img.handle.as_ref().map(|h| h.try_clone()) {
                    Some(Ok(handle)) => {
                        a.bind_opened("--ro-bind-try", &img.file, &img.inside, &img.file, handle);
                    }
                    Some(Err(e)) => a.changed.push((img.file.clone(), e)),
                    None => {}
                }
            } else {
                a.op2("--ro-bind-try", &img.file, &img.inside);
            }
        }

        // /sys: CPU topology always; device trees when GPU/USB/input/webcam is granted.
        a.ro("/sys/devices/system/cpu");
        if p.devices.gpu
            || p.devices.usb
            || p.devices.input
            || p.devices.gamepads
            || p.devices.webcam
        {
            for s in ["/sys/dev", "/sys/devices", "/sys/bus", "/sys/class"] {
                a.ro(s);
            }
            a.ro("/run/udev/data");
        }
        // NVIDIA's driver reads its kernel module's information
        // (/sys/module/nvidia/version); without it, OpenGL and Vulkan fall
        // back to software rendering. Only the NVIDIA modules are exposed.
        if p.devices.gpu {
            for m in gpu_module_dirs(Path::new("/sys/module")) {
                a.ro(&m);
            }
        }
    }

    /// The private home, granted folders and files, and the protections inside.
    ///
    /// The mounts are sorted by depth: a mount covers whatever was mounted
    /// at or below its place before it, so a shallow mount after a deep one
    /// would undo the deep one. The protections come after every grant
    /// (`guard_home`); SAM's own binds come last.
    fn home(&mut self) {
        let ctx = self.ctx;
        let plan = self.plan;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let home = h.home.clone();
        let notes = &mut self.notes;
        let fsp = &p.filesystem;
        // The user folders bound at a place of their own, for the pins.
        let mut own_mounts: Vec<PathBuf> = Vec::new();
        // Every place bound writable below the home, for the pins: what is
        // mounted, never what the views record (a writable user folder the
        // whole home already shows gets no mount of its own).
        let mut writable_mounts: Vec<PathBuf> = Vec::new();
        // User folders set to one place at different access are all shown
        // read-only there ([`sam_core::places::user_folder_access`]); the
        // start says which and why, as the app page does.
        for (place, keys) in page_answers::user_folders_at_one_place_of(ctx, plan) {
            notes.push(sam_core::places::user_folders_at_one_place_note(
                &keys, &place,
            ));
        }
        let mut mounts: Vec<(usize, Args)> = Vec::new();
        // Each place SAM binds here from the computer as the start's plan
        // decided it, and checked by SAM's helper before the app runs
        // ([`Args::bind_grant`], [`Args::bind_held`]).
        let count_only = self.a.count_only;
        let made = std::cell::Cell::new(0usize);
        let made_mount = |at: &Path, f: &dyn Fn(&mut Args)| -> Option<(usize, Args)> {
            let mut m = Args {
                count_only,
                ..Args::default()
            };
            f(&mut m);
            // Also one that only counts a place not there yet.
            let kept = !m.v.is_empty()
                || !m.bad.is_empty()
                || !m.changed.is_empty()
                || !m.swapped.is_empty()
                || m.expected > 0;
            kept.then(|| (at.components().count(), m))
        };
        let mut mount = |at: &Path, f: &dyn Fn(&mut Args)| {
            if let Some(m) = made_mount(at, f) {
                mounts.push(m);
                made.set(made.get() + 1);
            }
        };
        // The mounts of "your files", kept apart and put back where they
        // were made (`entries_at`), before the user folders, the extra
        // folders and the opened files: at one depth, such a grant at an
        // entry's place is bound after the entry and wins.
        let mut entry_mounts: Vec<(usize, Args)> = Vec::new();
        let entries_at: usize;
        let mut mount_entry = |at: &Path, f: &dyn Fn(&mut Args)| {
            if let Some(m) = made_mount(at, f) {
                entry_mounts.push(m);
            }
        };
        // Home. Bubblewrap cannot build the sandbox without it, so one that
        // is not there stops the start.
        // "Your files": each entry at the top of the home by itself, and each
        // place outside the home where a link at the top leads, as the plan
        // decided them once (`top_of_the_home` in `plan.rs`), each checked
        // by SAM's helper before the app runs ([`Args::bind_grant`]); one
        // that is not there is not bound. Emitted before the user folders,
        // so a user folder, an extra folder or an opened file at the same
        // place is bound after it and wins (the sort below is stable).
        let your_files = |mount: &mut MountAt<'_>, notes: &mut Vec<String>| {
            for g in plan
                .grants_from(Origin::Entry)
                .chain(plan.grants_from(Origin::EntryTarget))
            {
                let bound = std::cell::Cell::new(HeldBind::Skipped);
                mount(&g.dest, &|m| bound.set(m.bind_grant(plan, g)));
                if bound.get() == HeldBind::Missing {
                    notes.push(not_there_note(&g.written));
                }
            }
            for (at, target) in &plan.top.links {
                mount(at, &|m| m.op2("--symlink", target, at));
            }
            notes.extend(plan.top.notes.iter().cloned());
        };
        if fsp.home {
            for g in plan.grants_from(Origin::Home) {
                mount(&home, &|m| {
                    m.bind_grant(plan, g);
                });
            }
            // The whole home shown read-only, rebuilt as the plan decided it
            // (`rebuilt_home` in `plan.rs`): an empty folder of the
            // sandbox's own at the home and at each small folder rebuilt,
            // each entry there bound read-only by itself and checked by
            // SAM's helper before the app runs ([`Args::bind_grant`]), each
            // link made anew as a link. One that is not there is not bound.
            // Each empty folder is checked as a cover is ([`Args::cover`]):
            // a small folder rebuilt below an entry bound whole
            // (`~/.config/git` in `~/.config`) lies on a name of the
            // person's own, and swapped for a link between SAM's look and
            // the mount, the empty folder would land where the link leads
            // while the folder's own files stayed in reach. Emitted before
            // every other grant, so a grant at an entry's place (a writable
            // user folder, an extra folder, an opened file, "your files")
            // is bound after it and wins; the empty folders are made
            // read-only after every mount, last (`finish_command`).
            if let Some(r) = &plan.rebuilt {
                for f in &r.folders {
                    mount(f, &|m| m.cover(Cover::Tmpfs, f));
                }
                for g in plan.grants_from(Origin::Rebuilt) {
                    mount(&g.dest, &|m| {
                        m.bind_grant(plan, g);
                    });
                }
                for (at, target) in &r.links {
                    mount(at, &|m| m.op2("--symlink", target, at));
                }
                notes.extend(r.notes.iter().cloned());
            }
            entries_at = made.get();
            your_files(&mut mount_entry, notes);
            // Each granted user folder at its own access, wherever the home
            // does not already show it at exactly that access, as the plan
            // decided it (`user_folders_in_the_home` in `plan.rs`). The
            // protections inside come after it (`guard_home`).
            for (key, g) in plan.user_folder_grants() {
                if let Why::NotShown(why) = &g.why {
                    notes.push(user_folder_note(key, why, g.writable));
                    continue;
                }
                let real = &g.source;
                let bound = std::cell::Cell::new(HeldBind::Skipped);
                mount(real, &|m| bound.set(m.bind_grant(plan, g)));
                if bound.get() == HeldBind::Missing {
                    // Not for one only "your files" shows: it was not set.
                    if fsp.xdg_access(key).is_granted() {
                        notes.push(not_there_note(&real.display().to_string()));
                    }
                    continue;
                }
                own_mounts.push(real.clone());
                if g.writable {
                    writable_mounts.push(real.clone());
                }
                // A link where the app looks for it when that is a link
                // outside the home; one in the home is shown with it.
                if let Some(dir) = g.link_at.as_ref().filter(|_| real.exists()) {
                    mount(dir, &|m| m.op2("--symlink", real, dir));
                }
            }
        } else {
            match plan.grants_from(Origin::OwnHome).next() {
                // The launch pipeline creates the directory; build() makes
                // nothing else but the folders in it that hold a cover and
                // are not there yet ([`settle_covers`]).
                // SAM's own folder, shown at the home: checked there, where
                // the app finds it, as the folder SAM keeps for the app
                // (links on the way to SAM's folders count as theirs). One
                // that is not there is bound as before, and Bubblewrap ends
                // the start naming it: the launcher makes it right before
                // it decides the plan, in SAM's folders, which no sandbox
                // shows, so nothing but SAM or a program outside every
                // sandbox can put anything there in between.
                Some(g) => {
                    let own = &g.source;
                    mount(&home, &|m| {
                        if !g.held() && fs::symlink_metadata(own).is_err() {
                            m.op2(g.op(), own, &home);
                        } else {
                            m.bind_grant(plan, g);
                        }
                    });
                }
                None => mount(&home, &|m| {
                    m.op1("--tmpfs", &home);
                }),
            }
            // The folders every home has: some apps create theirs with a
            // plain mkdir and fail without the parent (night run 2026-11-18:
            // Widelands could not create ~/.local/share/widelands).
            for d in [".config", ".local/share", ".local/state", ".cache"] {
                let dir = home.join(d);
                mount(&dir, &|m| {
                    m.push("--dir").path(&dir);
                });
            }
            entries_at = made.get();
            your_files(&mut mount_entry, notes);
            // Each granted user folder that is there, as the plan decided it
            // (`user_folders_alone` in `plan.rs`): at its real place, and a
            // link where the app looks for it when that is a link on the
            // host; each other one named, except one only "your files"
            // shows that is not there or is set to the home itself
            // (`XDG_DESKTOP_DIR=$HOME`): it was not set, so that is no news.
            // One refused for a link or for listening programs is named.
            for (key, g) in plan.user_folder_grants() {
                if let Why::NotShown(_) = &g.why {
                    // The words the app page takes as well
                    // ([`page_answers::user_folders_not_shown_of`]).
                    notes.extend(page_answers::user_folder_told(ctx, key, g));
                    continue;
                }
                let real = &g.source;
                let bound = std::cell::Cell::new(HeldBind::Skipped);
                mount(real, &|m| bound.set(m.bind_grant(plan, g)));
                if bound.get() == HeldBind::Missing {
                    notes.push(not_there_note(&real.display().to_string()));
                    continue;
                }
                own_mounts.push(real.clone());
                if g.writable {
                    writable_mounts.push(real.clone());
                }
                if let Some(dir) = &g.link_at {
                    mount(dir, &|m| m.op2("--symlink", real, dir));
                }
            }
        }
        // The places bound read-only below, for the pins: the views do not
        // record them, so a pin on or inside one (`~/.fonts` above an extra
        // read-only folder `~/.fonts/licensed`) counted writable, landed
        // after the read-only bind and made the place writable. Not one
        // where a writable place is bound after it at its own place (an
        // extra writable folder, an opened folder, a bind of SAM's): that
        // bind covers it, and the place is writable.
        let mut read_only: Vec<PathBuf> = Vec::new();
        let bound_writable_after = |at: &Path| {
            plan.grants_from(Origin::ExtraWrite)
                .any(|g| g.why == Why::Granted && g.source == at)
                || plan.opened.iter().any(|(o, rw)| *rw && o == at)
                || ctx.extra_binds.iter().any(|(_, sb, rw)| *rw && sb == at)
        };
        // The fonts, the fonts settings and, with host themes, the theme
        // files, read-only, only where neither the place nor a folder on
        // its way in the home is a link
        // ([`sam_core::places::own_place_decision`]): anyone who can write
        // in the home (another app with the whole home writable, an
        // earlier start with more rights) can make `~/.fonts` a link to
        // any folder, and a private home showed that folder as the fonts.
        // Where a grant shows the place already at its name, the bind
        // lands wherever the app reaches it and only takes write access
        // away; in a private home it lands at its name too, never at or
        // around a guarded place. That holds where a grant shows the place
        // only under another name (with `/home/u` a link to `/data/u`, an
        // extra `~/.config` recorded at `/data/u/.config`): the bind at
        // `/home/u/.config/fontconfig` in the private home is a mount of
        // its own, which the home's protections at `/data/u` never reach,
        // so a credential kept as a link into it was shown there. For a
        // guarded place, only the narrowing binds where the grant shows
        // it. One note names every link skipped.
        let views = &plan.views;
        let guarded_named = sam_core::places::guarded_places_named(&home, &plan.sams);
        let guarded = sam_core::places::guarded_places_everywhere(&home, &plan.sams);
        let shown = |at: &Path| !views.seen_at(at).is_empty();
        let shown_at_name = |at: &Path| views.visible(at);
        let mut own_bound: Vec<PathBuf> = Vec::new();
        // The places kept read-only behind a link in a folder the app
        // cannot change: the folders above each are pinned like those
        // above a guarded place.
        let mut own_locked: Vec<PathBuf> = Vec::new();
        let mut bound_rels: Vec<&str> = Vec::new();
        let mut skipped: Vec<sam_core::places::OwnLinkSkipped> = Vec::new();
        let mut kept: Vec<PathBuf> = Vec::new();
        let real_home = resolve(&home);
        for rel in own_home_places(p) {
            let named = home.join(rel);
            // `lock`: a bind at a place a writable grant shows, which a
            // note says SAM keeps read-only. `read_only_targets` gives no
            // name that is not valid text (such a link is only named, and
            // the start runs); [`Args::lock`] still makes sure no such bind
            // is ever dropped without a word while the note claims it.
            let (places, lock) = match sam_core::places::own_place_decision(
                h,
                rel,
                &shown_at_name,
                &guarded_named,
                &guarded,
            ) {
                sam_core::places::OwnBind::Bind => {
                    bound_rels.push(rel);
                    (own_mount_points(views, &named), false)
                }
                sam_core::places::OwnBind::Missing => (Vec::new(), false),
                sam_core::places::OwnBind::Link(link) => {
                    // A link whose target a writable grant shows: that
                    // target stays read-only there, as before the rule;
                    // it protects something where the app cannot change
                    // the link itself. Only narrowing: the bind shows
                    // nothing a grant does not show already, and where the
                    // app cannot change the folder holding the link, the
                    // folders above it are pinned (`own_locked`). Never for a
                    // target by a name that is not valid text
                    // ([`Views::read_only_targets`]).
                    let mut targets = Vec::new();
                    if link.exists {
                        let target = resolve(&real_home.join(rel));
                        targets = views.read_only_targets(&home, &target);
                        if !targets.is_empty() && !kept.contains(&target) {
                            kept.push(target);
                        }
                        // Pinned where the app cannot change the folder
                        // that holds the link: where it can (the
                        // whole home writable), it can replace the link
                        // itself, and pins there only made `mv ~/dotfiles`
                        // fail.
                        let link_fixed = link.link.parent().is_some_and(|d| !views.writable(d));
                        if link_fixed {
                            own_locked.extend(targets.iter().cloned());
                        }
                    }
                    skipped.push(sam_core::places::OwnLinkSkipped {
                        rel,
                        shown: shown(&named),
                        link,
                    });
                    (targets, true)
                }
                why => {
                    notes.extend(sam_core::places::own_place_guarded_note(h, rel, &why));
                    // Never at its name; only where a grant shows it under
                    // another name, which takes write access away.
                    (views.mount_points(&named), false)
                }
            };
            for at in places {
                if own_bound.contains(&at) {
                    continue;
                }
                // Read-only, as SAM judged it ([`Args::bind_held`]).
                if lock {
                    mount(&at, &|m| {
                        m.lock(&at, &home);
                    });
                } else {
                    mount(&at, &|m| {
                        m.bind_held("--ro-bind-try", &at, &at, &home);
                    });
                }
                if !bound_writable_after(&at) {
                    read_only.push(at.clone());
                }
                own_bound.push(at);
            }
        }
        notes.extend(sam_core::places::own_place_links_note(
            h,
            &plan.this_start,
            &skipped,
            &kept,
        ));
        if p.advanced.host_themes && !fsp.home {
            // Deeper than its folder, so mounted after it, and only below
            // a theme folder bound above: below one skipped for a link,
            // the mask followed the link and left an empty file in the
            // sandbox's home or the private home on disk. Only a plain
            // file: Bubblewrap cannot mount over a link. Checked by SAM's
            // helper before the app runs, in the theme folder SAM bound
            // ([`Args::cover`]).
            for f in THEME_PRIVATE_FILES {
                let at = home.join(f);
                if bound_rels.iter().any(|r| Path::new(f).starts_with(r))
                    && !views.visible(&at)
                    && fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_file())
                {
                    mount(&at, &|m| m.cover(Cover::DevNull, &at));
                }
            }
        }
        // Extra folders, at their resolved place: what the app sees there.
        // Never one reached through a link that could take it somewhere it
        // must not lead ([`read_grant_left_out_with`]), as the plan decided.
        for g in plan.grants_from(Origin::ExtraRead) {
            if let Why::LeftOut(why) = &g.why {
                notes.push(sam_core::places::left_out_note(
                    &g.written,
                    why,
                    sam_core::places::LeftOutPlace::Extra,
                    false,
                ));
                continue;
            }
            // One that leads elsewhere than where the person granted it is
            // never bound (decision 7 of 2026-11-23): its start stops
            // before the command is built.
            if let Why::Moved(_) = &g.why {
                continue;
            }
            // As SAM judged it, checked by SAM's helper before the app runs
            // ([`Args::bind_grant`]); one that is not there is not bound.
            let bound = std::cell::Cell::new(HeldBind::Skipped);
            mount(&g.source, &|m| bound.set(m.bind_grant(plan, g)));
            if bound.get() == HeldBind::Missing {
                notes.push(not_there_note(&g.written));
            }
        }
        // One inside a start place (`~/.config/fish/conf.d`) read-only,
        // with or without the whole home: without it the place itself is
        // not shown, so `guard_home` does not lock it, and a file planted
        // there ran at the next shell outside the sandbox (owner decision 9
        // of 2026-11-23).
        // Each at the place the plan decided once (`extra_writes` in
        // `plan.rs`), never resolved again; one below a folder the app can
        // already change not at all. Each bound one is checked by SAM's
        // helper before the app runs ([`Args::bind_grant`]); one that is not
        // there is not bound.
        for g in plan.grants_from(Origin::ExtraWrite) {
            match &g.why {
                Why::Below(folder) => {
                    notes.push(sam_core::i18n::trf(
                        "{path} lies inside {folder}, which the app can already change, so SAM does not bind it a second time.",
                        &[("path", &g.written), ("folder", &sam_core::util::tildify(folder))],
                    ));
                    continue;
                }
                Why::InsideSam => {
                    notes.push(sam_core::places::inside_sams_folders_note(&g.written));
                    continue;
                }
                Why::LeftOut(why) => {
                    notes.push(sam_core::places::left_out_note(
                        &g.written,
                        why,
                        sam_core::places::LeftOutPlace::Extra,
                        true,
                    ));
                    continue;
                }
                // Never bound (decision 7 of 2026-11-23): its start stops
                // before the command is built.
                Why::Moved(_) => continue,
                Why::Granted | Why::StartPlace(_) | Why::NotShown(_) => {}
            }
            let bound = std::cell::Cell::new(HeldBind::Skipped);
            mount(&g.source, &|m| bound.set(m.bind_grant(plan, g)));
            if bound.get() == HeldBind::Missing {
                notes.push(not_there_note(&g.written));
                continue;
            }
            if let Why::StartPlace(found) = &g.why {
                // Read-only words also for a place named like SAM's
                // folders that only counts as a start place (a link),
                // saying where it leads when that is the home or above.
                notes.push(sam_core::places::start_place_note(&g.written, found));
            }
        }
        // Files and folders named on the command line, one by one, each
        // checked by SAM's helper before the app runs as well.
        for g in plan.grants_from(Origin::Opened) {
            let path = &g.source;
            let bound = std::cell::Cell::new(HeldBind::Skipped);
            mount(path, &|m| bound.set(m.bind_grant(plan, g)));
            if bound.get() == HeldBind::Missing {
                notes.push(not_there_note(&path.display().to_string()));
                continue;
            }
            notes.push(if path.is_dir() {
                sam_core::i18n::trf(
                    "granted access to the opened folder {path}",
                    &[("path", &path.display())],
                )
            } else {
                sam_core::i18n::trf(
                    "granted access to the opened file {path}",
                    &[("path", &path.display())],
                )
            });
        }
        // Named, not shared: the log says why the app cannot open it.
        for path in &plan.withheld {
            notes.push(sam_core::i18n::trf(
                "did not share {path}, named when starting the app: files you open with this app are set to No access",
                &[("path", &path.display())],
            ));
        }
        let writes_as = |why: fn(&Why) -> bool| {
            plan.grants_from(Origin::ExtraWrite)
                .filter(move |g| why(&g.why))
                .map(|g| g.source.clone())
        };
        // An extra folder shown read-only for a start place counts as a
        // guarded place: the folders above it that the app can change are
        // pinned, so renaming one (`mv ~/work/dots ~/work/x`) cannot carry
        // the read-only mount away and leave a writable fresh folder in its
        // place (as R50 for start places kept through links).
        let mut guarded = guarded_places(&home, fsp);
        guarded.extend(writes_as(|w| matches!(w, Why::StartPlace(_))));
        // So is every other folder bound at an access of its own inside a
        // folder the app can change: a user folder bound at its own access
        // (Documents read-only in `~/Sync` under the writable home), a
        // read-only extra folder, and an extra writable folder bound
        // inside a read-only one (`extra_writes`). A second start of this
        // app with these permissions (starts take the app lock shared)
        // could otherwise rename a folder above it (`mv ~/Sync ~/S2`),
        // which carries the mount along, and put a link in its place
        // between SAM's look and Bubblewrap's mount: the next start bound
        // where the link led, a key folder read-only or a start place
        // writable (review of finding R63). That start has the same pins,
        // so the rename fails.
        guarded.extend(own_mounts);
        // And a place SAM keeps read-only behind a font or theme link
        // ([`Views::read_only_targets`]), strictly inside a writable grant:
        // renaming a folder between the grant and it (`mv
        // ~/dotfiles/fontconfig ~/dotfiles/x` with `~/.config/fontconfig` a
        // link to `../dotfiles/fontconfig/.config/fontconfig`) carried the
        // read-only bind away, and the app put new font rules at the old
        // place, which programs outside the sandbox load through the link.
        guarded.extend(own_locked);
        // Every extra read-only folder as the person wrote it, also one SAM
        // leaves out.
        guarded.extend(
            plan.grants_from(Origin::ExtraRead)
                .map(|g| g.source.clone()),
        );
        guarded.extend(writes_as(|w| *w == Why::Granted));
        // Bound writable after the places bound read-only below, by depth:
        // the extra writable folders, the opened ones and SAM's own binds,
        // besides the user folders above.
        writable_mounts.extend(writes_as(|w| *w == Why::Granted));
        writable_mounts.extend(
            plan.opened
                .iter()
                .filter(|(_, rw)| *rw)
                .map(|(o, _)| o.clone()),
        );
        writable_mounts.extend(
            ctx.extra_binds
                .iter()
                .filter(|(_, _, rw)| *rw)
                .map(|(_, sb, _)| sb.clone()),
        );
        // The folders above SAM's own folders in this start
        // ([`sams_folders`]): where this SAM keeps its own, and the folders
        // that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name, which an installed
        // SAM hides but never uses. Renamed (`mv ~/Games ~/G` with
        // `SAM_DATA_DIR=~/Games/sam`), the empty folder moved along, and
        // the next start no longer found the old folder to hide (batch
        // review of the change that made release builds ignore these
        // switches). Those above the folders named like them are pinned as
        // above every protected place, which they are
        // (`protected_ancestors`, and where a link among them leads through
        // `guarded`).
        let sams = &plan.sams;
        // With the names the preparation made since SAM listed its
        // programs (`programs_to_guard`).
        let programs = programs_to_guard(ctx);
        for p in pins(
            &home,
            views,
            &guarded,
            sams,
            &programs,
            &ReadOnlyBinds {
                places: &read_only,
                writable_mounts: &writable_mounts,
            },
        ) {
            // A pin keeps the guards below it in place, so one that is not
            // there stops the start rather than being left out.
            mount(&p, &|m| {
                m.bind_held("--bind", &p, &p, &home);
            });
        }
        // With the whole home writable, a protected place this start does
        // not hide that really is the home (`~/.config/sam` planted as a
        // link to it) is locked read-only where the app reaches it, which
        // is the whole home (`guard_home`): the start says so, from the
        // answer the sandbox check and the app page take (independent
        // review of decision 9: the home turned read-only without a word).
        if fsp.home && fsp.home_access == Access::Rw {
            if let Some(place) = sam_core::places::protected_place_at_home(&home, sams) {
                notes.push(sam_core::places::home_read_only_note(&place));
            }
        }
        // The mounts of "your files" where they were made, then stable: at
        // equal depth, the order above stays (a pin after the grant it is
        // in, a grant at an entry's place after the entry).
        let at = entries_at.min(mounts.len());
        mounts.splice(at..at, entry_mounts);
        mounts.sort_by_key(|(d, _)| *d);
        let a = &mut self.a;
        for (_, m) in mounts {
            a.v.extend(m.v);
            a.bad.extend(m.bad);
            a.mounts.extend(m.mounts);
            a.changed.extend(m.changed);
            a.swapped.extend(m.swapped);
            a.expected += m.expected;
            a.links.extend(m.links);
        }
        guard_home(a, &home, fsp, views, sams, plan.rebuilt_left_out());
        guard_programs(a, &programs, views, &home);
        // SAM's own binds, from its own folders (links on their way count
        // as theirs), checked where the sandbox shows them, wherever SAM
        // can tell that the sandbox reaches that place without a link
        // ([`reached_without_link`]); bound as before, unchecked, where it
        // cannot.
        for g in plan.grants_from(Origin::SamBind) {
            if reached_without_link(a, &home, &g.dest) {
                a.bind_grant(plan, g);
            } else {
                a.op2(g.op(), &g.source, &g.dest);
            }
        }
    }

    /// Wayland and X11.
    fn display(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let run = Bubblewrap::runtime_dir(ctx);
        let a = &mut self.a;
        let notes = &mut self.notes;
        // Display.
        let mut session_type = "tty";
        if p.display.wayland {
            // The socket with a security context when the runner made one.
            match ctx.wayland_socket.as_ref().or(h.sockets.wayland.as_ref()) {
                Some(sock) => {
                    a.op2("--ro-bind", sock, format!("{run}/wayland-0"));
                    a.setenv("WAYLAND_DISPLAY", "wayland-0");
                    session_type = "wayland";
                }
                None => notes.push(sam_core::i18n::tr("Wayland socket not available")),
            }
        }
        if p.display.x11 {
            match (&h.sockets.x11, &h.sockets.x11_display) {
                (Some(sock), _) => {
                    // The display gets a number of its own inside (see
                    // SANDBOX_X11_DISPLAY), with the cookie rewritten to match.
                    let inner = sandbox_x11_display(&h.sockets);
                    a.op2("--ro-bind", sock, format!("/tmp/.X11-unix/X{inner}"));
                    a.setenv("DISPLAY", format!(":{inner}"));
                    let cookie = ctx.runtime_dir.join("Xauthority");
                    if h.sockets.xauthority.is_some() && cookie.exists() {
                        a.op2("--ro-bind", &cookie, format!("{run}/Xauthority"));
                        a.setenv("XAUTHORITY", format!("{run}/Xauthority"));
                    }
                    if session_type == "tty" {
                        session_type = "x11";
                    }
                }
                _ => notes.push(sam_core::i18n::tr("X11 display not available")),
            }
        }
        a.setenv("XDG_SESSION_TYPE", session_type);
        let (qt, gdk, sdl) = match (
            p.display.wayland && h.sockets.wayland.is_some(),
            p.display.x11 && h.sockets.x11.is_some(),
        ) {
            // Both: Qt chooses (Qt 6 takes Wayland in a Wayland session,
            // Qt 5 X11). The list form "wayland;xcb" stops Qt before 5.12.
            (true, true) => ("", "wayland,x11", "wayland,x11"),
            (true, false) => ("wayland", "wayland", "wayland"),
            (false, true) => ("xcb", "x11", "x11"),
            (false, false) => ("offscreen", "", ""),
        };
        if !qt.is_empty() {
            a.setenv("QT_QPA_PLATFORM", qt);
        }
        if !gdk.is_empty() {
            a.setenv("GDK_BACKEND", gdk);
            a.setenv("SDL_VIDEODRIVER", sdl);
        }
    }

    /// Sound.
    fn audio(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let run = Bubblewrap::runtime_dir(ctx);
        let a = &mut self.a;
        let notes = &mut self.notes;
        // Audio.
        // Sound goes through SAM's sound relay: a PulseAudio socket that
        // plays and records but cannot make the sound server load modules
        // (the sound server's own socket can: audit S-F1). Only when the
        // person allowed it, and the relay cannot run, the sound server's
        // own socket. The raw PipeWire socket reaches cameras and other
        // apps' screen-cast streams (PipeWire restricts only Flatpak apps),
        // so it needs its own permission. Webcam and screen sharing work
        // without it: their portals hand the app a PipeWire connection
        // limited to what the user picked.
        if p.audio.enabled {
            let pulse =
                ctx.sound_socket
                    .as_ref()
                    .or(h.sockets.pulse.as_ref().filter(|_| p.audio.direct));
            if let Some(pulse) = pulse {
                a.op2("--ro-bind", pulse, format!("{run}/pulse/native"));
                a.setenv("PULSE_SERVER", format!("unix:{run}/pulse/native"));
            } else if h.sockets.pulse.is_some() || h.sockets.pipewire.is_some() {
                notes.push(sam_core::i18n::tr("SAM's sound relay is not running, so the app has no sound (the sound server's own connection would let it load code outside the sandbox). The start message says why."));
            } else {
                notes.push(sam_core::i18n::tr(
                    "No sound server found. Audio may not work.",
                ));
            }
        }
        if p.audio.pipewire {
            if let Some(pw) = &h.sockets.pipewire {
                a.op2("--ro-bind", pw, format!("{run}/pipewire-0"));
            }
        }
        if p.audio.alsa_raw {
            a.op2("--dev-bind-try", "/dev/snd", "/dev/snd");
        }
    }

    /// GPU, webcam, game controllers, input, USB, Bluetooth.
    fn devices(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let a = &mut self.a;
        let notes = &mut self.notes;
        // Devices.
        if p.devices.gpu {
            a.op2("--dev-bind-try", "/dev/dri", "/dev/dri");
            for d in &h.gpu_devices {
                if d.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("nvidia"))
                {
                    a.op2("--dev-bind-try", d, d);
                }
            }
        }
        if p.devices.webcam {
            if let Ok(rd) = fs::read_dir("/dev") {
                let mut cams: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .is_some_and(|n| n.to_string_lossy().starts_with("video"))
                    })
                    .collect();
                cams.sort();
                for c in cams {
                    a.op2("--dev-bind-try", &c, &c);
                }
            }
        }
        if p.devices.input {
            a.op2("--dev-bind-try", "/dev/input", "/dev/input");
            a.op2("--dev-bind-try", "/dev/uinput", "/dev/uinput");
        } else if p.devices.gamepads {
            let found = sort_gamepad_nodes(&h.input_devices.nodes, &h.input_devices.udev_data);
            let list = |v: &[PathBuf]| {
                v.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            if !found.refused.is_empty() {
                notes.push(sam_core::i18n::trf(
                    "Not shown as game controllers, as they also report themselves as a keyboard or mouse: {nodes}",
                    &[("nodes", &list(&found.refused))],
                ));
            }
            if !found.unknown.is_empty() {
                notes.push(sam_core::i18n::trf(
                    "Not shown as game controllers, as udev has no record of what they are: {nodes}",
                    &[("nodes", &list(&found.unknown))],
                ));
            }
            if found.shown.is_empty() && found.refused.is_empty() && found.unknown.is_empty() {
                notes.push(sam_core::i18n::tr("No game controller is plugged in; controllers connected later are not seen until the app restarts"));
            }
            bind_watched(
                a,
                &mut self.watched_devices,
                &h.input_devices.nodes,
                found.shown,
            );
        }
        if p.devices.usb {
            a.op2("--dev-bind-try", "/dev/bus/usb", "/dev/bus/usb");
        }
        if p.devices.bluetooth && p.dbus.system.mode == DbusMode::None {
            notes.push(sam_core::i18n::tr(
                "Bluetooth needs the system D-Bus; not granted",
            ));
        }
        // Private shared memory: the host's /dev/shm would be a side channel
        // to other programs' segments.
        a.op1("--tmpfs", "/dev/shm");

        // Input methods: IBus talks to its portal frontend instead of its
        // private socket (Fcitx5 finds its portal frontend on its own).
        if p.integrations.input_method {
            a.setenv("IBUS_USE_PORTAL", "1");
            if p.dbus.session.mode == DbusMode::None {
                notes.push(sam_core::i18n::tr(
                    "Input method needs the session D-Bus; not granted",
                ));
            }
        }
    }

    /// Session and system bus (filtered through the proxy, full, or none).
    fn dbus(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let run = Bubblewrap::runtime_dir(ctx);
        let a = &mut self.a;
        let notes = &mut self.notes;
        // D-Bus.
        match p.dbus.session.mode {
            DbusMode::None => a.setenv("NO_AT_BRIDGE", "1"),
            DbusMode::Full => match &h.sockets.dbus_session {
                Some(sock) => {
                    a.op2("--ro-bind", sock, format!("{run}/bus"));
                    a.setenv("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={run}/bus"));
                }
                None => notes.push(sam_core::i18n::tr("session D-Bus socket not found")),
            },
            DbusMode::Filtered => match &ctx.dbus_proxy_socket {
                Some(proxy) => {
                    a.op2("--ro-bind", proxy, format!("{run}/bus"));
                    a.setenv("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={run}/bus"));
                }
                None => {
                    a.setenv("NO_AT_BRIDGE", "1");
                    // A missing filter says what to do for the kind of
                    // build. A filter that is there has nothing to filter
                    // on a computer without a session bus, and the start
                    // then skips it without a warning of its own, so the
                    // note gives that reason, as a full session bus does.
                    // A filter that is there but did not start (the
                    // start's own warning says why) gets no advice to
                    // install anything.
                    notes.push(if h.tools.xdg_dbus_proxy.is_none() {
                        sam_core::i18n::tr(sam_core::warnings::missing_dbus_filter(
                            sam_core::util::DbusProxySource::of_this_build(),
                            sam_core::warnings::FilterTextPlace::StartNote,
                        ))
                    } else if h.sockets.dbus_session.is_none() {
                        sam_core::i18n::tr("session D-Bus socket not found")
                    } else {
                        sam_core::i18n::tr(
                            "filtered D-Bus requested but no proxy is running; session bus disabled",
                        )
                    });
                }
            },
        }
        match p.dbus.system.mode {
            DbusMode::None => {}
            DbusMode::Full => {
                if let Some(sys) = &h.sockets.dbus_system {
                    a.op2("--ro-bind", sys, sys);
                }
            }
            DbusMode::Filtered => {} // loads as none; nothing is passed in
        }
    }

    /// Other sockets (SSH agent, …).
    fn sockets(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let run = Bubblewrap::runtime_dir(ctx);
        let a = &mut self.a;
        let notes = &mut self.notes;
        // Sockets.
        if p.sockets.ssh_agent {
            if let Some(s) = &h.sockets.ssh_agent {
                a.op2("--ro-bind", s, format!("{run}/ssh-agent.sock"));
                a.setenv("SSH_AUTH_SOCK", format!("{run}/ssh-agent.sock"));
            }
        }
        if p.sockets.cups {
            a.ro("/run/cups/cups.sock");
        }
        // Extra sockets: only real socket files, so this setting can never
        // grant access to a folder or an ordinary file. Bound from where
        // their links lead, checked there (review SB-4: an app that could
        // write the socket's folder replaced the socket with a link to the
        // real session bus, and the bind followed it).
        let plan = self.plan;
        let views = &plan.views;
        // Writable for the app: its grants (seen at their real place),
        // SAM's folders (its private home among them) and the host side of
        // a writable extra bind (the views know only where those are shown).
        // `shown_writable`: also under another name of the same place (the
        // home kept behind a link, `/home` to `/var/home`).
        let app_can_change = |d: &Path| {
            shown_writable(views, d)
                || sam_core::places::inside_sams_folders(d, &plan.sams)
                || ctx
                    .extra_binds
                    .iter()
                    .any(|(h, _, rw)| *rw && d.starts_with(resolve(h)))
        };
        for s in &p.sockets.custom {
            let sp = expand_home(s);
            if link_the_app_can_change(&sp, &app_can_change) {
                notes.push(sam_core::i18n::trf(
                    "{path} is reached through a link in a folder the app can change; it is not passed into the sandbox. List the socket by its real place.",
                    &[("path", &sp.display())],
                ));
                continue;
            }
            let real = resolve(&sp);
            // Checked here, bound by name later: in a folder the app can
            // change, a running copy of it could swap the socket for a
            // link to another one (the session bus) in between, and the
            // bind would follow that link (review B2 R55). Every folder
            // above it counts too: a folder the app can rename moves a
            // read-only grant below it along, and a new one takes its name.
            if real.ancestors().skip(1).any(app_can_change) {
                notes.push(sam_core::i18n::trf(
                    "{path} lies below a folder the app can change, so the app could swap it for another socket during the start; this setting does not pass it in. Where the app may use that folder, it still reaches the socket there.",
                    &[("path", &sp.display())],
                ));
                continue;
            }
            if !is_socket(&real) {
                notes.push(sam_core::i18n::trf(
                    "{path} is not a socket; it is not passed into the sandbox",
                    &[("path", &sp.display())],
                ));
                continue;
            }
            let shown = sp.to_string_lossy();
            let lands = real.to_string_lossy();
            // Passed in only when the listed name was rated dangerous in
            // the same way as where it leads: a name that looks like a key
            // agent must not open the session bus, while Docker's name may
            // lead to Podman (review of owner decision 11 of 2026-11-23).
            let kind = sam_core::permissions::dangerous_socket_kind;
            if let Some(why) = sam_core::permissions::dangerous_socket(&lands)
                .filter(|_| kind(&shown) != kind(&lands))
            {
                notes.push(sam_core::i18n::trf(
                    "{path} leads elsewhere: {why}. It is not passed into the sandbox; list that socket by its real place if the app needs it.",
                    &[("path", &sp.display()), ("why", &why)],
                ));
                continue;
            }
            // The socket SAM judged, opened where it really is without
            // following any link, and checked by SAM's helper at the name it
            // is listed by, before the app runs: another program with its own
            // access to that folder that swaps it for another socket while the
            // start is prepared ends the start ([`Args::bind_held`]). Only
            // where SAM can tell that the sandbox reaches that name without a
            // link ([`reached_without_link`]); elsewhere bound as before.
            if !reached_without_link(a, &h.home, &sp) {
                a.op2("--bind-try", &real, &sp);
                continue;
            }
            if a.bind_held("--bind-try", &real, &sp, &h.home) == HeldBind::Missing {
                notes.push(not_there_note(s));
            }
        }

        // SAM's own folders, wherever they are: an empty, throwaway folder
        // in their place whenever anything would show them: a grant, a
        // folder opened with the app ("Open with", a path on the command
        // line) or a bind of SAM's runner. Otherwise an app could change
        // another app's unpacked files (regression: an opened folder on a
        // drive that held SAM's moved unpack folder showed it, writable).
        // Every place the sandbox shows them, also through a link in a
        // granted path (audit S-F3). Also the folders named like them that
        // count as SAM's in this start ([`sams_folders`]), wherever they
        // lead (independent reviews of decision 9). The same list of SAM's
        // folders as the first hiding in the home's protections
        // (`guard_home`): the start's plan decides it once. This hiding also
        // covers the places a grant shows only something inside of, and the
        // folders under a bind of SAM's at another path, which the first
        // does not, so both stay.
        let sams = &plan.sams;
        for (d, places) in sams_hiding(views, sams) {
            // Each checked by SAM's helper before the app runs, as the
            // first hiding in the home's protections ([`Args::cover`]); the
            // same place hidden twice is checked once. None where the
            // start's rebuilt read-only home leaves the folder out: nothing
            // is there ([`StartPlan::rebuilt_left_out`]).
            for c in places {
                if !plan.rebuilt_left_out().contains(&c) {
                    a.cover(Cover::Tmpfs, &c);
                }
            }
            // Where a bind shows it under another path in the sandbox.
            for (h, sb, _) in &ctx.extra_binds {
                if h != sb {
                    if let Ok(rel) = d.strip_prefix(h) {
                        a.cover(Cover::Tmpfs, &sb.join(rel));
                    }
                }
            }
        }
    }

    /// The cleared environment, then only safe variables.
    fn environment(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        let h = &ctx.host;
        let home = h.home.clone();
        let run = Bubblewrap::runtime_dir(ctx);
        // Where the app starts, never a folder it cannot see (audit L-F16:
        // `cd ~/private/clientX && sam-jail run app` told the app that
        // path, even without access to the home).
        // As text here: a name that is not text has already stopped the
        // start where the home is mounted and at `--chdir`.
        let start_dir = self.start_dir().to_string_lossy().into_owned();
        let a = &mut self.a;
        // Environment.
        a.setenv("HOME", home.to_string_lossy());
        a.setenv("USER", &h.user);
        a.setenv("LOGNAME", &h.user);
        a.setenv("SHELL", "/bin/sh");
        if p.dbus.session.mode != DbusMode::None {
            // Link opener shims (see OPEN_SHIM), written by write_identity_files,
            // and Room service's stand-in for Bubblewrap.
            a.op2("--ro-bind-try", ctx.runtime_dir.join("bin"), "/run/sam/bin");
            a.setenv("PATH", "/run/sam/bin:/usr/local/bin:/usr/bin:/bin");
        } else if ctx.room_socket.is_some() {
            // Without the bus, no link openers (they need it): only Room
            // service's stand-in for Bubblewrap.
            a.op2(
                "--ro-bind-try",
                ctx.runtime_dir.join("bin-rooms"),
                "/run/sam/bin",
            );
            a.setenv("PATH", "/run/sam/bin:/usr/local/bin:/usr/bin:/bin");
        } else {
            a.setenv("PATH", "/usr/local/bin:/usr/bin:/bin");
        }
        a.setenv("XDG_RUNTIME_DIR", &run);
        a.setenv("SAM_SANDBOX", "bubblewrap");
        let sound = p.audio.enabled
            && (ctx.sound_socket.is_some() || (p.audio.direct && h.sockets.pulse.is_some()));
        if !sound && !p.audio.alsa_raw {
            // Without sound access, SDL (games, emulators) finds no audio
            // output and refuses to start; its silent driver lets it run.
            // Before the settings below, which may choose otherwise.
            a.setenv("SDL_AUDIODRIVER", "dummy");
            a.setenv("SDL_AUDIO_DRIVER", "dummy");
        }
        for k in ENV_FORWARD {
            if let Some(v) = forwarded_value(k, |n| std::env::var(n).ok()) {
                a.setenv(k, v);
            }
        }
        // The app's own variables, last, so they win as before. With SAM's
        // helper they go to the helper's file instead: it sets them for the
        // app alone once its layers are in place. Its own loader never sees
        // them, so `LD_PRELOAD=/opt/app/lib/x.so` or `LD_LIBRARY_PATH` cannot
        // run the app's code before Landlock and the syscall filter (review
        // SB-5).
        let mut own: Vec<(String, String)> = Vec::new();
        for k in &p.environment.passthrough {
            if let Some(v) = forwarded_value(k, |n| std::env::var(n).ok()) {
                own.push((k.clone(), v));
            }
        }
        for (k, v) in ctx.resolved_app_env(&ctx.appdir_in_sandbox()) {
            own.push((k, v));
        }
        own.push(("OWD".into(), start_dir));
        for (k, v) in &p.environment.set {
            // Only proper variable names; values may be anything but NUL.
            let valid = k
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if valid && !v.contains('\0') {
                own.push((k.clone(), v.clone()));
            }
        }
        if ctx.helper.is_some() {
            self.exec_env = own;
        } else {
            for (k, v) in own {
                a.setenv(&k, v);
            }
        }
    }

    /// The folder the app starts in: the one it was started from, if the app
    /// sees it (granted, or holding a file named on the command line, `hx
    /// notes.txt`, so that relative names find the file); else its home.
    fn start_dir(&self) -> PathBuf {
        let ctx = self.ctx;
        let in_owd = self
            .plan
            .opened
            .iter()
            .any(|(p, _)| p.starts_with(&ctx.owd) || ctx.owd.starts_with(p));
        let views = &self.plan.views;
        if views.visible(&ctx.owd) || views.visible(&resolve(&ctx.owd)) || in_owd {
            ctx.owd.clone()
        } else {
            ctx.host.home.clone()
        }
    }

    /// Working directory, SAM's helper (Landlock, syscall filter, the app's start), extra arguments, and the command itself.
    fn finish_command(&mut self) {
        let ctx = self.ctx;
        let p = &ctx.permissions;
        // Working directory: the same folder as `$OWD`.
        let chdir = self.start_dir();
        let a = &mut self.a;
        a.push("--chdir").path(&chdir);

        // Room service's socket.
        if let Some(socket) = &ctx.room_socket {
            a.op2("--bind", socket, "/run/sam/rooms");
        }
        // Landlock helper.
        let mut cmd: Vec<String> = Vec::new();
        if let Some(helper) = &ctx.helper {
            a.op2("--ro-bind", &helper.binary, HELPER_INSIDE);
            a.op2("--ro-bind", &helper.spec, "/run/sam/sandbox.json");
            cmd.extend([
                HELPER_INSIDE.into(),
                "--sandbox-exec".into(),
                "/run/sam/sandbox.json".into(),
                "--".into(),
            ]);
        }
        if let Some(tracer) = &ctx.tracer {
            cmd.extend(tracer.iter().cloned());
        }
        a.raw(&p.advanced.extra_bwrap_args);
        // The folders rebuilt for the whole home shown read-only, after
        // every mount below them, the deepest first: each empty folder of
        // the sandbox's own becomes read-only. Bubblewrap remounts only the
        // mount at that place, never one below it, so a writable user
        // folder or extra folder inside stays writable (checked in the
        // test container with Bubblewrap 0.9).
        for f in self.plan.rebuilt_folders().iter().rev() {
            a.push("--remount-ro").path(f);
        }
        // Everything is mounted: make the sandbox root itself read-only.
        // (/tmp, /var/tmp, $XDG_RUNTIME_DIR and $HOME are separate mounts.)
        a.push("--remount-ro").push("/");
        a.push("--");
        cmd.push(ctx.entry_in_sandbox());
        cmd.extend(ctx.args.iter().cloned());
        a.v.extend(cmd);
    }
}

/// Folders where AppImages bundle libraries, relative to the app folder.
const BUNDLED_LIB_DIRS: &[&str] = &[
    "usr/lib",
    "lib",
    "usr/lib64",
    "lib64",
    "usr/lib/x86_64-linux-gnu",
    "lib/x86_64-linux-gnu",
    "usr/lib/aarch64-linux-gnu",
    "lib/aarch64-linux-gnu",
];
/// Where the system keeps its libraries.
const SYSTEM_LIB_DIRS: &[&str] = &[
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
];

/// What is wrong with the person's raw Bubblewrap arguments, read the way
/// Bubblewrap reads them, each option with its values.
#[derive(Debug, PartialEq, Eq)]
enum RawProblem {
    /// The list ends inside this option, still missing values: they would
    /// be taken from SAM's own arguments after it.
    Unfinished(String),
    /// A word where an option belongs (or `--`): Bubblewrap would take it
    /// as the program to run, before SAM's read-only root and its helper.
    NotAnOption(String),
    /// An option SAM does not know: how many values follow is unknown.
    Unknown(String),
    /// `--args`: Bubblewrap reads more arguments from a descriptor, which
    /// no reader of the arguments sees, so SAM could not look at the
    /// places they make before Bubblewrap makes them (owner decision of
    /// 2026-11-30, part B).
    FromDescriptor(String),
}

/// The first problem in the raw arguments `args`, if any.
fn raw_problem(args: &[String]) -> Option<RawProblem> {
    let mut i = 0;
    while let Some(word) = args.get(i) {
        if word == "--" || !word.starts_with("--") {
            return Some(RawProblem::NotAnOption(word.clone()));
        }
        if word == "--args" {
            return Some(RawProblem::FromDescriptor(word.clone()));
        }
        let Some(n) = sam_core::sandbox::bwrap_values(word) else {
            return Some(RawProblem::Unknown(word.clone()));
        };
        if i + n >= args.len() && n > 0 {
            return Some(RawProblem::Unfinished(word.clone()));
        }
        i += 1 + n;
    }
    None
}

/// `(system copy, place inside the sandbox)` for every bundled library in
/// `advanced.system_libraries`. Only plain library names count, the
/// system copy must exist and resolve to a file under /usr or /lib, and
/// only libraries the app really bundles are replaced: files the app
/// folder as SAM unpacked it holds itself, reached through no link that
/// leaves it ([`real_place_walk`]). Each bind is made once.
///
/// Without a writable app folder the system's copy is bound at the name
/// the app uses, as always: the app folder is shown read-only, and a link
/// of its own on the way leads Bubblewrap to the same file inside it. With
/// a writable app folder it is bound at the file's real place in the app
/// as SAM unpacked it, so no link lies on the way: SAM's look before setup
/// stops at a link the overlay shows on the way to a place Bubblewrap
/// makes there, and it checks that real place as every other (owner
/// decision of 2026-11-30, part B).
pub fn system_library_binds(ctx: &LaunchContext) -> Vec<(PathBuf, PathBuf)> {
    system_library_plan(ctx).0
}

/// [`system_library_binds`], and a note for each library the system has
/// but SAM replaces nowhere because the app reaches its own copy only
/// through a link that leads out of the app or to no file: the person who
/// asked for the system's copy (a repair step does) learns that it did
/// not take effect, and why. A library the app does not bundle stays
/// unnamed, as before, also where one of the library folders is itself a
/// link out of the app or to no file: no copy of the app's lies there.
fn system_library_plan(ctx: &LaunchContext) -> (Vec<(PathBuf, PathBuf)>, Vec<String>) {
    let layered = ctx.appdir_overlay.is_some() && ctx.permissions.advanced.writable_appdir;
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut notes = Vec::new();
    for name in &ctx.permissions.advanced.system_libraries {
        if !is_library_name(name) {
            continue;
        }
        let Some(host) = SYSTEM_LIB_DIRS
            .iter()
            .filter_map(|d| fs::canonicalize(Path::new(d).join(name)).ok())
            .find(|p| system_copy_ok(p))
        else {
            continue;
        };
        let mut bound = false;
        let mut why = NoRealPlace::Absent;
        for d in BUNDLED_LIB_DIRS {
            let rel = Path::new(d).join(name);
            let real = match real_place_walk(&ctx.appdir, &rel) {
                Ok(real) => real,
                // A link out of the app weighs more than one to no file.
                Err(w) => {
                    why = why.max(w);
                    continue;
                }
            };
            bound = true;
            let bind = (
                host.clone(),
                ctx.sandbox_appdir.join(if layered { &real } else { &rel }),
            );
            if !out.contains(&bind) {
                out.push(bind);
            }
        }
        if !bound {
            notes.extend(library_left_note(name, why));
        }
    }
    (out, notes)
}

/// The start's note for a library SAM did not replace, in plain words;
/// none where the app simply does not bundle it.
fn library_left_note(name: &str, why: NoRealPlace) -> Option<String> {
    match why {
        NoRealPlace::Absent => None,
        NoRealPlace::LeadsToNoFile => Some(sam_core::i18n::trf(
            "SAM did not replace the app's own copy of {library} with the system's copy, because the app reaches its copy through a link that leads to no file.",
            &[("library", &name)],
        )),
        NoRealPlace::LeadsOut => Some(sam_core::i18n::trf(
            "SAM did not replace the app's own copy of {library} with the system's copy, because the app reaches its copy through a link that leads out of the app.",
            &[("library", &name)],
        )),
    }
}

/// Why a path in the app folder has no real place inside it
/// ([`real_place_walk`]), from the least to the most telling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NoRealPlace {
    /// The app does not bundle the file there: nothing at a name the path
    /// itself gives, or a folder the path names is a link that leads out
    /// of the app or to no file, so no file of the app's lies there.
    Absent,
    /// The app has its own entry at the file's name, and a link on the way
    /// from it leads to nothing, in a loop, or to something that is not a
    /// plain file.
    LeadsToNoFile,
    /// The app has its own entry at the file's name, and a link on the way
    /// from it leads out of the app folder: an absolute link, or a `..`
    /// above its top.
    LeadsOut,
}

/// How many links one path may pass through, as Linux counts them
/// (`MAXSYMLINKS`); more is taken as a loop.
const MAX_LINKS: usize = 40;

/// The real place of the file at `rel` in the app folder as SAM unpacked
/// it, at `appdir`, below that folder: `rel` with every link on the way,
/// and a link at the file itself, resolved one name at a time inside that
/// folder alone. None where that leaves the folder (a `..` above its
/// top), meets an absolute link (SAM keeps them when it unpacks, and in
/// the sandbox they lead elsewhere than on the computer), passes more than
/// [`MAX_LINKS`] links (a loop), leads nowhere, or ends at anything but a
/// plain file. Bubblewrap follows such a link while it binds the system's
/// copy at that name and, before 0.12.0, makes the file where it leads,
/// outside the sandbox. Only the app as SAM unpacked it is read, which no
/// app can change, never the layer that takes the changes to a writable
/// app folder (owner decision of 2026-11-30, part B).
///
/// Where there is none, the error says why, for the start's notes: a
/// `..` above the top or an absolute link leads out of the app; a name a
/// link gave that leads nowhere, a loop, or a place a link gave that is
/// not a plain file is a link that leads to no file; a missing name the
/// path itself gives is a file the app does not bundle there. Each of the
/// first two counts only once the walk has reached the file's own name:
/// before, it is a folder the path names that leads out of the app or to
/// no file, where the app bundles no file either.
fn real_place_walk(appdir: &Path, rel: &Path) -> Result<PathBuf, NoRealPlace> {
    use std::ffi::OsString;
    use std::path::Component;
    /// The names still to walk, the next one last, each with whether a
    /// link gave it; `None` is a `..`.
    type Ahead = Vec<(Option<OsString>, bool)>;
    fn push_parts(ahead: &mut Ahead, p: &Path, from_link: bool) {
        for c in p.components().rev() {
            match c {
                Component::Normal(n) => ahead.push((Some(n.to_os_string()), from_link)),
                Component::ParentDir => ahead.push((None, from_link)),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }
    }
    if rel.has_root() {
        return Err(NoRealPlace::LeadsOut);
    }
    /// The walk itself, over `ahead`; `own_ahead` counts the names the
    /// path itself gives that are still ahead.
    fn walk(
        appdir: &Path,
        ahead: &mut Ahead,
        own_ahead: &mut usize,
    ) -> Result<PathBuf, NoRealPlace> {
        let mut real = PathBuf::new();
        let mut links = 0;
        let mut missing = NoRealPlace::Absent;
        while let Some((part, from_link)) = ahead.pop() {
            if !from_link {
                *own_ahead -= 1;
            }
            missing = if from_link {
                NoRealPlace::LeadsToNoFile
            } else {
                NoRealPlace::Absent
            };
            let Some(name) = part else {
                // `..`: the folder above, never above the app folder's top.
                if !real.pop() {
                    return Err(NoRealPlace::LeadsOut);
                }
                continue;
            };
            let here = real.join(&name);
            let meta = fs::symlink_metadata(appdir.join(&here)).map_err(|_| missing)?;
            if meta.file_type().is_symlink() {
                links += 1;
                let target =
                    fs::read_link(appdir.join(&here)).map_err(|_| NoRealPlace::LeadsToNoFile)?;
                if target.has_root() {
                    return Err(NoRealPlace::LeadsOut);
                }
                if links > MAX_LINKS || target.as_os_str().is_empty() {
                    return Err(NoRealPlace::LeadsToNoFile);
                }
                push_parts(ahead, &target, true);
            } else if meta.is_dir() {
                real = here;
            } else if meta.is_file() && ahead.is_empty() {
                return Ok(here);
            } else {
                return Err(missing);
            }
        }
        // The way ended at a folder.
        Err(missing)
    }
    let mut ahead = Ahead::new();
    push_parts(&mut ahead, rel, false);
    // While a name the path itself gives is still ahead, the walk is on the
    // way to the file's own name, in a folder the path names or where a
    // link in its place leads.
    let mut own_ahead = ahead.len();
    // A folder the path names that is a link out of the app or to no file
    // holds no file of the app's: the app bundles none at that name, so no
    // copy of its own is left in place there.
    walk(appdir, &mut ahead, &mut own_ahead).map_err(|w| {
        if own_ahead > 0 {
            NoRealPlace::Absent
        } else {
            w
        }
    })
}

/// [`real_place_walk`]'s real place alone, for the tests.
#[cfg(test)]
fn real_place_inside(appdir: &Path, rel: &Path) -> Option<PathBuf> {
    real_place_walk(appdir, rel).ok()
}

/// Whether `p` (a resolved path) may replace a bundled library: a plain
/// file of the system's, under /usr or /lib.
fn system_copy_ok(p: &Path) -> bool {
    p.is_file() && (p.starts_with("/usr") || p.starts_with("/lib"))
}

/// Display number of X11 inside every sandbox.
///
/// X11 libraries look for the display's *abstract* socket first. SAM's
/// Landlock layer blocks abstract sockets outside the sandbox, which newer
/// libxcb answers by using the socket file, but the older libxcb many
/// AppImages bundle stops at "permission denied" (Qt and Java apps then
/// cannot open a window even with X11 allowed). Under a number the host does
/// not use, the abstract lookup finds nothing ("not found"), and every libxcb
/// goes on to the socket file, which is the real display.
pub const SANDBOX_X11_DISPLAY: u32 = 99;

fn sandbox_x11_display(s: &sam_core::host::Sockets) -> u32 {
    let host = s
        .x11_display
        .as_deref()
        .and_then(sam_core::host::x11_display_number)
        .and_then(|n| n.parse::<u32>().ok());
    if host == Some(SANDBOX_X11_DISPLAY) {
        SANDBOX_X11_DISPLAY + 1
    } else {
        SANDBOX_X11_DISPLAY
    }
}

/// Copies the X11 cookies for the host display into the launch folder, with
/// the display number changed to the one the sandbox uses. Cookies for other
/// displays are left out.
fn write_xauthority(ctx: &LaunchContext) -> Result<()> {
    let s = &ctx.host.sockets;
    let (Some(src), Some(display)) = (&s.xauthority, &s.x11_display) else {
        return Ok(());
    };
    let Some(host_num) = sam_core::host::x11_display_number(display) else {
        return Ok(());
    };
    let Ok(data) = fs::read(src) else {
        return Ok(());
    };
    let out = rewrite_xauthority(&data, &host_num, &sandbox_x11_display(s).to_string());
    // Readable by the user alone from the moment it exists, and a link
    // left at its place is replaced, not followed (audit S-F18).
    sam_core::util::atomic_write(&ctx.runtime_dir.join("Xauthority"), &out)
}

/// Xauthority records are: family (u16), then address, number, name and
/// data, each as a big-endian u16 length and the bytes. Records for display
/// `from` (or for any display, empty number) are kept with number `to`.
fn rewrite_xauthority(data: &[u8], from: &str, to: &str) -> Vec<u8> {
    fn field(d: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let len = u16::from_be_bytes([*d.get(*pos)?, *d.get(*pos + 1)?]) as usize;
        let v = d.get(*pos + 2..*pos + 2 + len)?.to_vec();
        *pos += 2 + len;
        Some(v)
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 2 <= data.len() {
        let family = [data[pos], data[pos + 1]];
        pos += 2;
        let (Some(addr), Some(num), Some(name), Some(cookie)) = (
            field(data, &mut pos),
            field(data, &mut pos),
            field(data, &mut pos),
            field(data, &mut pos),
        ) else {
            break;
        };
        if num != from.as_bytes() && !num.is_empty() {
            continue;
        }
        out.extend_from_slice(&family);
        for f in [
            addr.as_slice(),
            to.as_bytes(),
            name.as_slice(),
            cookie.as_slice(),
        ] {
            out.extend_from_slice(&(f.len() as u16).to_be_bytes());
            out.extend_from_slice(f);
        }
    }
    out
}

/// The /etc/hosts of a sandbox without the network: only the loopback names.
pub const LOCALHOST_ONLY_HOSTS: &str =
    "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n";

/// Write the synthetic passwd/group files referenced by the command.
pub fn write_identity_files(ctx: &LaunchContext) -> Result<()> {
    fs::create_dir_all(&ctx.runtime_dir)?;
    let h = &ctx.host;
    if ctx.permissions.display.x11 {
        write_xauthority(ctx)?;
    }
    fs::write(
        ctx.runtime_dir.join("passwd"),
        format!(
            "{u}:x:{uid}:{gid}:{u}:{home}:/bin/sh\nnobody:x:65534:65534:Nobody:/:/usr/bin/nologin\n",
            u = h.user,
            uid = h.uid,
            gid = h.gid,
            home = h.home.display()
        ),
    )?;
    fs::write(
        ctx.runtime_dir.join("group"),
        format!("{u}:x:{gid}:\nnobody:x:65534:\n", u = h.user, gid = h.gid),
    )?;
    fs::write(ctx.runtime_dir.join("hosts"), LOCALHOST_ONLY_HOSTS)?;
    let bin = ctx.runtime_dir.join("bin");
    fs::create_dir_all(&bin)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let tools = ctx.runtime_dir.join("tools");
        fs::create_dir_all(&tools)?;
        for (name, script) in TOOL_SHIMS {
            let f = tools.join(name);
            fs::write(&f, script)?;
            fs::set_permissions(&f, fs::Permissions::from_mode(0o755))?;
        }
        let shim = bin.join("sam-open");
        fs::write(&shim, OPEN_SHIM)?;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755))?;
        for name in OPEN_SHIM_NAMES {
            let link = bin.join(name);
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink("sam-open", &link)?;
        }
    }
    Ok(())
}

/// Whether reaching `p` passes a link that sits in a folder the app can
/// change (`app_can_change`, asked with the folder's real place): the app
/// could have put that link there, pointing anywhere. Followed the way the
/// kernel does, link by link; a path with too many links counts as one
/// (the one rule every bind through links takes,
/// [`sam_core::places::link_the_app_could_plant`]).
fn link_the_app_can_change(p: &Path, app_can_change: &dyn Fn(&Path) -> bool) -> bool {
    let way = sam_core::places::follow(p);
    sam_core::places::link_the_app_could_plant(&way, app_can_change).is_some()
}

/// True for an existing Unix socket (not a folder, file or device).
pub fn is_socket(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// Kernel module folders a GPU driver needs to see: NVIDIA's (`nvidia`,
/// `nvidia_drm`, `nvidia_modeset`, `nvidia_uvm`).
fn gpu_module_dirs(sys_module: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(sys_module)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("nvidia"))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Shows each device node by name and notes what it is now, so that SAM
/// takes it out of the running sandbox once its name shows anything else
/// (unplugged, or another device at its number: sam-runner `device_watch`,
/// review R56). A node that is gone already is not shown. Their folder
/// (`dir`) is a read-only folder of its own: as a mount point it cannot be
/// renamed or replaced from inside, so the node SAM takes out is always at
/// the name SAM knows.
fn bind_watched(
    a: &mut Args,
    watched: &mut Vec<sam_core::sandbox::WatchedDevice>,
    dir: &Path,
    nodes: Vec<PathBuf>,
) {
    use std::os::unix::fs::MetadataExt;
    a.op1("--tmpfs", dir);
    for d in nodes {
        let Ok(md) = fs::metadata(&d) else {
            continue;
        };
        let before = a.v.len();
        a.op2("--dev-bind-try", &d, &d);
        if a.v.len() == before {
            continue;
        }
        watched.push(sam_core::sandbox::WatchedDevice {
            path: d,
            dev: md.dev(),
            ino: md.ino(),
            rdev: md.rdev(),
        });
    }
    a.push("--remount-ro").path(dir);
}

/// What udev records for an input device that also makes it a keyboard
/// or a pointer (a mouse or something that moves the pointer like one).
/// A device with any of these is never passed as a game controller, also
/// when it reports itself as a joystick too (review R56). Any value but
/// `0` counts.
const NOT_A_GAME_CONTROLLER: [&str; 6] = [
    "ID_INPUT_KEYBOARD",
    "ID_INPUT_MOUSE",
    "ID_INPUT_TOUCHPAD",
    "ID_INPUT_TOUCHSCREEN",
    "ID_INPUT_TABLET",
    "ID_INPUT_POINTINGSTICK",
];

/// The input nodes "Game controllers" looked at, sorted by what is done
/// with them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GamepadNodes {
    /// Joysticks, shown to the app.
    pub shown: Vec<PathBuf>,
    /// Joysticks that also report themselves as a keyboard or pointer.
    pub refused: Vec<PathBuf>,
    /// Joystick nodes (`js*`) and other input nodes udev has no record
    /// for: what they are cannot be told.
    pub unknown: Vec<PathBuf>,
}

/// Joystick device nodes: `js*` and `event*` nodes that udev recorded as
/// a joystick (`E:ID_INPUT_JOYSTICK=1` in `/run/udev/data/c13:<minor>`)
/// and not also as a keyboard or pointer ([`NOT_A_GAME_CONTROLLER`]), so
/// the app cannot log keystrokes or follow the pointer. A node udev has no
/// record for is left out: what it is cannot be told.
pub fn gamepad_nodes(dev_input: &Path, udev_data: &Path) -> Vec<PathBuf> {
    sort_gamepad_nodes(dev_input, udev_data).shown
}

/// [`gamepad_nodes`], with what was left out and why.
pub fn sort_gamepad_nodes(dev_input: &Path, udev_data: &Path) -> GamepadNodes {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut out = GamepadNodes::default();
    let Ok(rd) = fs::read_dir(dev_input) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let path = e.path();
        let Ok(md) = fs::metadata(&path) else {
            continue;
        };
        if !md.file_type().is_char_device() {
            continue;
        }
        let js = name.starts_with("js");
        if !(js || name.starts_with("event")) {
            continue;
        }
        let rdev = md.rdev();
        let (major, minor) = (libc_major(rdev), libc_minor(rdev));
        let Ok(record) = fs::read_to_string(udev_data.join(format!("c{major}:{minor}"))) else {
            if js {
                out.unknown.push(path);
            }
            continue;
        };
        // `E:NAME=VALUE` lines: udev's properties of the device.
        let value = |key: &str| {
            record.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("E:")
                    .and_then(|kv| kv.strip_prefix(key))
                    .and_then(|v| v.strip_prefix('='))
            })
        };
        if value("ID_INPUT_JOYSTICK") != Some("1") {
            continue;
        }
        if NOT_A_GAME_CONTROLLER
            .iter()
            .any(|k| value(k).is_some_and(|v| v != "0"))
        {
            out.refused.push(path);
        } else {
            out.shown.push(path);
        }
    }
    out.shown.sort();
    out.refused.sort();
    out.unknown.sort();
    out
}

fn libc_major(dev: u64) -> u64 {
    ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff)
}

fn libc_minor(dev: u64) -> u64 {
    ((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stand-in for a tool that would start programs outside the
    /// sandbox covers the real file, also where the tool is a link (audit
    /// S-F14); a tool that is not installed needs none.
    #[test]
    fn stand_ins_cover_the_real_tool_also_behind_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("usr/bin");
        let lib = tmp.path().join("usr/lib/systemd");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&lib).unwrap();
        fs::write(lib.join("systemd-run"), "real").unwrap();
        std::os::unix::fs::symlink("../lib/systemd/systemd-run", bin.join("systemd-run")).unwrap();
        fs::write(bin.join("flatpak-spawn"), "real").unwrap();
        let (a, b, c) = (
            bin.join("systemd-run"),
            bin.join("flatpak-spawn"),
            bin.join("missing"),
        );
        let tools = [
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            c.to_str().unwrap(),
        ];
        let got = hidden_tool_targets(&tools);
        assert_eq!(
            got,
            vec![
                (
                    "systemd-run".into(),
                    lib.join("systemd-run").canonicalize().unwrap()
                ),
                ("flatpak-spawn".into(), b.canonicalize().unwrap()),
            ]
        );
    }
    use sam_core::sandbox::sample_context;

    fn args_of(ctx: &LaunchContext) -> Vec<String> {
        Bubblewrap.build(ctx).unwrap().args
    }

    /// The list the sandbox check reads ([`system_places`]) holds every
    /// folder of this computer the sandbox binds at its own place inside a
    /// folder it makes itself (`/etc`, `/run`, `/dev`, `/sys`, and `/usr`
    /// where only part of it is shown), the places links there lead to
    /// among them, with nothing granted, with each device, sound, raw
    /// sound, the bus and the network granted alone, and with all of them:
    /// a bind added to the sandbox and not to the list would fail a correct
    /// sandbox's check, and so would a list that names a setting's places
    /// under the wrong setting (review of PR 208, N-R5: with all of them on
    /// or off together, a wrong condition for one setting passed). Not the
    /// runtime folder (sockets). And the other way: the sandbox binds each
    /// folder of this computer the list holds, under the same settings, so
    /// a bind removed while the list keeps it would cost the check a probe.
    #[test]
    fn the_checks_list_of_system_places_holds_every_folder_the_sandbox_binds_there() {
        let binds = [
            "--ro-bind",
            "--ro-bind-try",
            "--bind",
            "--bind-try",
            "--dev-bind",
            "--dev-bind-try",
        ];
        // Every setting the list reads, each granted alone.
        type Grant = fn(&mut PermissionSet);
        let settings: [(&str, Grant); 9] = [
            ("the network", |p| p.network.mode = NetworkMode::Full),
            ("the GPU", |p| p.devices.gpu = true),
            ("raw USB", |p| p.devices.usb = true),
            ("all input devices", |p| p.devices.input = true),
            ("game controllers", |p| p.devices.gamepads = true),
            ("the webcam", |p| p.devices.webcam = true),
            ("sound", |p| p.audio.enabled = true),
            ("raw ALSA devices", |p| p.audio.alsa_raw = true),
            ("the session bus", |p| {
                p.dbus.session.mode = DbusMode::Filtered;
            }),
        ];
        let mut combinations: Vec<(String, Vec<Grant>)> = vec![("nothing".into(), Vec::new())];
        combinations.extend(
            settings
                .iter()
                .map(|(name, grant)| (format!("only {name}"), vec![*grant])),
        );
        combinations.push((
            "everything".into(),
            settings.iter().map(|(_, grant)| *grant).collect(),
        ));
        let mut checked = 0;
        for minimal in [false, true] {
            for (granted, grants) in &combinations {
                let mut ctx = sample_context();
                let p = &mut ctx.permissions;
                p.advanced.host_runtime = match minimal {
                    true => HostRuntime::Minimal,
                    false => HostRuntime::Full,
                };
                for grant in grants {
                    grant(p);
                }
                let list = system_places(&ctx.permissions);
                let a = args_of(&ctx);
                let mut made = vec!["/etc", "/run", "/dev", "/sys"];
                if minimal {
                    made.push("/usr");
                }
                let run = format!("/run/user/{}", ctx.host.uid);
                let at_own: Vec<&String> = a
                    .windows(3)
                    .filter(|w| binds.contains(&w[0].as_str()) && w[1] == w[2])
                    .map(|w| &w[2])
                    .collect();
                for dst in &at_own {
                    let at = Path::new(dst.as_str());
                    let inside = made.iter().any(|m| at.starts_with(m))
                        && !at.starts_with(&run)
                        && !at.starts_with("/run/sam");
                    if !inside || !at.is_dir() {
                        continue;
                    }
                    checked += 1;
                    assert!(
                        list.iter().any(|s| at.starts_with(s)),
                        "the sandbox binds {dst} (minimal {minimal}, {granted}), the check's list does not hold it: {list:?}"
                    );
                }
                // A link or a missing place gets no bind of its own
                // (`mirror`); every folder there is bound.
                for at in &list {
                    if !fs::symlink_metadata(at).is_ok_and(|m| m.is_dir()) {
                        continue;
                    }
                    checked += 1;
                    assert!(
                        at_own.iter().any(|d| Path::new(d.as_str()) == at),
                        "the check's list holds {} (minimal {minimal}, {granted}), the sandbox does not bind it",
                        at.display()
                    );
                }
            }
        }
        // On any Linux computer the sandbox binds the processor tree, a
        // folder there.
        assert!(checked > 0, "no folder of the computer was compared");
    }

    fn has_seq(v: &[String], seq: &[&str]) -> bool {
        v.windows(seq.len())
            .any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
    }

    /// With the home read-only, a folder set to read/write stays writable;
    /// one set to read-only adds nothing (the rebuilt home shows it
    /// read-only, as an entry of its top). In a home that is there, with
    /// both folders made: SAM binds only places that are there. The top of
    /// the home is made read-only last, after the writable folder's mount,
    /// which Bubblewrap's remount leaves as it is.
    #[test]
    fn a_writable_folder_stays_writable_in_a_read_only_home() {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("home-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        for d in ["Documents", "Pictures"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs = [("documents", "Documents"), ("pictures", "Pictures")]
            .iter()
            .map(|(k, d)| (k.to_string(), home.join(d)))
            .collect();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = Access::Ro;
        ctx.permissions.filesystem.documents = Access::Rw;
        ctx.permissions.filesystem.pictures = Access::Ro;
        let a = args_of(&ctx);
        let text = |p: &Path| p.to_str().unwrap().to_string();
        let (h, docs, pics) = (
            text(&home),
            text(&home.join("Documents")),
            text(&home.join("Pictures")),
        );
        let home_at = a
            .windows(2)
            .position(|w| w == ["--tmpfs", h.as_str()])
            .expect("the home rebuilt");
        let entry_at = a
            .windows(3)
            .position(|w| w == ["--ro-bind-try", docs.as_str(), docs.as_str()])
            .expect("Documents an entry of the top");
        let docs_at = a
            .windows(3)
            .position(|w| w == ["--bind-try", docs.as_str(), docs.as_str()])
            .expect("Documents writable");
        assert!(
            docs_at > entry_at && entry_at > home_at,
            "after the home, so it wins"
        );
        let read_only_at = a
            .windows(2)
            .position(|w| w == ["--remount-ro", h.as_str()])
            .expect("the top read-only");
        assert!(read_only_at > docs_at, "made read-only last: {a:?}");
        assert_eq!(
            a.iter().filter(|x| **x == pics).count(),
            2,
            "read-only adds nothing to the top's entry: {a:?}"
        );
        assert!(has_seq(&a, &["--ro-bind-try", &pics, &pics]));
    }

    /// A link in /etc never brings a socket or a device into the sandbox,
    /// wherever it points; plain files and folders of the system's data and
    /// settings do, and in /run only plain files (regression: Debian's
    /// `/etc/alternatives/php-fpm.sock` showed the PHP server's socket).
    #[test]
    fn links_in_etc_never_bring_sockets_or_devices() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("s.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let socket = fs::metadata(&sock).unwrap().file_type();
        fs::write(t.path().join("f"), "x").unwrap();
        let file = fs::metadata(t.path().join("f")).unwrap().file_type();
        let dir = fs::metadata(t.path()).unwrap().file_type();
        let null = fs::metadata("/dev/null").unwrap().file_type();
        let p = Path::new;
        assert!(!may_follow(p("/run/php/php8.3-fpm.sock"), socket));
        assert!(!may_follow(p("/etc/x.sock"), socket));
        assert!(!may_follow(p("/usr/share/x"), null), "a device");
        assert!(may_follow(p("/run/NetworkManager/resolv.conf"), file));
        assert!(
            !may_follow(p("/run/user/1000"), dir),
            "a folder in /run may hold sockets"
        );
        assert!(may_follow(p("/usr/share/zoneinfo"), dir));
        assert!(may_follow(p("/etc/ssl/cert.pem"), file));
        assert!(
            !may_follow(p("/home/ann/x"), file),
            "outside the system's data"
        );
    }

    /// A helper's sandbox (the sound relay) shows the same system as an
    /// app's (with the whole /usr), and nothing outside the system's own
    /// folders: no home, no runtime folder, no devices.
    #[test]
    fn a_helper_sees_the_apps_system_and_nothing_else() {
        let mut ctx = sample_context();
        ctx.host.extra_lib_dirs = vec!["/opt/cuda/lib64".into()];
        ctx.permissions.advanced.host_runtime = HostRuntime::Full;
        let helper = helper_system_args(&ctx.host);
        let app = args_of(&ctx);
        assert!(has_seq(&helper, &["--ro-bind", "/usr", "/usr"]));
        let mut i = 0;
        while i < helper.len() {
            let op = helper[i].as_str();
            let n = if op == "--symlink" || op.starts_with("--ro-bind") {
                3
            } else {
                1
            };
            let part: Vec<&str> = helper[i..i + n].iter().map(String::as_str).collect();
            assert!(
                matches!(op, "--ro-bind" | "--ro-bind-try" | "--symlink"),
                "only read-only views and links: {part:?}"
            );
            let at = Path::new(part[n - 1]);
            assert!(
                [
                    "/usr",
                    "/etc",
                    "/bin",
                    "/sbin",
                    "/lib",
                    "/lib32",
                    "/lib64",
                    "/opt/cuda"
                ]
                .iter()
                .any(|r| at.starts_with(r))
                    || (at.starts_with("/run") && at.is_file()),
                "a system folder (or a plain file a system link leads to): {part:?}"
            );
            assert!(
                has_seq(&app, &part),
                "the app's sandbox has it too: {part:?}"
            );
            i += n;
        }
    }

    /// Games built with SDL get a silent sound driver when they have no
    /// sound, so they start instead of failing: sound off, or on but with
    /// SAM's relay not running (audit S-F1); not when sound reaches them.
    #[test]
    fn sdl_gets_its_silent_driver_without_sound_access() {
        let mut ctx = sample_context();
        let silent =
            |ctx: &LaunchContext| has_seq(&args_of(ctx), &["--setenv", "SDL_AUDIODRIVER", "dummy"]);
        assert!(silent(&ctx), "sound off");
        ctx.permissions.audio.enabled = true;
        assert!(silent(&ctx), "sound on, but no relay");
        ctx.sound_socket = Some("/run/user/1000/sam/x/sound/native".into());
        assert!(!args_of(&ctx).iter().any(|x| x == "SDL_AUDIODRIVER"));
        ctx.sound_socket = None;
        ctx.permissions.audio.direct = true;
        assert!(!silent(&ctx), "sound without the relay, allowed");
    }

    /// Sound comes from SAM's relay, never from the sound server's own
    /// socket; that one only when the person allowed sound without the
    /// relay (audit S-F1).
    #[test]
    fn sound_comes_from_the_relay_or_only_when_allowed_from_the_server() {
        let mut ctx = sample_context();
        ctx.permissions.audio.enabled = true;
        let host_pulse = "/run/user/1000/pulse/native";
        let shown = |ctx: &LaunchContext, from: &str| {
            has_seq(&args_of(ctx), &["--ro-bind", from, host_pulse])
        };
        assert!(!shown(&ctx, host_pulse), "no relay: no sound");
        ctx.sound_socket = Some("/run/user/1000/sam/x/sound/native".into());
        assert!(shown(&ctx, "/run/user/1000/sam/x/sound/native"));
        assert!(!shown(&ctx, host_pulse));
        ctx.permissions.audio.direct = true;
        assert!(
            shown(&ctx, "/run/user/1000/sam/x/sound/native"),
            "the relay wins when it runs"
        );
        ctx.sound_socket = None;
        assert!(shown(&ctx, host_pulse), "allowed without the relay");
        ctx.permissions.audio.enabled = false;
        assert!(!shown(&ctx, host_pulse), "sound off");
        // Without the relay the start says why there is no sound, also
        // where only PipeWire runs.
        ctx.permissions.audio.enabled = true;
        ctx.permissions.audio.direct = false;
        ctx.host.sockets.pulse = None;
        let notes = Bubblewrap.build(&ctx).unwrap().notes;
        assert!(notes.iter().any(|n| n.contains("relay")), "{notes:?}");
    }

    /// Extra library folders of the system loader (for example CUDA) are visible to the app read-only.
    #[test]
    fn the_loaders_extra_library_folders_are_shown_read_only() {
        let mut ctx = sample_context();
        ctx.host.extra_lib_dirs = vec!["/opt/cuda/lib64".into()];
        assert!(has_seq(
            &args_of(&ctx),
            &["--ro-bind-try", "/opt/cuda/lib64", "/opt/cuda/lib64"]
        ));
    }

    /// The app gets a new terminal session, unless it runs on SAM's terminal relay.
    #[test]
    fn a_new_session_unless_the_app_is_on_sams_own_terminal() {
        let mut ctx = sample_context();
        assert!(args_of(&ctx).iter().any(|a| a == "--new-session"));
        ctx.own_terminal = true;
        assert!(!args_of(&ctx).iter().any(|a| a == "--new-session"));
    }

    /// The machine ID identifies this computer; an app sees it only with
    /// D-Bus, which needs it, never without.
    #[test]
    fn the_machine_id_reaches_only_apps_with_dbus() {
        let mut ctx = sample_context();
        ctx.permissions.dbus.session.mode = DbusMode::None;
        ctx.permissions.dbus.system.mode = DbusMode::None;
        assert!(
            !args_of(&ctx).iter().any(|a| a == "/etc/machine-id"),
            "no D-Bus, no machine ID"
        );
        ctx.permissions.dbus.session.mode = DbusMode::Filtered;
        if Path::new("/etc/machine-id").exists() {
            assert!(
                args_of(&ctx).iter().any(|a| a == "/etc/machine-id"),
                "D-Bus needs the machine ID"
            );
        }
    }

    /// Files and folders named when starting an app are passed in, but never sensitive folders like autostart.
    #[test]
    fn files_and_folders_named_on_the_command_line() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let proj = home.join("proj");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        fs::write(proj.join("notes.txt"), "x").unwrap();
        fs::write(home.join(".bashrc"), "x").unwrap();
        let outside = fs::canonicalize(t.path()).unwrap().join("elsewhere");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("file.txt"), "x").unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = proj.clone();
        let granted = |args: &[&str], ctx: &mut LaunchContext| {
            ctx.args = args.iter().map(|a| a.to_string()).collect();
            opened_paths(ctx)
                .into_iter()
                .map(|(p, _)| p)
                .collect::<Vec<_>>()
        };
        // Relative to the start folder, and absolute; a folder covers its files.
        assert_eq!(
            granted(&["notes.txt"], &mut ctx),
            vec![proj.join("notes.txt")]
        );
        assert_eq!(granted(&["."], &mut ctx), vec![proj.clone()]);
        assert_eq!(
            granted(&["notes.txt", ".", "src"], &mut ctx),
            vec![proj.clone()]
        );
        assert_eq!(
            granted(&[outside.join("file.txt").to_str().unwrap()], &mut ctx),
            vec![outside.join("file.txt")],
            "a file anywhere"
        );
        // Never: options, missing files, the home folder or above, the
        // root, start files of the shell and the session, sensitive system
        // paths, folders outside the home folder and mounted drives.
        for args in [
            &["-c"][..],
            &["missing.txt"],
            &[".."],
            &[home.to_str().unwrap()],
            &["/"],
            &["../.bashrc"],
            &["../.config/autostart"],
            &["/etc/hosts"],
            // Sensitive and not otherwise visible in the sandbox: only the
            // sensitive-path rule keeps it out.
            &["/etc/shadow"],
            &[outside.to_str().unwrap()],
        ] {
            assert_eq!(granted(args, &mut ctx), Vec::<PathBuf>::new(), "{args:?}");
        }
        // Writable unless the profile shares opened files read-only.
        ctx.args = vec!["notes.txt".into()];
        assert!(opened_paths(&ctx)[0].1);
        ctx.permissions.filesystem.opened_files = Access::Ro;
        assert!(!opened_paths(&ctx)[0].1);
        // The sandbox binds it, and starts the app in that folder so the
        // relative name finds it.
        let a = args_of(&ctx);
        let f = proj.join("notes.txt").display().to_string();
        assert!(has_seq(&a, &["--ro-bind-try", &f, &f]));
        assert!(has_seq(&a, &["--chdir", proj.to_str().unwrap()]));
        assert_eq!(withheld_opened_paths(&ctx), Vec::<PathBuf>::new());
        // "No access" shares nothing, not even read-only (it used to share
        // like "Read-only"): no bind, the app starts in its home rather
        // than in a folder it cannot see, and the log names the file it did
        // not share.
        ctx.permissions.filesystem.opened_files = Access::None;
        assert_eq!(opened_paths(&ctx), vec![], "none shares no opened file");
        let a = args_of(&ctx);
        assert!(!a.contains(&f), "no bind of the opened file");
        assert!(has_seq(&a, &["--chdir", home.to_str().unwrap()]));
        assert_eq!(withheld_opened_paths(&ctx), vec![proj.join("notes.txt")]);
        let notes = Bubblewrap.build(&ctx).unwrap().notes;
        assert!(
            notes
                .iter()
                .any(|n| n.contains(&f) && n.contains("No access")),
            "{notes:?}"
        );
        // A file nobody may open is not named either.
        ctx.args = vec!["../.bashrc".into()];
        assert_eq!(withheld_opened_paths(&ctx), Vec::<PathBuf>::new());
        ctx.permissions.filesystem.opened_files = Access::Ro;
        ctx.args.clear();
        assert!(
            has_seq(&args_of(&ctx), &["--chdir", home.to_str().unwrap()]),
            "nothing named: the private home"
        );
    }

    /// The strictest profile builds a sandbox without network, environment or capabilities, with the app read-only.
    #[test]
    fn the_strictest_profile_shares_nothing_and_keeps_the_app_read_only() {
        let ctx = sample_context();
        let a = args_of(&ctx);
        assert!(a.contains(&"--unshare-net".to_string()));
        assert!(a.contains(&"--clearenv".to_string()));
        assert!(has_seq(&a, &["--cap-drop", "ALL"]));
        assert!(has_seq(
            &a,
            &[
                "--ro-bind",
                "/data/extracted/appimage-hello-1234/AppDir",
                "/opt/app"
            ]
        ));
        assert!(
            has_seq(
                &a,
                &["--bind", "/data/homes/appimage-hello-1234", "/home/tester"]
            ),
            "private home"
        );
        assert!(!a.iter().any(|x| x == "/dev/dri"), "no GPU by default");
        assert!(
            !a.iter().any(|x| x.ends_with("/pipewire-0")),
            "no audio by default"
        );
        assert!(
            !a.iter().any(|x| x.starts_with("/tmp/.X11-unix")),
            "no X11 by default"
        );
        assert!(
            a.iter().any(|x| x == "--unshare-ipc"),
            "own IPC namespace without X11"
        );
        assert!(has_seq(
            &a,
            &[
                "--ro-bind",
                "/run/user/1000/wayland-0",
                "/run/user/1000/wayland-0"
            ]
        ));
        assert!(!a.iter().any(|x| x == "/home/tester/Documents"));
        // A Documents folder that is there is not shown either: without a
        // folder, SAM would bind nothing there whatever the setting says.
        let (_keep, docs) = real_folder("Documents");
        let mut with_docs = sample_context();
        with_docs
            .host
            .xdg_dirs
            .insert("documents".into(), docs.clone());
        let d = args_of(&with_docs);
        assert!(!d.iter().any(|x| Path::new(x) == docs), "{d:?}");
        with_docs.permissions.filesystem.documents = Access::Ro;
        assert!(
            args_of(&with_docs).iter().any(|x| Path::new(x) == docs),
            "control: granted, it is shown"
        );
        assert!(has_seq(&a, &["--setenv", "APPDIR", "/opt/app"]));
        assert_eq!(a.last().unwrap(), "/opt/app/AppRun");
        assert!(!a.iter().any(|x| x == "/run/dbus/system_bus_socket"));
    }

    /// The X11 login cookie is rewritten for the display number inside the sandbox.
    #[test]
    fn xauthority_gets_the_sandbox_display_number() {
        fn rec(num: &str, cookie: &[u8]) -> Vec<u8> {
            let mut v = vec![0x01, 0x00]; // FamilyLocal
            for f in [
                b"host".as_slice(),
                num.as_bytes(),
                b"MIT-MAGIC-COOKIE-1".as_slice(),
                cookie,
            ] {
                v.extend_from_slice(&(f.len() as u16).to_be_bytes());
                v.extend_from_slice(f);
            }
            v
        }
        let mut file = rec("0", b"secret-for-0");
        file.extend(rec("1", b"secret-for-1"));
        let out = rewrite_xauthority(&file, "0", "99");
        assert_eq!(
            out,
            rec("99", b"secret-for-0"),
            "only display 0's cookie, renumbered"
        );
        assert!(
            rewrite_xauthority(&[1, 2, 3], "0", "99").is_empty(),
            "garbage is dropped"
        );
    }

    /// With a Wayland security context, the app sees only that socket, not the desktop's own.
    #[test]
    fn wayland_security_context_socket_is_used() {
        let mut ctx = sample_context();
        ctx.wayland_socket = Some("/run/user/1000/sam/x/launch-1/wayland-0".into());
        let a = args_of(&ctx);
        assert!(has_seq(
            &a,
            &[
                "--ro-bind",
                "/run/user/1000/sam/x/launch-1/wayland-0",
                "/run/user/1000/wayland-0"
            ]
        ));
        assert!(
            !has_seq(
                &a,
                &[
                    "--ro-bind",
                    "/run/user/1000/wayland-0",
                    "/run/user/1000/wayland-0"
                ]
            ),
            "not the compositor's own socket"
        );
    }

    /// Each granted permission adds exactly its part to the Bubblewrap command.
    #[test]
    fn each_permission_adds_exactly_its_part_to_the_command() {
        let mut ctx = sample_context();
        let p = &mut ctx.permissions;
        p.network.mode = NetworkMode::Full;
        p.devices.gpu = true;
        p.audio.enabled = true;
        p.display.x11 = true;
        p.filesystem.documents = Access::Ro;
        p.dbus.session.mode = DbusMode::Full;
        ctx.sound_socket = Some("/run/user/1000/sam/x/sound/native".into());
        let a = args_of(&ctx);
        assert!(!a.contains(&"--unshare-net".to_string()));
        assert!(has_seq(&a, &["--dev-bind-try", "/dev/dri", "/dev/dri"]));
        assert!(has_seq(
            &a,
            &[
                "--ro-bind",
                "/run/user/1000/sam/x/sound/native",
                "/run/user/1000/pulse/native"
            ]
        ));
        assert!(
            !a.iter().any(|x| x.ends_with("/pipewire-0")),
            "sound never brings the raw PipeWire socket"
        );
        assert!(
            has_seq(
                &a,
                &["--ro-bind", "/tmp/.X11-unix/X0", "/tmp/.X11-unix/X99"]
            ),
            "the host display under the sandbox's own number"
        );
        assert!(
            !a.iter().any(|x| x == "--unshare-ipc"),
            "X11 apps share IPC for MIT-SHM"
        );
        assert!(has_seq(&a, &["--setenv", "DISPLAY", ":99"]));
        assert!(
            !a.iter().any(|x| x == "QT_QPA_PLATFORM"),
            "with both displays Qt chooses itself"
        );
        assert!(has_seq(
            &a,
            &["--ro-bind", "/run/user/1000/bus", "/run/user/1000/bus"]
        ));
        // Documents is never mounted read/write when granted read-only.
        assert!(!has_seq(&a, &["--bind-try", "/home/tester/Documents"]));
        // Also where the folder is there, so SAM binds it at all.
        let (_keep, docs) = real_folder("Documents");
        let d = docs.to_str().unwrap();
        ctx.host.xdg_dirs.insert("documents".into(), docs.clone());
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--ro-bind-try", d, d]), "{a:?}");
        assert!(!has_seq(&a, &["--bind-try", d]), "{a:?}");
    }

    /// A folder named `name` that is there, beside the test program (never
    /// below /tmp, where a user folder is not shown), as long as the first
    /// value lives.
    fn real_folder(name: &str) -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("folder-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let p = fs::canonicalize(t.path()).unwrap().join(name);
        fs::create_dir_all(&p).unwrap();
        (t, p)
    }

    /// The filtered desktop bus reaches the app only through SAM's proxy.
    #[test]
    fn filtered_dbus_uses_proxy() {
        let mut ctx = sample_context();
        ctx.dbus_proxy_socket = Some("/run/user/1000/sam/x/bus".into());
        let a = args_of(&ctx);
        assert!(has_seq(
            &a,
            &[
                "--ro-bind",
                "/run/user/1000/sam/x/bus",
                "/run/user/1000/bus"
            ]
        ));
        ctx.dbus_proxy_socket = None;
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(cmd.notes.iter().any(|n| n.contains("no proxy")));
        assert!(!has_seq(
            &cmd.args,
            &["--setenv", "DBUS_SESSION_BUS_ADDRESS"]
        ));
    }

    /// The app runs with the user's IDs, and host tools that could leave the sandbox (systemd-run) are replaced by harmless stand-ins.
    /// The copy of the X11 key for the sandbox is the user's alone from the
    /// start, and a link put at its place does not carry the key elsewhere
    /// (audit S-F18).
    #[test]
    fn the_x11_key_copy_is_private_and_follows_no_link() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        ctx.runtime_dir = tmp.path().join("run");
        fs::create_dir_all(&ctx.runtime_dir).unwrap();
        // One record for display 0: family, address, number, name, data.
        let mut rec = vec![1, 0];
        for part in [
            &b"host"[..],
            b"0",
            b"MIT-MAGIC-COOKIE-1",
            b"secretsecret0000",
        ] {
            rec.extend((part.len() as u16).to_be_bytes());
            rec.extend_from_slice(part);
        }
        let src = tmp.path().join("Xauthority.host");
        fs::write(&src, &rec).unwrap();
        ctx.host.sockets.xauthority = Some(src);
        ctx.host.sockets.x11_display = Some(":0".into());
        let victim = tmp.path().join("victim");
        fs::write(&victim, "mine").unwrap();
        std::os::unix::fs::symlink(&victim, ctx.runtime_dir.join("Xauthority")).unwrap();
        write_xauthority(&ctx).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "mine");
        let dest = ctx.runtime_dir.join("Xauthority");
        let m = fs::symlink_metadata(&dest).unwrap();
        assert!(m.file_type().is_file());
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert!(fs::read(&dest)
            .unwrap()
            .windows(12)
            .any(|w| w == b"secretsecret"));
    }

    /// A folder whose name is not valid text (Linux allows any bytes) is
    /// never passed on with a replaced character, which would name another
    /// folder (audit S-F15): the start is refused with the folder named.
    #[test]
    fn a_folder_name_that_is_not_text_stops_the_start() {
        use std::os::unix::ffi::OsStrExt;
        let mut ctx = sample_context();
        ctx.private_home = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/sam-home-\xff"));
        let e = Bubblewrap.build(&ctx).unwrap_err().to_string();
        assert!(
            e.contains("not valid text") && e.contains("sam-home-"),
            "{e}"
        );
        let mut a = Args::default();
        a.op2("--ro-bind-try", ctx.private_home.as_path(), "/x");
        assert!(
            a.v.is_empty() && a.bad.is_empty(),
            "an optional mount is left out"
        );
    }

    /// A place SAM hides or locks whose name is not valid text stops the
    /// start: SAM's own folders, key folders, start files and SAM's own
    /// programs, also the start folder and a writable app folder. Review B2
    /// R57: written with a replaced character, the empty folder meant to
    /// hide one landed elsewhere and the real one stayed visible; a lock
    /// was left out, so the place stayed writable.
    #[test]
    fn a_protected_place_whose_name_is_not_text_stops_the_start() {
        use std::os::unix::ffi::OsStrExt;
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let odd = root.join(std::ffi::OsStr::from_bytes(b"sam-\xff"));
        fs::create_dir(&odd).unwrap();
        let not_text = |ctx: &LaunchContext| {
            Bubblewrap
                .build(ctx)
                .err()
                .is_some_and(|e| e.to_string().contains("not valid text"))
        };
        let mut ctx = sample_context();
        ctx.permissions.filesystem.custom_read = vec![root.display().to_string()];
        assert!(!not_text(&ctx), "nothing odd is passed on");
        // SAM's folder inside a granted one.
        ctx.sam_dirs = vec![odd.clone()];
        assert!(not_text(&ctx), "SAM's folder");
        // SAM's folder shown under another path by an extra bind.
        ctx.permissions.filesystem.custom_read.clear();
        ctx.extra_binds = vec![(root.clone(), "/run/x".into(), false)];
        assert!(not_text(&ctx), "SAM's folder below an extra bind");
        ctx.extra_binds.clear();
        ctx.sam_dirs.clear();
        ctx.permissions.filesystem.custom_read = vec![root.display().to_string()];
        assert!(!not_text(&ctx));
        // A key folder kept through a link in a granted home.
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        std::os::unix::fs::symlink(&odd, home.join(".ssh")).unwrap();
        let mut keys = ctx.clone();
        keys.host.home = home.clone();
        keys.host.xdg_dirs.clear();
        keys.permissions.filesystem.home = true;
        keys.permissions.filesystem.home_access = Access::Ro;
        assert!(not_text(&keys), "the key folder");
        // A start file kept through a link to a file whose name is not
        // text, in a writable home: its lock.
        let mut locks = keys.clone();
        fs::remove_file(home.join(".ssh")).unwrap();
        fs::create_dir(home.join("dots")).unwrap();
        let file = home
            .join("dots")
            .join(std::ffi::OsStr::from_bytes(b"bashrc-\xff"));
        fs::write(&file, "echo mine\n").unwrap();
        std::os::unix::fs::symlink(&file, home.join(".bashrc")).unwrap();
        locks.permissions.filesystem.home_access = Access::Rw;
        locks.permissions.filesystem.ssh = true;
        assert!(not_text(&locks), "the start file's lock");
        // One of SAM's own programs in a writable home: its lock.
        fs::remove_file(home.join(".bashrc")).unwrap();
        assert!(!not_text(&locks));
        locks.sam_programs = vec![file.clone()];
        assert!(not_text(&locks), "SAM's program's lock");
        locks.sam_programs.clear();
        // SAM's folder in the home kept through a link.
        fs::create_dir_all(home.join(".config")).unwrap();
        let sam_dir = home
            .join("dots")
            .join(std::ffi::OsStr::from_bytes(b"sam-\xff"));
        fs::create_dir(&sam_dir).unwrap();
        assert!(!not_text(&locks));
        std::os::unix::fs::symlink(&sam_dir, home.join(".config/sam")).unwrap();
        assert!(not_text(&locks), "SAM's folder in the home");
        // A home whose name is not text, not granted: its empty folder (the
        // home's other mounts stop such a start too).
        let mut odd_home = sample_context();
        odd_home.host.home = odd.clone();
        odd_home.owd = PathBuf::from("/");
        assert!(not_text(&odd_home), "the home's empty folder");
        // The start folder.
        ctx.owd = odd.clone();
        assert!(not_text(&ctx), "the start folder");
        ctx.owd = ctx.host.home.clone();
        // A writable app folder.
        ctx.permissions.advanced.writable_appdir = true;
        ctx.appdir_overlay = Some(root.join("overlay"));
        assert!(!not_text(&ctx));
        ctx.appdir_overlay = Some(odd.clone());
        assert!(not_text(&ctx), "the app folder's writable layer");
        ctx.appdir_overlay = Some(root.join("overlay"));
        ctx.appdir = odd.clone();
        assert!(not_text(&ctx), "the app folder");
    }

    /// The app's user and group are the person's own, each where it
    /// belongs: on bwrap's command line and in the passwd and group files
    /// the sandbox shows (the group is never the user's number, nor root's).
    #[test]
    fn the_app_gets_the_users_own_user_and_group_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        assert_ne!(ctx.host.uid, ctx.host.gid, "the sample tells them apart");
        ctx.runtime_dir = tmp.path().join("run");
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--uid", "1000", "--gid", "1001"]), "{a:?}");
        write_identity_files(&ctx).unwrap();
        assert_eq!(
            fs::read_to_string(ctx.runtime_dir.join("passwd")).unwrap(),
            "tester:x:1000:1001:tester:/home/tester:/bin/sh\n\
             nobody:x:65534:65534:Nobody:/:/usr/bin/nologin\n"
        );
        assert_eq!(
            fs::read_to_string(ctx.runtime_dir.join("group")).unwrap(),
            "tester:x:1001:\nnobody:x:65534:\n"
        );
    }

    /// With the GPU allowed the app gets the render nodes (`/dev/dri` as a
    /// whole) and NVIDIA's own device nodes; no other device the host
    /// lists is bound on its own. Without it, none of them.
    #[test]
    fn the_gpu_brings_exactly_the_render_and_nvidia_nodes() {
        let mut ctx = sample_context();
        let binds = |a: &[String]| -> Vec<String> {
            a.windows(2)
                .filter(|w| w[0] == "--dev-bind-try")
                .map(|w| w[1].clone())
                .filter(|d| d.starts_with("/dev/dri") || d.starts_with("/dev/nvidia"))
                .collect()
        };
        ctx.permissions.devices.gpu = true;
        assert_eq!(
            binds(&args_of(&ctx)),
            ["/dev/dri", "/dev/nvidia0", "/dev/nvidiactl"]
        );
        ctx.permissions.devices.gpu = false;
        assert!(binds(&args_of(&ctx)).is_empty());
    }

    /// Bubblewrap's status says when the D-Bus filter is missing (the
    /// filtered session bus is then off), and only then, with what to do
    /// for the kind of build it runs in.
    #[test]
    fn the_status_names_a_missing_dbus_proxy() {
        let mut host = sample_context().host;
        let missing = sam_core::i18n::tr(sam_core::warnings::missing_dbus_filter(
            sam_core::util::DbusProxySource::of_this_build(),
            sam_core::warnings::FilterTextPlace::Status,
        ));
        let named = |h: &HostInfo| Bubblewrap.status(h).notes.contains(&missing);
        assert!(!named(&host), "installed");
        // With the filter installed, no note names a missing filter in any
        // wording.
        let installed = Bubblewrap.status(&host).notes;
        assert!(
            !installed
                .iter()
                .any(|n| n.contains("xdg-dbus-proxy") || n.contains("D-Bus filter")),
            "installed: {installed:?}"
        );
        host.tools.xdg_dbus_proxy = None;
        assert!(named(&host), "missing");
    }

    /// A start that asks for the filtered session bus without a running
    /// filter notes it. When the filter is missing, the note says what to
    /// do for the kind of build it runs in; when it is there but not
    /// running, the note advises installing nothing.
    #[test]
    fn the_start_note_says_what_to_do_about_a_missing_filter_for_its_build() {
        let mut ctx = sample_context();
        ctx.permissions.dbus.session.mode = DbusMode::Filtered;
        ctx.dbus_proxy_socket = None;
        let notes = |ctx: &LaunchContext| Bubblewrap.build(ctx).unwrap().notes;
        let present = notes(&ctx);
        assert!(
            present
                .iter()
                .any(|n| n
                    == "filtered D-Bus requested but no proxy is running; session bus disabled"),
            "{present:?}"
        );
        assert!(
            !present
                .iter()
                .any(|n| n.contains("xdg-dbus-proxy") || n.contains("SAM's own D-Bus filter")),
            "{present:?}"
        );
        ctx.host.tools.xdg_dbus_proxy = None;
        let missing = notes(&ctx);
        let expected = sam_core::i18n::tr(sam_core::warnings::missing_dbus_filter(
            sam_core::util::DbusProxySource::of_this_build(),
            sam_core::warnings::FilterTextPlace::StartNote,
        ));
        assert!(missing.contains(&expected), "{missing:?}");
    }

    /// A start that asks for the filtered session bus on a computer without
    /// a session bus, with the filter there, notes that the session bus
    /// socket was not found (the start skips the filter without a warning
    /// of its own), not only that no filter is running.
    #[test]
    fn the_start_note_names_a_missing_session_bus_when_the_filter_is_there() {
        let mut ctx = sample_context();
        ctx.permissions.dbus.session.mode = DbusMode::Filtered;
        ctx.dbus_proxy_socket = None;
        assert!(ctx.host.tools.xdg_dbus_proxy.is_some());
        ctx.host.sockets.dbus_session = None;
        let notes = Bubblewrap.build(&ctx).unwrap().notes;
        assert!(
            notes.iter().any(|n| n == "session D-Bus socket not found"),
            "{notes:?}"
        );
        assert!(
            !notes
                .iter()
                .any(|n| n.contains("no proxy is running") || n.contains("xdg-dbus-proxy")),
            "{notes:?}"
        );
    }

    #[test]
    fn the_app_runs_as_the_user_and_host_tools_are_replaced_by_stand_ins() {
        let ctx = sample_context();
        let a = Bubblewrap.build(&ctx).unwrap().args;
        assert!(has_seq(
            &a,
            &[
                "--uid",
                &ctx.host.uid.to_string(),
                "--gid",
                &ctx.host.gid.to_string()
            ]
        ));
        if fs::symlink_metadata("/usr/bin/systemd-run").is_ok_and(|m| m.file_type().is_file()) {
            let shim = ctx
                .runtime_dir
                .join("tools/systemd-run")
                .display()
                .to_string();
            assert!(has_seq(&a, &["--ro-bind", &shim, "/usr/bin/systemd-run"]));
        }
        // The stand-in runs the command, skipping systemd-run's options.
        let (_, script) = TOOL_SHIMS
            .iter()
            .find(|(n, _)| *n == "systemd-run")
            .unwrap();
        let out = std::process::Command::new("sh")
            .args([
                "-c",
                script,
                "systemd-run",
                "--user",
                "--scope",
                "--slice=app.slice",
                "--unit",
                "x.scope",
                "echo",
                "ran",
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ran");
    }

    /// `--args` among the extra Bubblewrap arguments stops the start, with
    /// the text for arguments SAM cannot read, which names it: Bubblewrap
    /// would read more arguments from a descriptor, which SAM's look at
    /// the places Bubblewrap makes in the trees the app can write cannot
    /// see. The reader of the arguments refuses it too, wherever it
    /// stands. Every other option keeps its values as before.
    #[test]
    fn raw_args_from_a_descriptor_are_refused() {
        let mut ctx = sample_context();
        for raw in [
            &["--args", "3"][..],
            &["--setenv", "A", "1", "--args", "0"],
            &["--args"],
        ] {
            ctx.permissions.advanced.extra_bwrap_args = raw.iter().map(|s| s.to_string()).collect();
            assert_eq!(
                raw_problem(&ctx.permissions.advanced.extra_bwrap_args),
                Some(RawProblem::FromDescriptor("--args".into())),
                "{raw:?}"
            );
            let e = Bubblewrap
                .build(&ctx)
                .map(|c| c.args)
                .unwrap_err()
                .to_string();
            assert!(
                e.starts_with("SAM did not start Hello: it could not read the arguments")
                    && e.contains("--args reads more arguments from a descriptor")
                    && e.contains("raw Bubblewrap arguments"),
                "{raw:?}: {e}"
            );
        }
        // Read as Bubblewrap reads them, SAM's own command with `--args`
        // anywhere is unreadable too.
        ctx.permissions.advanced.extra_bwrap_args.clear();
        let mut args = Bubblewrap.build(&ctx).unwrap().args;
        sam_core::sandbox::bwrap_places(&args).unwrap();
        args.insert(1, "--args".into());
        args.insert(2, "3".into());
        assert_eq!(
            sam_core::sandbox::bwrap_places(&args),
            Err(sam_core::sandbox::BwrapReadError::FromDescriptor(
                "--args".into()
            ))
        );
    }

    /// Extra Bubblewrap arguments that end with an option missing its
    /// values stop the start: the option would take SAM's `--remount-ro /`
    /// after it, and the root would stay writable (review B2 R58).
    #[test]
    fn raw_arguments_missing_a_value_stop_the_start() {
        let mut ctx = sample_context();
        let refused = |ctx: &LaunchContext| {
            Bubblewrap.build(ctx).err().is_some_and(|e| {
                let e = e.to_string();
                e.contains("needs more values")
                    || e.contains("where an option belongs")
                    || e.contains("SAM does not know")
            })
        };
        for raw in [
            &["--ro-bind-try"][..],
            &["--ro-bind-try", "/a"],
            &["--setenv", "A", "1", "--chdir"],
            &["--overlay", "/u", "/w"],
            &["--ro-bind", "/a", "/b", "/c"],
            &["--"],
            &["--unshare-ipc", "--", "/bin/sh"],
            &["--setenv", "A", "1", "--not-yet-an-option", "x"],
        ] {
            ctx.permissions.advanced.extra_bwrap_args = raw.iter().map(|s| s.to_string()).collect();
            assert!(refused(&ctx), "{raw:?}");
        }
        for raw in [
            &["--ro-bind-try", "/a", "/b"][..],
            &["--unshare-ipc"],
            &["--setenv", "A", "--chdir"],
        ] {
            ctx.permissions.advanced.extra_bwrap_args = raw.iter().map(|s| s.to_string()).collect();
            assert!(!refused(&ctx), "{raw:?}");
            let a = args_of(&ctx);
            assert!(has_seq(&a, &["--remount-ro", "/", "--"]), "{raw:?}");
        }
        // Each problem by its kind.
        let problem =
            |raw: &[&str]| raw_problem(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            problem(&["--ro-bind", "/a", "/b", "/c"]),
            Some(RawProblem::NotAnOption("/c".into()))
        );
        assert_eq!(problem(&["--"]), Some(RawProblem::NotAnOption("--".into())));
        assert_eq!(
            problem(&["--nope"]),
            Some(RawProblem::Unknown("--nope".into()))
        );
        assert_eq!(
            problem(&["--setenv", "A", "1", "--chdir"]),
            Some(RawProblem::Unfinished("--chdir".into()))
        );
        assert_eq!(problem(&["--setenv", "A", "--chdir"]), None);
    }

    /// The systemd-run stand-in skips every option of systemd-run that takes
    /// its value as the next argument, so that value never runs as the
    /// command (review B2 R61: `--job-mode fail` ran `fail`).
    #[test]
    fn the_systemd_run_stand_in_skips_options_with_a_value() {
        let (_, script) = TOOL_SHIMS
            .iter()
            .find(|(n, _)| *n == "systemd-run")
            .unwrap();
        for (opt, value) in [
            ("--job-mode", "fail"),
            ("--capsule", "work"),
            ("-C", "work"),
            ("--expand-environment", "no"),
            // run0, a link to systemd-run, has value options of its own.
            ("-g", "wheel"),
            ("--group", "wheel"),
            ("-D", "/tmp"),
            ("--chdir", "/tmp"),
            ("--area", "work"),
            ("--shell-prefix", "x"),
            // A value that ends at once if it runs (never `yes`, which runs
            // forever and fills memory through the captured output).
            ("--lightweight", "true"),
        ] {
            let out = std::process::Command::new("sh")
                .args([
                    "-c",
                    script,
                    "systemd-run",
                    "--user",
                    opt,
                    value,
                    "echo",
                    "ran",
                ])
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "ran",
                "{opt} {value}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// With "this computer only", the network namespace is left to pasta.
    #[test]
    fn localhost_network_leaves_netns_to_pasta() {
        let mut ctx = sample_context();
        // Localhost: the launcher wraps bwrap in pasta, which owns the netns.
        ctx.permissions.network.mode = NetworkMode::Localhost;
        assert!(!Bubblewrap
            .build(&ctx)
            .unwrap()
            .args
            .contains(&"--unshare-net".to_string()));
    }

    /// A writable app folder uses an overlay; the unpacked app itself stays unchanged.
    #[test]
    fn writable_appdir_uses_overlay() {
        let mut ctx = sample_context();
        ctx.permissions.advanced.writable_appdir = true;
        ctx.appdir_overlay = Some("/data/overlays/x".into());
        let a = Bubblewrap.build(&ctx).unwrap().args;
        assert!(has_seq(
            &a,
            &[
                "--overlay-src",
                "/data/extracted/appimage-hello-1234/AppDir",
                "--overlay",
                "/data/overlays/x/upper",
                "/data/overlays/x/work",
                "/opt/app"
            ]
        ));
    }

    /// Without nested namespaces, the sandbox disables user namespaces and starts through SAM's helper.
    #[test]
    fn without_nested_namespaces_user_namespaces_are_disabled() {
        let mut ctx = sample_context();
        ctx.permissions.advanced.allow_userns = false;
        ctx.helper = Some(sam_core::sandbox::SandboxHelper {
            binary: "/usr/bin/sam-jail-run".into(),
            spec: "/tmp/spec.json".into(),
        });
        let a = args_of(&ctx);
        assert!(a.contains(&"--disable-userns".to_string()));
        assert!(has_seq(
            &a,
            &[
                "--",
                "/run/sam/sam-jail-run",
                "--sandbox-exec",
                "/run/sam/sandbox.json",
                "--",
                "/opt/app/AppRun"
            ]
        ));
    }

    /// "All input devices" names every device it shows the app, and says
    /// what the virtual one allows: typing and moving the mouse as the
    /// person (audit: /dev/uinput was shown without being named).
    #[test]
    fn the_input_switch_names_every_device_it_shows() {
        let devices = |input: bool| -> std::collections::BTreeSet<String> {
            let mut ctx = sample_context();
            ctx.permissions.devices.input = input;
            ctx.permissions.devices.gamepads = false;
            args_of(&ctx)
                .windows(3)
                .filter(|w| w[0].starts_with("--dev-bind"))
                .map(|w| w[2].clone())
                .collect()
        };
        let shown: Vec<String> = devices(true).difference(&devices(false)).cloned().collect();
        assert!(shown.contains(&"/dev/uinput".to_string()), "{shown:?}");
        let text = sam_core::permissions::permission_catalog()
            .into_iter()
            .find(|i| i.key == "devices.input")
            .unwrap()
            .description;
        for d in &shown {
            assert!(text.contains(d.as_str()), "{d} is not named in: {text}");
        }
        assert!(text.contains("type or move the mouse"), "{text}");
    }

    /// "Game controllers" exposes only joysticks, never keyboards or mice:
    /// also not a device that reports itself as a joystick and a keyboard
    /// or mouse at once, nor a node udev has no record for (review R56).
    #[test]
    fn gamepads_only_exposes_joysticks() {
        let t = tempfile::tempdir().unwrap();
        let (dev, udev) = (t.path().join("input"), t.path().join("udev"));
        fs::create_dir_all(&dev).unwrap();
        fs::create_dir_all(&udev).unwrap();
        // Stand-ins by device number: /dev/null (c1:3) a gamepad, /dev/zero
        // (c1:5) a keyboard, /dev/full (c1:7) a joystick that is also a
        // keyboard, /dev/random (c1:8) a joystick that is also a mouse,
        // /dev/urandom (c1:9) a node udev has no record for.
        let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, dev.join(name)).unwrap();
        link("/dev/null", "js0");
        link("/dev/null", "event7");
        link("/dev/zero", "event3");
        link("/dev/zero", "mice");
        link("/dev/full", "event4");
        link("/dev/full", "js1");
        link("/dev/random", "event5");
        link("/dev/urandom", "js2");
        let joystick = "E:ID_INPUT=1\nE:ID_INPUT_JOYSTICK=1\n";
        fs::write(udev.join("c1:3"), joystick).unwrap();
        fs::write(udev.join("c1:5"), "E:ID_INPUT=1\nE:ID_INPUT_KEYBOARD=1\n").unwrap();
        fs::write(
            udev.join("c1:7"),
            format!("{joystick}E:ID_INPUT_KEYBOARD=1\n"),
        )
        .unwrap();
        fs::write(udev.join("c1:8"), format!("{joystick}E:ID_INPUT_MOUSE=1\n")).unwrap();
        let got = gamepad_nodes(&dev, &udev);
        assert_eq!(got, vec![dev.join("event7"), dev.join("js0")]);
        // What is left out is told apart: the start's notes name it.
        let sorted = sort_gamepad_nodes(&dev, &udev);
        assert_eq!(
            sorted.refused,
            vec![dev.join("event4"), dev.join("event5"), dev.join("js1")]
        );
        assert_eq!(sorted.unknown, vec![dev.join("js2")]);
        // A tag counts with any value but 0, not only with 1.
        fs::write(
            udev.join("c1:7"),
            format!("{joystick}E:ID_INPUT_KEYBOARD=yes\nE:ID_INPUT_MOUSE=0\n"),
        )
        .unwrap();
        fs::write(udev.join("c1:8"), format!("{joystick}E:ID_INPUT_MOUSE=0\n")).unwrap();
        assert_eq!(
            sort_gamepad_nodes(&dev, &udev).shown,
            vec![dev.join("event5"), dev.join("event7"), dev.join("js0")]
        );
        // Any one keyboard or pointer tag is enough to leave a device out.
        fs::remove_file(udev.join("c1:8")).unwrap();
        for kind in [
            "KEYBOARD",
            "MOUSE",
            "TOUCHPAD",
            "TOUCHSCREEN",
            "TABLET",
            "POINTINGSTICK",
        ] {
            fs::write(
                udev.join("c1:3"),
                format!("{joystick}E:ID_INPUT_{kind}=1\n"),
            )
            .unwrap();
            assert!(gamepad_nodes(&dev, &udev).is_empty(), "{kind}");
        }
    }

    /// Every game controller shown by name is watched while the app runs,
    /// with what it was when it was chosen; one already gone is neither
    /// shown nor watched (review R56).
    #[test]
    fn every_controller_shown_is_watched() {
        let t = tempfile::tempdir().unwrap();
        let (pad, gone) = (t.path().join("event7"), t.path().join("event8"));
        std::os::unix::fs::symlink("/dev/null", &pad).unwrap();
        let mut a = Args::default();
        let mut watched = Vec::new();
        bind_watched(&mut a, &mut watched, t.path(), vec![pad.clone(), gone]);
        let null = fs::metadata("/dev/null").unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            watched,
            vec![sam_core::sandbox::WatchedDevice {
                path: pad.clone(),
                dev: null.dev(),
                ino: null.ino(),
                rdev: null.rdev(),
            }]
        );
        // In a read-only folder of their own, which the app cannot rename.
        let (p, d) = (pad.display().to_string(), t.path().display().to_string());
        let want: Vec<String> = ["--tmpfs", &d, "--dev-bind-try", &p, &p, "--remount-ro", &d]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(a.v, want);
    }

    /// With the GPU, the NVIDIA driver modules are visible; other kernel modules are not.
    #[test]
    fn nvidia_modules_are_exposed_with_the_gpu() {
        let t = tempfile::tempdir().unwrap();
        for m in ["nvidia", "nvidia_drm", "snd_hda_intel", "i915"] {
            fs::create_dir(t.path().join(m)).unwrap();
        }
        assert_eq!(
            gpu_module_dirs(t.path()),
            vec![t.path().join("nvidia"), t.path().join("nvidia_drm")]
        );
        assert!(gpu_module_dirs(&t.path().join("missing")).is_empty());
    }

    /// Extra sockets are passed in only when they really are sockets.
    #[test]
    fn extra_sockets_must_be_sockets() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("svc.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(is_socket(&sock));
        assert!(!is_socket(t.path()), "a folder is not a socket");
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom =
            vec![sock.display().to_string(), t.path().display().to_string()];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(cmd
            .args
            .windows(2)
            .any(|w| w[0] == "--bind-try" && w[1] == sock.display().to_string()));
        assert!(
            !cmd.args
                .iter()
                .any(|a| a == &t.path().display().to_string()),
            "folder not bound"
        );
    }

    /// An extra socket the app could have swapped for a link (it sits in a
    /// folder the app may write) is not passed in when it is a link: the
    /// bind followed the link to whatever socket it named, such as the
    /// real session bus (review SB-4). The same link in a folder the app
    /// cannot change is followed, and the socket it leads to is bound at
    /// the listed place.
    #[test]
    fn an_extra_socket_swapped_for_a_link_by_the_app_is_not_passed_in() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let (shared, other) = (root.join("shared"), root.join("other"));
        fs::create_dir(&shared).unwrap();
        fs::create_dir(&other).unwrap();
        let target = other.join("target.sock");
        let _l = std::os::unix::net::UnixListener::bind(&target).unwrap();
        let listed = shared.join("app.sock");
        std::os::unix::fs::symlink("../other/target.sock", &listed).unwrap();
        let (listed_s, target_s) = (listed.display().to_string(), target.display().to_string());
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom = vec![listed_s.clone()];
        ctx.permissions.filesystem.custom_write = vec![shared.display().to_string()];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            !cmd.args.iter().any(|a| a == &target_s),
            "the link's target is bound: {:?}",
            cmd.args
        );
        assert!(
            !has_seq(&cmd.args, &["--bind-try", &listed_s, &listed_s]),
            "the link is bound"
        );
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains(&listed_s) && n.contains("link")),
            "{:?}",
            cmd.notes
        );
        // Read-only: the app cannot have made the link.
        ctx.permissions.filesystem.custom_write.clear();
        ctx.permissions.filesystem.custom_read = vec![shared.display().to_string()];
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--bind-try", &target_s, &listed_s]), "{a:?}");
        // Also when the link is a folder on the way.
        let dir_link = shared.join("dir");
        std::os::unix::fs::symlink("../other", &dir_link).unwrap();
        ctx.permissions.filesystem.custom_read.clear();
        ctx.permissions.filesystem.custom_write = vec![shared.display().to_string()];
        ctx.permissions.sockets.custom = vec![dir_link.join("target.sock").display().to_string()];
        assert!(!args_of(&ctx).iter().any(|a| a == &target_s));
        // Also when the folder is writable through an extra bind (shown
        // elsewhere in the sandbox, as for the diagnosis run).
        ctx.permissions.filesystem.custom_write.clear();
        ctx.permissions.sockets.custom = vec![listed_s.clone()];
        ctx.extra_binds = vec![(shared.clone(), "/run/x".into(), true)];
        assert!(!args_of(&ctx).iter().any(|a| a == &target_s));
        // A read-only extra bind lets the app change nothing there: the
        // link is followed (mutation run over PR 95).
        ctx.extra_binds = vec![(shared.clone(), "/run/x".into(), false)];
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--bind-try", &target_s, &listed_s]), "{a:?}");
    }

    /// An extra socket below a folder the app can change is not passed in,
    /// with a note; in a folder the app may only read, it is. SAM checks the
    /// socket when it builds the command and Bubblewrap binds it by name
    /// later: a running copy of the app could swap it for a link to the
    /// session bus in between (review B2 R55).
    #[test]
    fn an_extra_socket_in_a_folder_the_app_can_change_is_not_passed_in() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let shared = root.join("shared");
        fs::create_dir_all(shared.join("deep")).unwrap();
        let sock = shared.join("deep/app.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let sock_s = sock.display().to_string();
        let bound = |ctx: &LaunchContext| has_seq(&args_of(ctx), &["--bind-try", &sock_s, &sock_s]);
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom = vec![sock_s.clone()];
        ctx.permissions.filesystem.custom_read = vec![shared.display().to_string()];
        assert!(bound(&ctx), "read-only: passed in");
        for writable in [shared.join("deep"), shared.clone()] {
            ctx.permissions.filesystem.custom_read.clear();
            ctx.permissions.filesystem.custom_write = vec![writable.display().to_string()];
            assert!(!bound(&ctx), "{} is writable", writable.display());
            let cmd = Bubblewrap.build(&ctx).unwrap();
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| n.contains(&sock_s) && n.contains("can change")),
                "{:?}",
                cmd.notes
            );
        }
        // A read-only grant inside a writable one: the folder between them
        // can be renamed, and the read-only mount moves along.
        fs::create_dir_all(shared.join("deep/ro")).unwrap();
        let inner = shared.join("deep/ro/app.sock");
        let _i = std::os::unix::net::UnixListener::bind(&inner).unwrap();
        let inner_s = inner.display().to_string();
        ctx.permissions.sockets.custom = vec![inner_s.clone()];
        ctx.permissions.filesystem.custom_write = vec![shared.display().to_string()];
        ctx.permissions.filesystem.custom_read = vec![shared.join("deep/ro").display().to_string()];
        assert!(
            !has_seq(&args_of(&ctx), &["--bind-try", &inner_s, &inner_s]),
            "below a writable folder"
        );
        ctx.permissions.filesystem.custom_write.clear();
        assert!(has_seq(&args_of(&ctx), &["--bind-try", &inner_s, &inner_s]));
        ctx.permissions.filesystem.custom_read.clear();
        ctx.permissions.sockets.custom = vec![sock_s.clone()];
        // Also when only an extra bind makes the folder writable.
        ctx.extra_binds = vec![(shared.clone(), "/run/x".into(), true)];
        assert!(!bound(&ctx), "writable through an extra bind");
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            cmd.notes.iter().any(|n| n.contains(&sock_s)),
            "{:?}",
            cmd.notes
        );
        ctx.extra_binds.clear();
        // A writable home kept behind a link: the socket's real place is
        // the home's too.
        let real_home = root.join("real-home");
        fs::create_dir(&real_home).unwrap();
        let home_sock = real_home.join("svc.sock");
        let _h = std::os::unix::net::UnixListener::bind(&home_sock).unwrap();
        std::os::unix::fs::symlink(&real_home, root.join("home")).unwrap();
        let home_s = home_sock.display().to_string();
        ctx.host.home = root.join("home");
        ctx.host.xdg_dirs.clear();
        ctx.permissions.sockets.custom = vec![home_s.clone()];
        assert!(
            has_seq(&args_of(&ctx), &["--bind-try", &home_s, &home_s]),
            "home not granted"
        );
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = Access::Rw;
        assert!(
            !has_seq(&args_of(&ctx), &["--bind-try", &home_s, &home_s]),
            "the home writable under its linked name"
        );
    }

    /// An extra socket whose link leads to a socket SAM calls dangerous
    /// (here a D-Bus socket) is not passed in: what the app gets is rated,
    /// not the name it was listed by (review SB-4). Listed by its real
    /// name, it is passed in (that name was rated Dangerous when added).
    #[test]
    fn an_extra_socket_that_leads_to_a_dangerous_one_is_not_passed_in() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(root.join("d")).unwrap();
        let bus = root.join("d/bus");
        let _l = std::os::unix::net::UnixListener::bind(&bus).unwrap();
        let listed = root.join("helper.sock");
        std::os::unix::fs::symlink(&bus, &listed).unwrap();
        let (listed_s, bus_s) = (listed.display().to_string(), bus.display().to_string());
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom = vec![listed_s.clone()];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(!cmd.args.iter().any(|a| a == &bus_s), "{:?}", cmd.args);
        assert!(
            cmd.notes.iter().any(|n| n.contains(&listed_s)),
            "{:?}",
            cmd.notes
        );
        ctx.permissions.sockets.custom = vec![bus_s.clone()];
        assert!(has_seq(&args_of(&ctx), &["--bind-try", &bus_s, &bus_s]));
    }

    /// A link whose listed name is dangerous for another reason than where
    /// it leads is not passed in either: a name that looks like a key agent
    /// (`x-ssh-agent.sock`) leading to the session bus was rated as a key
    /// agent, not as the bus (review of owner decision 11 of 2026-11-23).
    /// A name dangerous for the same reason (a key agent leading to a key
    /// agent) is passed in, as listed.
    #[test]
    fn an_extra_socket_is_passed_in_only_as_dangerous_as_its_name() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(root.join("d")).unwrap();
        fs::create_dir(root.join("gnupg")).unwrap();
        let bus = root.join("d/bus");
        let _b = std::os::unix::net::UnixListener::bind(&bus).unwrap();
        let gpg = root.join("gnupg/S.gpg-agent");
        let _g = std::os::unix::net::UnixListener::bind(&gpg).unwrap();
        let to_bus = root.join("x-ssh-agent.sock");
        std::os::unix::fs::symlink(&bus, &to_bus).unwrap();
        let to_gpg = root.join("y-ssh-agent.sock");
        std::os::unix::fs::symlink(&gpg, &to_gpg).unwrap();
        let s = |p: &Path| p.display().to_string();
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom = vec![s(&to_bus)];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(!cmd.args.iter().any(|a| a == &s(&bus)), "{:?}", cmd.args);
        assert!(
            cmd.notes.iter().any(|n| n.contains(&s(&to_bus))),
            "{:?}",
            cmd.notes
        );
        ctx.permissions.sockets.custom = vec![s(&to_gpg)];
        assert!(has_seq(
            &args_of(&ctx),
            &["--bind-try", &s(&gpg), &s(&to_gpg)]
        ));
    }

    /// Docker, Podman and containerd count as one kind: podman-docker's
    /// `docker.sock` linked to Podman's socket is passed in, while a
    /// `docker.sock` leading to the session bus is not (review of owner
    /// decision 11 of 2026-11-23).
    #[test]
    fn a_docker_socket_may_lead_to_podman_but_not_to_the_bus() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        for d in ["podman", "d", "a", "b"] {
            fs::create_dir(root.join(d)).unwrap();
        }
        let podman = root.join("podman/podman.sock");
        let _p = std::os::unix::net::UnixListener::bind(&podman).unwrap();
        let bus = root.join("d/bus");
        let _b = std::os::unix::net::UnixListener::bind(&bus).unwrap();
        let to_podman = root.join("a/docker.sock");
        std::os::unix::fs::symlink(&podman, &to_podman).unwrap();
        let to_bus = root.join("b/docker.sock");
        std::os::unix::fs::symlink(&bus, &to_bus).unwrap();
        let s = |p: &Path| p.display().to_string();
        let mut ctx = sample_context();
        ctx.permissions.sockets.custom = vec![s(&to_podman)];
        assert!(has_seq(
            &args_of(&ctx),
            &["--bind-try", &s(&podman), &s(&to_podman)]
        ));
        ctx.permissions.sockets.custom = vec![s(&to_bus)];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(!cmd.args.iter().any(|a| a == &s(&bus)), "{:?}", cmd.args);
        assert!(
            cmd.notes.iter().any(|n| n.contains(&s(&to_bus))),
            "{:?}",
            cmd.notes
        );
    }

    /// A bundled library listed in advanced.system_libraries is replaced by
    /// the system's copy at its place in the app folder; names with folders
    /// or `..`, libraries the app does not bundle and libraries the system
    /// does not have are ignored.
    #[test]
    fn system_copies_replace_only_bundled_libraries_by_plain_name() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        ctx.appdir = tmp.path().to_path_buf();
        fs::create_dir_all(tmp.path().join("usr/lib")).unwrap();
        // A library every Linux system has, bundled by the "app". Never a
        // silent skip: a run that must prove everything fails without it.
        let libc = SYSTEM_LIB_DIRS
            .iter()
            .map(|d| Path::new(d).join("libc.so.6"))
            .find(|p| p.exists());
        let Some(_) = libc else {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but no libc.so.6 in {SYSTEM_LIB_DIRS:?}"
            );
            sam_core::errln!("skipped: no libc.so.6 in {SYSTEM_LIB_DIRS:?}");
            return;
        };
        fs::write(tmp.path().join("usr/lib/libc.so.6"), "old").unwrap();
        ctx.permissions.advanced.system_libraries = vec![
            "libc.so.6".into(),
            "../../etc/shadow".into(),
            "libnotbundled.so.1".into(),
            "libz.so.1/../../x".into(),
        ];
        let binds = system_library_binds(&ctx);
        assert_eq!(binds.len(), 1, "{binds:?}");
        assert_eq!(binds[0].1, ctx.sandbox_appdir.join("usr/lib/libc.so.6"));
        assert!(binds[0].0.starts_with("/usr") || binds[0].0.starts_with("/lib"));
    }

    /// A bundled library the system's copy replaces is one the app folder
    /// as SAM unpacked it holds itself. Where the AppImage names it through
    /// a link that leads out of the app folder (an absolute link, which SAM
    /// keeps when it unpacks, here to `/oldroot/…` as Bubblewrap would reach
    /// the computer while it sets up) or nowhere, at the library's place or
    /// on its way, nothing is bound there: Bubblewrap would follow the link
    /// and, before 0.12.0, make the file outside the sandbox. A link that
    /// stays inside the app folder (a versioned name, a folder of its own)
    /// is bound as before.
    #[test]
    fn a_bundled_library_named_through_a_link_out_of_the_app_folder_is_never_replaced() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        ctx.appdir = tmp.path().join("AppDir");
        // A system copy SAM would bind, found as [`system_library_binds`]
        // finds it: one that merely exists may not count.
        let libc = SYSTEM_LIB_DIRS
            .iter()
            .filter_map(|d| fs::canonicalize(Path::new(d).join("libc.so.6")).ok())
            .find(|p| system_copy_ok(p));
        let Some(_) = libc else {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}"
            );
            sam_core::errln!("skipped: no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}");
            return;
        };
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("libc.so.6"), "outside").unwrap();
        let inside = ctx.sandbox_appdir.clone();
        ctx.permissions.advanced.system_libraries = vec!["libc.so.6".into()];
        // At the library's place: a link out (absolute, to the computer's
        // folder as Bubblewrap reaches it), and one to nothing.
        fs::create_dir_all(ctx.appdir.join("usr/lib")).unwrap();
        symlink(
            Path::new("/oldroot").join(outside.strip_prefix("/").unwrap().join("libc.so.6")),
            ctx.appdir.join("usr/lib/libc.so.6"),
        )
        .unwrap();
        assert_eq!(system_library_binds(&ctx), vec![]);
        fs::remove_file(ctx.appdir.join("usr/lib/libc.so.6")).unwrap();
        symlink(
            outside.join("libc.so.6"),
            ctx.appdir.join("usr/lib/libc.so.6"),
        )
        .unwrap();
        assert_eq!(
            system_library_binds(&ctx),
            vec![],
            "a link to a file outside"
        );
        // On the way: `lib` a link out of the app folder.
        fs::remove_file(ctx.appdir.join("usr/lib/libc.so.6")).unwrap();
        symlink(&outside, ctx.appdir.join("lib")).unwrap();
        assert_eq!(system_library_binds(&ctx), vec![], "a folder on the way");
        // The control: links inside the app folder, a versioned name and a
        // folder of its own, are bound at the names the app uses.
        fs::remove_file(ctx.appdir.join("lib")).unwrap();
        fs::create_dir_all(ctx.appdir.join("shared/lib")).unwrap();
        fs::write(ctx.appdir.join("shared/lib/libc-2.31.so"), "bundled").unwrap();
        symlink("libc-2.31.so", ctx.appdir.join("shared/lib/libc.so.6")).unwrap();
        symlink("shared/lib", ctx.appdir.join("lib")).unwrap();
        symlink("../../lib/libc.so.6", ctx.appdir.join("usr/lib/libc.so.6")).unwrap();
        let at: Vec<PathBuf> = system_library_binds(&ctx)
            .into_iter()
            .map(|(_, at)| at)
            .collect();
        assert_eq!(
            at,
            [
                inside.join("usr/lib/libc.so.6"),
                inside.join("lib/libc.so.6")
            ]
        );
    }

    /// A system library SAM does not put in place of the app's own copy,
    /// because the app reaches that copy through a link that leads out of
    /// the app or to no file, is named in the start's notes with the
    /// reason, so the person who asked for the system's copy learns it
    /// did not take effect. An ordinary bind (also one beside a link out of
    /// the app at another of the library's places), and a library the app
    /// does not bundle, add no such note.
    #[test]
    fn a_system_library_left_for_a_link_out_of_the_app_is_named_in_the_notes() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        ctx.appdir = tmp.path().join("AppDir");
        // A system copy SAM would bind, found as [`system_library_binds`]
        // finds it.
        let libc = SYSTEM_LIB_DIRS
            .iter()
            .filter_map(|d| fs::canonicalize(Path::new(d).join("libc.so.6")).ok())
            .find(|p| system_copy_ok(p));
        let Some(libc) = libc else {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}"
            );
            sam_core::errln!("skipped: no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}");
            return;
        };
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("libc.so.6"), "outside").unwrap();
        fs::create_dir_all(ctx.appdir.join("usr/lib")).unwrap();
        ctx.permissions.advanced.system_libraries = vec!["libc.so.6".into()];
        let place = ctx.appdir.join("usr/lib/libc.so.6");
        let inside = ctx.sandbox_appdir.join("usr/lib/libc.so.6");
        let s = |p: &Path| p.display().to_string();
        let left = |cmd: &SandboxCommand| -> Vec<String> {
            cmd.notes
                .iter()
                .filter(|n| n.contains("libc.so.6"))
                .cloned()
                .collect()
        };
        let out = "SAM did not replace the app's own copy of libc.so.6 with the system's copy, because the app reaches its copy through a link that leads out of the app.";
        let nowhere = "SAM did not replace the app's own copy of libc.so.6 with the system's copy, because the app reaches its copy through a link that leads to no file.";
        // A link out of the app: absolute, and a `..` above its top.
        symlink(outside.join("libc.so.6"), &place).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(left(&cmd), [out], "{:?}", cmd.notes);
        fs::remove_file(&place).unwrap();
        symlink("../../../outside/libc.so.6", &place).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(left(&cmd), [out], "{:?}", cmd.notes);
        // A link to no file.
        fs::remove_file(&place).unwrap();
        symlink("libc-2.31.so", &place).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(left(&cmd), [nowhere], "{:?}", cmd.notes);
        // The controls: an ordinary bind, and no copy in the app at all,
        // say nothing about the library.
        fs::remove_file(&place).unwrap();
        fs::write(&place, "bundled").unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            has_seq(&cmd.args, &["--ro-bind", &s(&libc), &s(&inside)]),
            "{:?}",
            cmd.args
        );
        assert_eq!(left(&cmd), Vec::<String>::new());
        // Replaced at one place, a link out of the app at another: the
        // system's copy took effect, so nothing is said either.
        symlink(&outside, ctx.appdir.join("lib")).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            has_seq(&cmd.args, &["--ro-bind", &s(&libc), &s(&inside)]),
            "{:?}",
            cmd.args
        );
        assert_eq!(left(&cmd), Vec::<String>::new());
        fs::remove_file(ctx.appdir.join("lib")).unwrap();
        fs::remove_file(&place).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(left(&cmd), Vec::<String>::new());
    }

    /// A library folder of the app that is itself a link out of the app
    /// (absolute, or through another folder's link) or to no file holds no
    /// copy of the app's: where the app bundles the library nowhere, the
    /// start's notes do not speak of the app's own copy, and nothing is
    /// bound. The control: the app's own entry at the library's name, a
    /// link out of the app, is named.
    #[test]
    fn a_library_folder_that_is_a_link_names_no_copy_the_app_does_not_bundle() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = sample_context();
        ctx.appdir = tmp.path().join("AppDir");
        let libc = SYSTEM_LIB_DIRS
            .iter()
            .filter_map(|d| fs::canonicalize(Path::new(d).join("libc.so.6")).ok())
            .find(|p| system_copy_ok(p));
        let Some(libc) = libc else {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}"
            );
            sam_core::errln!("skipped: no libc.so.6 SAM would bind in {SYSTEM_LIB_DIRS:?}");
            return;
        };
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("libc.so.6"), "outside").unwrap();
        fs::create_dir_all(ctx.appdir.join("usr/lib")).unwrap();
        ctx.permissions.advanced.system_libraries = vec!["libc.so.6".into()];
        let left = |cmd: &SandboxCommand| -> Vec<String> {
            cmd.notes
                .iter()
                .filter(|n| n.contains("libc.so.6"))
                .cloned()
                .collect()
        };
        // Library folders that are links: out of the app, absolute and
        // through another folder's link, and to no file.
        symlink(&outside, ctx.appdir.join("lib")).unwrap();
        symlink("/lib64", ctx.appdir.join("lib64")).unwrap();
        symlink("../../lib64", ctx.appdir.join("usr/lib/x86_64-linux-gnu")).unwrap();
        symlink("lib64-gone", ctx.appdir.join("usr/lib64")).unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(left(&cmd), Vec::<String>::new(), "{:?}", cmd.notes);
        assert!(
            !cmd.args.iter().any(|a| a == &libc.display().to_string()),
            "{:?}",
            cmd.args
        );
        // The control: the app's own entry at the library's name.
        symlink(
            outside.join("libc.so.6"),
            ctx.appdir.join("usr/lib/libc.so.6"),
        )
        .unwrap();
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert_eq!(
            left(&cmd),
            ["SAM did not replace the app's own copy of libc.so.6 with the system's copy, because the app reaches its copy through a link that leads out of the app."],
            "{:?}",
            cmd.notes
        );
    }

    /// A bundled library's real place is found in the app folder as SAM
    /// unpacked it alone, one name at a time, as the kernel would follow
    /// the links there: a link folder on the way, a library file that is a
    /// link to its versioned name, a link to a link and a `..` in a link
    /// all lead to the plain file inside, and a `..` goes up from where a
    /// link led, not from the name. A `..` that leaves the app folder (also
    /// one that comes back in by the folder's own name, and one that,
    /// stopped at the top, would name a folder inside), an absolute link
    /// (also one naming the app folder's own path on the computer, and one
    /// that, read from the top, would name a folder inside), a loop, a link
    /// to nothing, and a place that is not a plain file have no real place
    /// there. Forty links on one way are followed, the forty-first is taken
    /// as a loop, as Linux counts them.
    #[test]
    fn a_bundled_librarys_real_place_is_found_inside_the_app_folder_alone() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let app = root.join("AppDir");
        fs::create_dir_all(app.join("shared/lib")).unwrap();
        fs::create_dir_all(app.join("shared/bin")).unwrap();
        fs::create_dir_all(app.join("usr")).unwrap();
        fs::create_dir_all(app.join("a/b")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        fs::write(app.join("shared/lib/libz-1.2.so"), "bundled").unwrap();
        fs::write(app.join("shared/bin/libq.so"), "bundled").unwrap();
        fs::write(root.join("outside/libz.so.1"), "outside").unwrap();
        symlink("libz-1.2.so", app.join("shared/lib/libz.so.1")).unwrap();
        symlink("../shared/lib", app.join("usr/lib")).unwrap();
        symlink("usr/lib", app.join("lib")).unwrap();
        symlink("../../shared", app.join("a/b/up")).unwrap();
        // Out of the app folder, out and back in by its own name, and a
        // `..` above the top that, stopped there, would name a folder
        // inside.
        symlink("../outside", app.join("out")).unwrap();
        symlink("../AppDir/shared/lib", app.join("back")).unwrap();
        symlink("../shared/lib", app.join("climb")).unwrap();
        // Absolute: to the computer's folder as Bubblewrap reaches it while
        // it sets up, to the app folder's own path on the computer, and to
        // a path that, read from the app folder's top, would name a folder
        // inside.
        symlink("/oldroot/outside", app.join("abs")).unwrap();
        symlink(app.join("shared/lib"), app.join("own")).unwrap();
        symlink("/shared/lib", app.join("rooted")).unwrap();
        // A loop, a link to itself, and links to nothing.
        symlink("loop2", app.join("loop1")).unwrap();
        symlink("loop1", app.join("loop2")).unwrap();
        symlink("self", app.join("self")).unwrap();
        symlink("missing", app.join("gone")).unwrap();
        symlink("libnothing.so", app.join("shared/lib/libgone.so")).unwrap();
        // Forty links on the way to the file, and forty-one.
        symlink("shared/lib/libz-1.2.so", app.join("chain40")).unwrap();
        for i in (1..40).rev() {
            symlink(format!("chain{}", i + 1), app.join(format!("chain{i}"))).unwrap();
        }
        symlink("chain1", app.join("chain0")).unwrap();
        let found = |rel: &str| real_place_inside(&app, Path::new(rel));
        let real = Some(PathBuf::from("shared/lib/libz-1.2.so"));
        for rel in [
            "shared/lib/libz-1.2.so",
            "shared/lib/libz.so.1",
            "usr/lib/libz.so.1",
            "lib/libz.so.1",
            "a/b/up/lib/libz.so.1",
            "chain1",
        ] {
            assert_eq!(found(rel), real, "{rel}");
        }
        // `..` after a link goes up from where it led: `usr/lib` is
        // `shared/lib`, so `usr/lib/..` is `shared`.
        assert_eq!(
            found("usr/lib/../bin/libq.so"),
            Some(PathBuf::from("shared/bin/libq.so"))
        );
        for rel in [
            "out/libz.so.1",
            "back/libz.so.1",
            "climb/libz.so.1",
            "../AppDir/shared/lib/libz.so.1",
            "abs/libz.so.1",
            "own/libz.so.1",
            "rooted/libz.so.1",
            "loop1/libz.so.1",
            "self",
            "gone/libz.so.1",
            "shared/lib/libgone.so",
            "shared/lib/libnone.so",
            "shared/lib",
            "shared/lib/libz-1.2.so/x",
            "chain0",
            "/shared/lib/libz-1.2.so",
        ] {
            assert_eq!(found(rel), None, "{rel}");
        }
    }
}

/// The file rules of docs/security.md, for the tests that tie them to
/// the code (shared with sam-core's tests).
#[cfg(test)]
#[path = "../../sam-core/src/file_rules_doc.rs"]
mod file_rules_doc;

/// Found by mutation testing: each of these changes weakened the sandbox
/// without any test noticing.
#[cfg(test)]
mod guard_tests {
    use sam_core::places::{protected_places_with, PROTECTED_RO};

    /// The plan of a start of `ctx` ([`plan::Mode::Hold`]).
    fn hold(ctx: &LaunchContext) -> StartPlan {
        StartPlan::decide(ctx, plan::Mode::Hold)
    }

    /// Whether the sandbox shows `p`, as named or as reached.
    fn visible_in_sandbox(p: &Path, ctx: &LaunchContext) -> bool {
        let v = Views::base(ctx);
        v.visible(p) || v.visible(&resolve(p))
    }

    use super::*;
    use sam_core::sandbox::sample_context;
    use sam_core::util::tildify;

    /// Whether the launch note `note` names the place `p`: by its full
    /// path, or as SAM shows a place below the real home to people (`~/…`),
    /// which happens wherever the test folders lie in the home (CI).
    fn names(note: &str, p: &Path) -> bool {
        note.contains(p.to_string_lossy().as_ref()) || note.contains(&tildify(p))
    }

    /// An app started from SAM's window keeps the system's language, even
    /// when the window itself shows another one.
    #[test]
    fn apps_keep_the_system_language_whatever_sams_window_shows() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let sys = sam_core::i18n::SYSTEM_LANGUAGE_VAR;
        // No language of its own: forwarded as it is.
        assert_eq!(
            forwarded_value("LANGUAGE", env(&[("LANGUAGE", "fr")])).as_deref(),
            Some("fr")
        );
        // The window shows German; the system had French.
        let both: &'static [(&str, &str)] = &[("LANGUAGE", "de"), ("SAM_SYSTEM_LANGUAGE", "fr")];
        assert_eq!(sys, "SAM_SYSTEM_LANGUAGE");
        assert_eq!(
            forwarded_value("LANGUAGE", env(both)).as_deref(),
            Some("fr")
        );
        // The window shows German; the system had no LANGUAGE at all.
        assert_eq!(
            forwarded_value(
                "LANGUAGE",
                env(&[("LANGUAGE", "de"), ("SAM_SYSTEM_LANGUAGE", "")])
            ),
            None
        );
        // Other variables are untouched.
        assert_eq!(forwarded_value("LANG", env(both)), None);
    }

    fn args_of(ctx: &LaunchContext) -> Vec<String> {
        Bubblewrap.build(ctx).unwrap().args
    }

    fn has_seq(v: &[String], seq: &[&str]) -> bool {
        v.windows(seq.len())
            .any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
    }

    /// The app's own folder stays read-only unless "writable app folder" is
    /// granted, even when SAM has an overlay for it prepared.
    #[test]
    fn the_app_folder_stays_read_only_unless_writable_is_granted() {
        let mut ctx = sample_context();
        ctx.appdir_overlay = Some("/data/overlays/app".into());
        let appdir = ctx.appdir.to_string_lossy().into_owned();
        let inside = ctx.sandbox_appdir.to_string_lossy().into_owned();
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--ro-bind", &appdir, &inside]), "{a:?}");
        assert!(
            !a.iter().any(|x| x == "--overlay"),
            "no writable layer without the grant"
        );
        ctx.permissions.advanced.writable_appdir = true;
        let a = args_of(&ctx);
        assert!(
            a.iter().any(|x| x == "--overlay") && !has_seq(&a, &["--ro-bind", &appdir, &inside])
        );
    }

    /// After a start with a writable home, only what could make the
    /// computer run something is moved aside: a new startup file, a replaced
    /// link to a protected folder, a key folder the app was not given. A
    /// browser creating its profile, or an app writing to ~/.ssh it was
    /// given, keeps its files.
    #[test]
    fn only_what_would_run_later_is_moved_aside() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(home.join("dots/git")).unwrap();
        std::os::unix::fs::symlink(home.join("dots/git"), home.join(".config/git")).unwrap();
        let mut p = PermissionSet::default();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        assert!(
            HomeWatch::before(&ctx_for(&PermissionSet::default(), &home)).is_none(),
            "nothing to watch without a writable home"
        );
        let w = HomeWatch::before(&ctx_for(&p, &home)).unwrap();
        // What the app does.
        fs::write(home.join(".bash_profile"), "x").unwrap();
        fs::create_dir_all(home.join(".mozilla/firefox")).unwrap();
        fs::remove_file(home.join(".config/git")).unwrap();
        fs::create_dir_all(home.join(".config/git")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let aside = t.path().join("aside");
        let moved: Vec<String> = w.settle(&aside).into_iter().map(|m| m.place).collect();
        assert!(moved.contains(&".bash_profile".to_string()), "{moved:?}");
        assert!(moved.contains(&".config/git".to_string()), "{moved:?}");
        assert!(
            moved.contains(&".ssh".to_string()),
            "a key folder the app was not given: {moved:?}"
        );
        assert!(
            !moved.iter().any(|m| m.starts_with(".mozilla")),
            "a browser profile stays: {moved:?}"
        );
        assert!(!home.join(".bash_profile").exists());
        assert_eq!(
            fs::read_link(home.join(".config/git")).unwrap(),
            home.join("dots/git"),
            "the link is back"
        );
        assert!(home.join(".mozilla/firefox").is_dir());
        // An app given ~/.ssh keeps what it creates there.
        fs::remove_dir_all(home.join(".ssh")).ok();
        p.filesystem.ssh = true;
        let w = HomeWatch::before(&ctx_for(&p, &home)).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        assert!(w.settle(&aside).is_empty());
        assert!(home.join(".ssh").is_dir());
    }

    /// The look says each watched link it put back, also one the app only
    /// removed, with nothing at its name to move aside: a start that chose
    /// its places before that look stops on it as on a link it moved aside
    /// and put back. A look that finds the link as it was says nothing.
    #[test]
    fn a_link_put_back_is_said_also_where_nothing_was_moved_aside() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(home.join("dots/git")).unwrap();
        std::os::unix::fs::symlink(home.join("dots/git"), home.join(".config/git")).unwrap();
        let mut p = PermissionSet::default();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        let w = HomeWatch::before(&ctx_for(&p, &home)).unwrap();
        let aside = t.path().join("aside");
        assert_eq!(w.settle_with_links(&aside), (Vec::new(), Vec::new()));
        fs::remove_file(home.join(".config/git")).unwrap();
        let (moved, put_back) = w.settle_with_links(&aside);
        assert!(moved.is_empty(), "{moved:?}");
        assert_eq!(put_back, [".config/git"]);
        assert_eq!(
            fs::read_link(home.join(".config/git")).unwrap(),
            home.join("dots/git"),
            "the link is back"
        );
    }

    /// With a writable home, the folders above protected places are mount
    /// points of their own (so they cannot be renamed away), and a key
    /// folder that is a link is hidden where it points.
    #[test]
    fn protected_parents_are_locked_and_linked_keys_hidden() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        for d in [".config", ".local/share/kio", "dots/ssh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join("dots/ssh"), home.join(".ssh")).unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = Access::Rw;
        let a = args_of(&ctx);
        for d in [".config", ".local", ".local/share", ".local/share/kio"] {
            let p = home.join(d).to_string_lossy().into_owned();
            assert!(
                has_seq(&a, &["--bind", &p, &p]),
                "{d} is a mount point of its own"
            );
        }
        let target = home.join("dots/ssh").to_string_lossy().into_owned();
        assert!(
            has_seq(&a, &["--tmpfs", &target]),
            "the linked key folder is hidden where it points"
        );
        // Read-only home: nothing to lock.
        ctx.permissions.filesystem.home_access = Access::Ro;
        let c = home.join(".config").to_string_lossy().into_owned();
        assert!(!has_seq(&args_of(&ctx), &["--bind", &c, &c]));
    }

    /// A key folder kept behind a link is hidden where it points also when
    /// only the folder it points into is granted, not the home (security
    /// review 2026-11-23, SB-2: `~/.gnupg` a link into a granted `~/Sync`
    /// showed the keys, writable).
    #[test]
    fn a_linked_key_folder_is_hidden_also_when_only_its_target_is_granted() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        fs::create_dir_all(home.join("Sync/gnupg")).unwrap();
        std::os::unix::fs::symlink(home.join("Sync/gnupg"), home.join(".gnupg")).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![home.join("Sync").display().to_string()];
        let a = args_of(&ctx_for(&p, &home));
        let target = home.join("Sync/gnupg").to_string_lossy().into_owned();
        assert!(has_seq(&a, &["--tmpfs", &target]), "{a:?}");
        // Given the key folder with the whole home, the app sees it (the
        // switch alone counts for nothing:
        // `key_switches_without_the_whole_home_hide_the_keys`).
        p.filesystem.gnupg = true;
        p.filesystem.home = true;
        let a = args_of(&ctx_for(&p, &home));
        assert!(!has_seq(&a, &["--tmpfs", &target]), "{a:?}");
    }

    /// The key and credential switches count only with the whole home
    /// ([`FilesystemPerms::ssh_given`]): stored "on" without it (an old
    /// profile, a hand-edited file), `~/.ssh`, `~/.gnupg` and the other
    /// credential stores stay hidden where a granted extra folder shows
    /// them, and a key folder there is watched like one not given, as the
    /// window and the sandbox check say. With the whole home the same
    /// switches show them.
    #[test]
    fn key_switches_without_the_whole_home_hide_the_keys() {
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["Sync/ssh", "Sync/gnupg"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("Sync/netrc"), "machine example password secret\n").unwrap();
        let link = |to: &str, at: &str| {
            std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        };
        link("Sync/ssh", ".ssh");
        link("Sync/gnupg", ".gnupg");
        link("Sync/netrc", ".netrc");
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![home.join("Sync").display().to_string()];
        p.filesystem.ssh = true;
        p.filesystem.gnupg = true;
        p.filesystem.hidden_files = true;
        let s = |r: &str| home.join(r).to_string_lossy().into_owned();
        let ctx = ctx_for(&p, &home);
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--tmpfs", &s("Sync/ssh")]), "SSH keys: {a:?}");
        assert!(
            has_seq(&a, &["--tmpfs", &s("Sync/gnupg")]),
            "GnuPG keys: {a:?}"
        );
        assert!(
            has_seq(&a, &["--ro-bind", "/dev/null", &s("Sync/netrc")]),
            "the credential store ~/.netrc: {a:?}"
        );
        assert!(
            writes_start_places(&ctx),
            "the key folders shown writable through ~/Sync are watched"
        );
        // Each key folder on its own: the check above holds while either
        // one is watched, so it alone would miss one switch read raw.
        let watched = watched_places(&p, &home);
        for k in [".ssh", ".gnupg"] {
            assert!(
                watched.iter().any(|w| w == k),
                "the key folder ~/{k} is watched while its switch is on without the whole home: {watched:?}"
            );
        }
        // With the whole home, the switches show them.
        p.filesystem.home = true;
        let watched = watched_places(&p, &home);
        for k in [".ssh", ".gnupg"] {
            assert!(
                !watched.iter().any(|w| w == k),
                "the key folder ~/{k} given with the whole home is not watched: {watched:?}"
            );
        }
        let a = args_of(&ctx_for(&p, &home));
        for (r, what) in [("Sync/ssh", "SSH keys"), ("Sync/gnupg", "GnuPG keys")] {
            assert!(!has_seq(&a, &["--tmpfs", &s(r)]), "{what}: {a:?}");
        }
        assert!(
            !has_seq(&a, &["--ro-bind", "/dev/null", &s("Sync/netrc")]),
            "{a:?}"
        );
    }

    /// A start file or credential store kept through a link (dotfiles,
    /// `stow`) is guarded where the link leads: every writable folder above
    /// that place is a mount point of its own, mounted before the guard, so
    /// the app cannot rename it away and put a file of its own where the
    /// unchanged link leads (review B2 S3, R50). A grant's own place is not
    /// bound again, and nothing is pinned in a read-only home.
    #[test]
    fn the_folders_above_where_a_linked_protection_lands_are_pinned() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["dotfiles/bash", "secrets", "deep/a/b"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in ["dotfiles/bash/bashrc", "secrets/netrc", "deep/a/b/profile"] {
            fs::write(home.join(f), "").unwrap();
        }
        let link = |to: &Path, at: &str| std::os::unix::fs::symlink(to, home.join(at)).unwrap();
        link(Path::new("dotfiles/bash/bashrc"), ".bashrc");
        link(Path::new("secrets/netrc"), ".netrc");
        link(&home.join("deep/a/b/profile"), ".profile");
        let s = |p: &str| home.join(p).to_string_lossy().into_owned();
        let at = |a: &[String], seq: &[&str]| {
            a.windows(seq.len())
                .position(|w| w.iter().zip(seq).all(|(x, y)| x == y))
        };
        let a = args_of(&ctx_for(&full_rw(), &home));
        for d in [
            "dotfiles",
            "dotfiles/bash",
            "secrets",
            "deep",
            "deep/a",
            "deep/a/b",
        ] {
            assert!(
                at(&a, &["--bind", &s(d), &s(d)]).is_some(),
                "{d} is a mount point of its own: {a:?}"
            );
        }
        let pin = at(&a, &["--bind", &s("dotfiles"), &s("dotfiles")]).unwrap();
        let bashrc = s("dotfiles/bash/bashrc");
        let guard = at(&a, &["--ro-bind-try", &bashrc, &bashrc]).expect("bashrc read-only");
        assert!(pin < guard, "the pin comes before the guard");
        let pin = at(&a, &["--bind", &s("secrets"), &s("secrets")]).unwrap();
        let mask = at(&a, &["--ro-bind", "/dev/null", &s("secrets/netrc")]).expect("netrc hidden");
        assert!(pin < mask, "the pin comes before the hiding");
        let h = s("");
        let h = h.trim_end_matches('/');
        assert_eq!(
            a.windows(3).filter(|w| w == &["--bind", h, h]).count(),
            1,
            "the home is bound once"
        );
        // Read-only home: nothing to pin.
        let mut p = full_rw();
        p.filesystem.home_access = Access::Ro;
        let a = args_of(&ctx_for(&p, &home));
        assert!(at(&a, &["--bind", &s("dotfiles"), &s("dotfiles")]).is_none());
        // Only the dotfiles folder granted: the folders inside it are
        // pinned, the grant's own place is not bound again.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![s("dotfiles")];
        let a = args_of(&ctx_for(&p, &home));
        let bash = s("dotfiles/bash");
        assert!(at(&a, &["--bind", &bash, &bash]).is_some(), "{a:?}");
        assert!(at(&a, &["--bind", &s("dotfiles"), &s("dotfiles")]).is_none());
        // SAM's own folder reached through a link (an unpack folder in
        // `~/Games`, a link into `~/vault`): the folder above where it
        // lands is pinned too.
        fs::create_dir_all(home.join("vault/games/sam")).unwrap();
        link(Path::new("vault/games"), "Games");
        let mut ctx = ctx_for(&full_rw(), &home);
        ctx.sam_dirs = vec![home.join("Games/sam")];
        let a = args_of(&ctx);
        assert!(
            at(&a, &["--bind", &s("vault"), &s("vault")]).is_some(),
            "{a:?}"
        );
    }

    /// The folders above each credential store are pinned with the whole
    /// home writable also when hidden files are granted and the stores are
    /// shown (`~/.var` above `~/.var/app`, `~/.cargo` above
    /// `~/.cargo/credentials`): nothing else guards them then, so without
    /// the pin the app could rename them away. With hidden files off, the
    /// hidden store pins them as well.
    #[test]
    fn the_folders_above_a_shown_credential_store_are_pinned() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in [".var/app", ".cargo"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let s = |p: &str| home.join(p).to_string_lossy().into_owned();
        for hidden_files in [true, false] {
            let mut p = full_rw();
            p.filesystem.hidden_files = hidden_files;
            let a = args_of(&ctx_for(&p, &home));
            for d in [".var", ".cargo"] {
                assert!(
                    has_seq(&a, &["--bind", &s(d), &s(d)]),
                    "{d} is pinned, hidden files {hidden_files}: {a:?}"
                );
            }
            assert!(!a.contains(&s("xyzzy")), "no pin where no folder is: {a:?}");
        }
    }

    /// The app's way to a host path is followed link by link as Linux
    /// reads it inside the sandbox: a relative link or one with a whole
    /// path, also behind another link and with `..`, ends where the
    /// sandbox shows the place; a link at a grant's own place is a mount
    /// point inside and not followed; a link out of what is shown, or a
    /// loop, ends nowhere (security review 2026-11-23, SB-6).
    #[test]
    fn the_way_to_a_place_is_followed_link_by_link_as_the_app_follows_it() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        for d in ["dots/config/autostart", "dots/local"] {
            fs::create_dir_all(real.join(d)).unwrap();
        }
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir_all(base.join("outside/x")).unwrap();
        // The home itself behind a link, as on some systems.
        std::os::unix::fs::symlink(&real, &named).unwrap();
        std::os::unix::fs::symlink("dots/config", real.join(".config")).unwrap();
        std::os::unix::fs::symlink(named.join("dots/local"), real.join(".local")).unwrap();
        std::os::unix::fs::symlink("../config/autostart", real.join("dots/local/as")).unwrap();
        std::os::unix::fs::symlink(base.join("outside/x"), real.join("out")).unwrap();
        std::os::unix::fs::symlink("loop", real.join("loop")).unwrap();
        let mut ctx = ctx_for(&full_rw(), &named);
        let v = Views::of(&ctx);
        assert_eq!(
            v.reached_at(&named.join(".config/autostart")),
            Some(named.join("dots/config/autostart")),
            "relative link"
        );
        assert_eq!(
            v.reached_at(&named.join(".local/as/f")),
            Some(named.join("dots/config/autostart/f")),
            "a link with a whole path, then a relative one with `..`"
        );
        assert_eq!(
            v.reached_at(&named.join("dots")),
            Some(named.join("dots")),
            "the home's own link is a mount point inside"
        );
        assert_eq!(
            v.reached_at(&named.join("out/f")),
            None,
            "out of the grants"
        );
        assert_eq!(v.reached_at(&named.join("loop/f")), None, "a loop");
        assert_eq!(v.reached_at(&base.join("outside/x")), None, "not shown");
        // Shown also where the link leads: reached there.
        ctx.permissions.filesystem.custom_read = vec![base.join("outside").display().to_string()];
        let v = Views::of(&ctx);
        assert_eq!(
            v.reached_at(&named.join("out/f")),
            Some(base.join("outside/x/f"))
        );
        // The places to mount on lead through no link.
        assert_eq!(
            v.mount_points(&named.join(".config")),
            vec![named.join("dots/config")]
        );
    }

    /// Both walks follow links as Linux does: a way through 40 links ends
    /// where they lead, one through 41 counts as a loop (reached nowhere,
    /// and possibly made by the app), and the check of a listed socket
    /// ends in time on a loop (the walk to a place has its loop test
    /// above). The mutation run over PR 95 found the exact limit and the
    /// count untested.
    #[test]
    fn a_way_through_forty_links_is_followed_and_one_through_more_is_not() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(home.join("end")).unwrap();
        // `n` links in a row, the last one to `end`.
        let chain = |name: &str, n: usize| {
            for i in 0..n {
                let to = match i + 1 == n {
                    true => "end".to_string(),
                    false => format!("{name}{}", i + 1),
                };
                std::os::unix::fs::symlink(to, home.join(format!("{name}{i}"))).unwrap();
            }
            home.join(format!("{name}0/f"))
        };
        let (forty, more) = (chain("a", 40), chain("b", 41));
        std::os::unix::fs::symlink("loop", home.join("loop")).unwrap();
        let v = Views::of(&ctx_for(&full_rw(), &home));
        assert_eq!(v.reached_at(&forty), Some(home.join("end/f")));
        assert_eq!(v.reached_at(&more), None, "41 links");
        let nobody_changes = |_: &Path| false;
        assert!(!link_the_app_can_change(&forty, &nobody_changes));
        assert!(link_the_app_can_change(&more, &nobody_changes), "41 links");
        let (tx, rx) = std::sync::mpsc::channel();
        let looped = home.join("loop/f");
        std::thread::spawn(move || {
            let _ = tx.send(link_the_app_can_change(&looped, &|_: &Path| false));
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(true),
            "a loop counts as a link the app may have made, and ends"
        );
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`),
    /// a link in it that names the home's real path (`~/.config` to
    /// `/data/u/dots/config`, as tools that resolve the folder they run in
    /// write it) leads nowhere inside, where only `/home/u` is shown; yet
    /// the app reaches the place it points to under the home's name
    /// (`/home/u/dots/config`). The protections land there: autostart
    /// read-only, the folder above it pinned, a key folder hidden.
    #[test]
    fn places_named_by_the_homes_real_path_are_protected_where_the_app_sees_them() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        for d in ["dots/config/autostart", "Sync/gnupg"] {
            fs::create_dir_all(real.join(d)).unwrap();
        }
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        std::os::unix::fs::symlink(real.join("dots/config"), real.join(".config")).unwrap();
        std::os::unix::fs::symlink(real.join("Sync/gnupg"), real.join(".gnupg")).unwrap();
        let a = args_of(&ctx_for(&full_rw(), &named));
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let autostart = s(named.join("dots/config/autostart"));
        assert!(
            has_seq(&a, &["--ro-bind-try", &autostart, &autostart]),
            "{a:?}"
        );
        let config = s(named.join("dots/config"));
        assert!(has_seq(&a, &["--bind", &config, &config]), "{a:?}");
        let gnupg = s(named.join("Sync/gnupg"));
        assert!(has_seq(&a, &["--tmpfs", &gnupg]), "{a:?}");
    }

    /// SAM's own folders kept behind a link (`~/.config` a link, SAM's
    /// settings in `~/.config/sam`) are hidden where the app reaches them,
    /// never through the link: with the link leading to a place nothing
    /// grants, the empty folder on `~/.config/sam` stopped every start with
    /// the whole home writable (Bubblewrap could not make the folders above
    /// it); with the link leading into the home, the folder is hidden where
    /// it points (security review 2026-11-23, SB-6).
    #[test]
    fn sams_own_folders_behind_a_link_are_hidden_where_the_app_reaches_them() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        fs::create_dir_all(home.join("dots/config/sam")).unwrap();
        fs::create_dir_all(base.join("elsewhere/config/sam")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere/config"), home.join(".config")).unwrap();
        let mut ctx = ctx_for(&full_rw(), &home);
        ctx.sam_dirs = vec![home.join(".config/sam")];
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let through_link = s(home.join(".config/sam"));
        let a = args_of(&ctx);
        assert!(!has_seq(&a, &["--tmpfs", &through_link]), "{a:?}");
        assert!(
            !has_seq(&a, &["--tmpfs", &s(base.join("elsewhere/config/sam"))]),
            "nothing shows the place the link leads to: {a:?}"
        );
        // The link leads into the home: hidden there.
        fs::remove_file(home.join(".config")).unwrap();
        std::os::unix::fs::symlink(home.join("dots/config"), home.join(".config")).unwrap();
        let a = args_of(&ctx);
        assert!(!has_seq(&a, &["--tmpfs", &through_link]), "{a:?}");
        assert!(
            has_seq(&a, &["--tmpfs", &s(home.join("dots/config/sam"))]),
            "{a:?}"
        );
    }

    /// SAM's own programs are bound read-only onto themselves where the app
    /// could write them, also where the app sees them under the home's own
    /// name, and the folders above them are pinned; where the app sees them
    /// read-only or not at all, nothing is added (security review
    /// 2026-11-23, SB-1).
    #[test]
    fn sams_own_programs_are_read_only_wherever_an_app_could_write_them() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        fs::create_dir_all(real.join("Downloads")).unwrap();
        fs::create_dir_all(real.join("Applications")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let sam = real.join("Applications/SAM.AppImage");
        let run = real.join("Downloads/sam-jail-run");
        fs::write(&sam, "").unwrap();
        fs::write(&run, "").unwrap();
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let ro = |a: &[String], p: &Path| has_seq(a, &["--ro-bind-try", &s(p), &s(p)]);
        let pinned = |a: &[String], p: &Path| has_seq(a, &["--bind", &s(p), &s(p)]);

        // The whole home writable, under its own name.
        let mut ctx = ctx_for(&full_rw(), &named);
        ctx.sam_programs = vec![sam.clone(), run.clone()];
        let a = args_of(&ctx);
        let seen = named.join("Applications/SAM.AppImage");
        assert!(ro(&a, &seen), "{a:?}");
        assert!(ro(&a, &named.join("Downloads/sam-jail-run")));
        assert!(pinned(&a, &named.join("Applications")));
        assert!(pinned(&a, &named.join("Downloads")));
        // After the home and the pins (a later mount would cover it).
        let at = |v: &str| a.iter().position(|x| x == v).unwrap();
        let pin = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == s(&named.join("Applications")))
            .unwrap();
        assert!(at(&s(&named)) < pin && pin < at(&s(&seen)), "{a:?}");

        // Only Downloads, writable, as a user folder.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.downloads = Access::Rw;
        let mut ctx = ctx_for(&p, &named);
        ctx.host
            .xdg_dirs
            .insert("downloads".into(), named.join("Downloads"));
        ctx.sam_programs = vec![sam.clone(), run.clone()];
        let a = args_of(&ctx);
        assert!(ro(&a, &run), "{a:?}");
        assert!(!a.contains(&s(&sam)), "not shown, nothing added: {a:?}");

        // Read-only: nothing to add.
        ctx.permissions.filesystem.downloads = Access::Ro;
        let a = args_of(&ctx);
        assert!(!ro(&a, &run), "{a:?}");
    }

    /// A start of `p` with SAM's programs in `bin` (as `cargo install` puts
    /// its command line and launcher into `~/.cargo/bin`), running from
    /// there: SAM's list of its programs holds the names there that are
    /// files now, links followed, as `sam_core::util::own_programs` lists
    /// them. The start runs as the user running this test, as SAM's own
    /// starts do ([`this_user`]).
    fn start_beside(p: &PermissionSet, home: &Path, bin: &Path) -> LaunchContext {
        let mut c = ctx_for(p, home);
        c.sam_programs = sam_core::util::own_program_names()
            .iter()
            .map(|n| bin.join(n))
            .filter(|p| p.is_file())
            .collect();
        c.sam_program_folder = Some(bin.to_path_buf());
        c.host.uid = this_user();
        c
    }

    /// The id of the user running this test: the owner of a file it makes.
    fn this_user() -> u32 {
        use std::os::unix::fs::MetadataExt;
        tempfile::tempfile().unwrap().metadata().unwrap().uid()
    }

    /// An executable file at `p` holding `text`.
    fn program_at(p: &Path, text: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::write(p, text).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        p.to_path_buf()
    }

    /// SAM's program names missing beside the running program (the window
    /// and SAM's D-Bus filter beside a `sam-jail` installed into
    /// `~/.cargo/bin`) are made before a start that shows that folder
    /// writable, as empty files that cannot run, and that start locks them
    /// read-only like SAM's programs: an app could otherwise put a program
    /// of its own there, which SAM would run outside the sandbox. SAM's
    /// programs there stay as they are. Nothing is made, and nothing
    /// tried, where the start does not show the folder writable (a
    /// system-wide install). Where the start shows it writable but SAM
    /// itself cannot make a missing name in a folder of this user's (one
    /// of mode 0555), the start stops, naming that name, and nothing is
    /// made: it never
    /// goes on with the name unguarded (owner decision of 2026-11-30).
    #[test]
    fn missing_program_names_are_made_and_locked_where_an_app_could_plant_them() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let bin = home.join(".cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        let cli = program_at(&bin.join("sam-jail"), "#!/bin/sh\n");
        let run = program_at(&bin.join("sam-jail-run"), "#!/bin/sh\n");
        let missing = [bin.join("sam-jail-gui"), bin.join("sam-xdg-dbus-proxy")];
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let locked = |a: &[String], p: &Path| has_seq(a, &["--ro-bind-try", &s(p), &s(p)]);

        // The home read-only, or not shown at all: nothing is made.
        let mut read_only = full_rw();
        read_only.filesystem.home_access = Access::Ro;
        for p in [read_only, PermissionSet::strict_gui()] {
            prepare_home_protection(&start_beside(&p, &home, &bin)).unwrap();
            for m in &missing {
                assert!(
                    fs::symlink_metadata(m).is_err(),
                    "{m:?} made although the start cannot write it"
                );
            }
        }

        // The whole home writable.
        let ctx = start_beside(&full_rw(), &home, &bin);
        prepare_home_protection(&ctx).unwrap();
        for m in &missing {
            assert_placeholder(m);
        }
        assert_eq!(fs::read_to_string(&cli).unwrap(), "#!/bin/sh\n");
        let a = args_of(&ctx);
        for p in missing.iter().chain([&cli, &run]) {
            assert!(locked(&a, p), "{p:?} is not locked: {a:?}");
        }

        // A folder of this user's that SAM cannot write, which the start
        // shows writable: the start stops at the first missing name, and
        // nothing is made.
        let system = home.join("system");
        fs::create_dir_all(&system).unwrap();
        let only = program_at(&system.join("sam-jail"), "#!/bin/sh\n");
        fs::set_permissions(&system, fs::Permissions::from_mode(0o555)).unwrap();
        // Control: this user cannot write that folder either. Root can,
        // and then this part would say nothing about SAM: it is skipped,
        // and named; a run that must prove everything fails instead.
        let probe = system.join("probe");
        if fs::File::create(&probe).is_ok() {
            let _ = fs::remove_file(&probe);
            fs::set_permissions(&system, fs::Permissions::from_mode(0o755)).unwrap();
            let why = "this user can write a folder of mode 0555 (root?), so a folder SAM cannot write cannot be shown; run as a normal user";
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but {why}"
            );
            sam_core::errln!("skipped (last part): {why}");
            return;
        }
        let stop = prepare_home_protection(&start_beside(&full_rw(), &home, &system));
        let names: Vec<_> = fs::read_dir(&system)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        fs::set_permissions(&system, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(names, ["sam-jail"], "made in a folder SAM cannot write");
        assert_eq!(fs::read_to_string(&only).unwrap(), "#!/bin/sh\n");
        let stop = stop.expect_err("the start went on with a name it could not guard");
        let first = system.join("sam-jail-run");
        assert_program_name_stop(&stop, &first, "could not make an empty file");
    }

    /// `stop` is the stop at a name of SAM's programs it could not guard
    /// ([`program_name_stop`]): it ends the start as a place that changed,
    /// marked as a program's name, at `at`, and its message names `at`,
    /// says `why`, and tells to take back the app's write access to the
    /// folder that holds it.
    fn assert_program_name_stop(stop: &anyhow::Error, at: &Path, why: &str) {
        let c = sam_core::error::changed_place_of(stop)
            .unwrap_or_else(|| panic!("not a stopped try: {stop:#}"));
        assert!(c.program_name, "not marked as a program's name: {c:?}");
        assert_eq!(c.place, at);
        let folder = sam_core::util::tildify(at.parent().unwrap());
        assert!(
            c.message.contains(&sam_core::util::tildify(at))
                && c.message.contains(why)
                && c.message
                    .contains(&format!("take back the app's write access to {folder}")),
            "{}",
            c.message
        );
    }

    /// Where the system refuses SAM making a name of its programs, or
    /// writing the folder that holds a link at such a name, the start goes
    /// on unguarded only where the app could not write there either: the
    /// app runs as the same user and gains no right over that folder. So a
    /// read-only filesystem, whoever owns the folder, and no permission in
    /// a folder of another user (the system's `/usr/bin` with `/usr`
    /// granted) go on, as before SAM guarded these names. A folder of this
    /// user's that it may not write now stops the start, since the app,
    /// as its owner, could make it writable again; so do no space or no
    /// quota left, a folder that is gone, an owner SAM could not read and
    /// any other error.
    #[test]
    fn a_start_goes_on_unguarded_only_where_the_app_cannot_write_either() {
        // Linux's numbers: EPERM 1, ENOENT 2, EIO 5, EACCES 13, ENOSPC 28,
        // EROFS 30, EDQUOT 122.
        let error = std::io::Error::from_raw_os_error;
        let (me, other) = (1000, 0);
        for (errno, owner, goes_on) in [
            (30, Some(me), true),
            (30, Some(other), true),
            (30, None, true),
            (13, Some(other), true),
            (1, Some(other), true),
            (13, Some(me), false),
            (1, Some(me), false),
            (13, None, false),
            (1, None, false),
            (28, Some(other), false),
            (122, Some(other), false),
            (2, Some(other), false),
            (5, Some(other), false),
        ] {
            assert_eq!(
                beyond_the_apps_reach(&error(errno), owner, me),
                goes_on,
                "error {errno}, folder owned by {owner:?}, SAM running as {me}"
            );
        }
    }

    /// A start that shows the folder holding SAM's programs writable, where
    /// neither SAM nor the app can write it, goes on as before SAM guarded
    /// these names: nothing is made there, and a link at a name there stops
    /// nothing, since the app cannot replace it. Here the system's own
    /// program folder with the folder above it granted writable (`/usr/bin`
    /// with `/usr`), which belongs to another user, and a folder of mode
    /// 0555 that SAM sees as another user's (its start's user id differs
    /// from the folder's owner). The same folder of mode 0555 stops the
    /// start of its owner at the link, as it stops it at a missing name:
    /// the app, as the owner, could make it writable again.
    #[test]
    fn a_name_in_a_folder_the_app_cannot_write_either_stops_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let names_at = |d: &Path| -> Vec<Option<fs::FileType>> {
            sam_core::util::own_program_names()
                .iter()
                .map(|n| fs::symlink_metadata(d.join(n)).ok().map(|m| m.file_type()))
                .collect()
        };
        // A user who may write a folder it may not write (root) shows
        // nothing here: skipped, and named; a run that must prove
        // everything fails instead.
        let cannot_show = |what: &str| {
            let why = format!("this user can write {what} (root?), so a folder SAM cannot write cannot be shown; run as a normal user");
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but {why}"
            );
            sam_core::errln!("skipped (a part): {why}");
        };

        // A folder of mode 0555 with SAM's programs and a link at the
        // window's name.
        let locked = home.join("locked");
        fs::create_dir_all(&locked).unwrap();
        for n in ["sam-jail", "sam-jail-run", "sam-xdg-dbus-proxy"] {
            program_at(&locked.join(n), "#!/bin/sh\n");
        }
        let link = locked.join("sam-jail-gui");
        std::os::unix::fs::symlink(home.join(".var/app/program"), &link).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        if sam_core::util::write_refused(&locked).is_none() {
            cannot_show("a folder of mode 0555");
        } else {
            let own = start_beside(&full_rw(), &home, &locked);
            let stop = prepare_home_protection(&own)
                .expect_err("the owner's start went on with a link the app could replace");
            assert_program_name_stop(&stop, &link, "Remove the link");
            let mut other = start_beside(&full_rw(), &home, &locked);
            other.host.uid = own.host.uid.wrapping_add(1);
            prepare_home_protection(&other)
                .unwrap_or_else(|e| panic!("another user's folder stopped the start: {e:#}"));
            // And with the link gone, at the names SAM cannot make there.
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            fs::remove_file(&link).unwrap();
            fs::remove_file(locked.join("sam-xdg-dbus-proxy")).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
            let without = names_at(&locked);
            prepare_home_protection(&other)
                .unwrap_or_else(|e| panic!("another user's folder stopped the start: {e:#}"));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(names_at(&locked), without, "made in another user's folder");
        }

        // The system's program folder `/usr/bin`, with the folder above it
        // granted writable. Named directly, not found through `/bin/sh`:
        // where `/bin` is not merged into `/usr`, the folder above `/bin`
        // is `/` itself.
        let system = fs::canonicalize("/usr/bin").unwrap();
        let mut usr = PermissionSet::strict_gui();
        usr.filesystem.custom_write = vec![s(system.parent().unwrap())];
        let ctx = start_beside(&usr, &home, &system);
        let views = Views::of(&ctx);
        assert!(
            sam_core::util::own_program_names()
                .iter()
                .all(|n| shown_writable(&views, &system.join(n))),
            "control: the start shows {system:?} writable"
        );
        if sam_core::util::write_refused(&system).is_none() {
            cannot_show(&format!("{system:?}"));
            return;
        }
        let before = names_at(&system);
        prepare_home_protection(&ctx)
            .unwrap_or_else(|e| panic!("the system's program folder stopped the start: {e:#}"));
        assert_eq!(names_at(&system), before, "made in {system:?}");
    }

    /// A link at one of SAM's program names beside its programs, one that
    /// leads to a program as well as one that leads nowhere, stops a start
    /// that shows that folder writable, through the whole home or only an
    /// extra writable folder: a start cannot lock the link itself, so the
    /// app could replace it with a program of its own, which SAM would run
    /// outside the sandbox. The stop names the link and what to do, and
    /// SAM leaves the link as it is and makes nothing where it leads. A
    /// start that does not show the folder writable goes on and changes
    /// nothing there (owner decision of 2026-11-30: a link there stops the
    /// start).
    #[test]
    fn a_link_at_a_program_name_stops_a_start_that_shows_its_folder_writable() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join("elsewhere")).unwrap();
        let real = program_at(&home.join("elsewhere/sam-jail-run"), "#!/bin/sh\n");
        let nowhere = home.join(".var/app/program");
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let mut read_only = full_rw();
        read_only.filesystem.home_access = Access::Ro;
        // SAM's programs in `~/<folder>/bin`, with a link at `name` that
        // leads to `to`.
        for (what, folder, name, to) in [
            ("a link to a program", "cargo", "sam-jail-run", &real),
            ("a link to nothing", "tools", "sam-jail-gui", &nowhere),
        ] {
            let bin = home.join(folder).join("bin");
            fs::create_dir_all(&bin).unwrap();
            program_at(&bin.join("sam-jail"), "#!/bin/sh\n");
            let link = bin.join(name);
            std::os::unix::fs::symlink(to, &link).unwrap();
            let mut extra = PermissionSet::strict_gui();
            extra.filesystem.custom_write = vec![s(&home.join(folder))];
            for (start, p) in [
                ("the whole home", full_rw()),
                ("an extra writable folder", extra),
            ] {
                let stop = prepare_home_protection(&start_beside(&p, &home, &bin))
                    .expect_err(&format!("{what}, {start}: the start went on"));
                assert_program_name_stop(&stop, &link, "Remove the link");
                assert_eq!(
                    fs::read_link(&link).ok().as_ref(),
                    Some(to),
                    "{what}, {start}: the link changed"
                );
                assert!(
                    fs::symlink_metadata(&nowhere).is_err(),
                    "{what}, {start}: made where the link leads"
                );
            }
            // A start that does not show the folder writable goes on and
            // changes nothing there.
            prepare_home_protection(&start_beside(&read_only, &home, &bin))
                .unwrap_or_else(|e| panic!("{what}, the home read-only: {e:#}"));
            assert_eq!(fs::read_link(&link).ok().as_ref(), Some(to), "{what}");
            assert!(fs::symlink_metadata(&nowhere).is_err(), "{what}");
        }
        assert_eq!(fs::read_to_string(&real).unwrap(), "#!/bin/sh\n");
    }

    /// `install -Dm755`, as `make install` and the build of SAM's D-Bus
    /// filter run it, puts a program in the place of the empty, read-only
    /// file SAM keeps at a missing name of its programs (contract
    /// `install-replaces-the-empty-file`): installing SAM's window or its
    /// D-Bus filter later beside SAM's programs works, and the lookup
    /// beside SAM's programs then takes the real program: the empty file
    /// never stands in the way of `make install` or `install`.
    #[test]
    fn installing_a_program_replaces_the_empty_file_at_its_name() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let bin = home.join(".cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        program_at(&bin.join("sam-jail"), "#!/bin/sh\n");
        prepare_home_protection(&start_beside(&full_rw(), &home, &bin)).unwrap();
        let built = program_at(&t.path().join("built"), "#!/bin/sh\necho real\n");
        for name in ["sam-jail-gui", "sam-xdg-dbus-proxy"] {
            let at = bin.join(name);
            assert_placeholder(&at);
            assert_eq!(sam_core::util::beside_program(&bin, name), None, "control");
            let out = std::process::Command::new("install")
                .arg("-Dm755")
                .arg(&built)
                .arg(&at)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "install refused to replace the empty file at {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let md = fs::symlink_metadata(&at).unwrap();
            assert!(md.file_type().is_file(), "{name}");
            assert_eq!(md.permissions().mode() & 0o7777, 0o755, "{name}");
            assert_eq!(fs::read_to_string(&at).unwrap(), "#!/bin/sh\necho real\n");
            assert_eq!(sam_core::util::beside_program(&bin, name), Some(at));
        }
    }

    /// `m` is the file SAM makes at a missing program name: a regular file,
    /// empty, of mode 0444 (read-only for everyone, runs for no one).
    fn assert_placeholder(m: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let md = fs::symlink_metadata(m).unwrap_or_else(|e| panic!("{m:?} not made: {e}"));
        assert!(md.file_type().is_file(), "{m:?} is no plain file");
        assert_eq!(md.len(), 0, "{m:?} is not empty");
        assert_eq!(
            md.permissions().mode() & 0o7777,
            0o444,
            "{m:?} is not read-only for everyone, or can run"
        );
    }

    /// A program name beside SAM's programs that is a folder, or anything
    /// else that is not a link (a socket, say), is locked read-only like
    /// SAM's programs: the lookups take it for missing, and an app that may
    /// write the folder could otherwise remove it and put a program of its
    /// own in its place. A link at such a name that leads nowhere stops the
    /// start and is left as it is: SAM makes nothing there and follows no
    /// link to make the place it leads to (where an app could then write
    /// its program); the command built for such a start would bind nothing
    /// onto the link, nor where it leads once that place appears after SAM
    /// listed its programs. The names that are missing are still made
    /// (owner decision of 2026-11-30).
    #[test]
    fn a_folder_at_a_program_name_is_locked_and_a_link_left_as_it_is() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let bin = home.join(".cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join(".var/app")).unwrap();
        program_at(&bin.join("sam-jail-run"), "#!/bin/sh\n");
        let target = home.join(".var/app/program");
        let link = bin.join("sam-jail-gui");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let folder = bin.join("sam-jail");
        fs::create_dir(&folder).unwrap();
        let ctx = start_beside(&full_rw(), &home, &bin);
        let stop = prepare_home_protection(&ctx).expect_err("a link at a name stops the start");
        assert_program_name_stop(&stop, &link, "Remove the link");
        assert!(
            fs::symlink_metadata(&target).is_err(),
            "made where the link leads"
        );
        assert_eq!(fs::read_link(&link).unwrap(), target, "the link changed");
        assert!(folder.is_dir(), "the folder changed");
        assert_placeholder(&bin.join("sam-xdg-dbus-proxy"));
        // Where the link leads appears after SAM listed its programs (an
        // app running beside makes it): still nothing is bound there.
        program_at(&target, "#!/bin/sh\n");
        let a = args_of(&ctx);
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let locked = |p: &Path| has_seq(&a, &["--ro-bind-try", &s(p), &s(p)]);
        assert!(
            !a.contains(&s(&link)) && !a.contains(&s(&target)),
            "bound onto the link or where it leads: {a:?}"
        );
        assert!(locked(&folder), "the folder is not locked: {a:?}");
        assert!(locked(&bin.join("sam-xdg-dbus-proxy")), "{a:?}");

        // A socket at a name is locked too.
        let other = home.join("tools");
        fs::create_dir_all(&other).unwrap();
        program_at(&other.join("sam-jail-run"), "#!/bin/sh\n");
        let socket = other.join("sam-jail-gui");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let ctx = start_beside(&full_rw(), &home, &other);
        prepare_home_protection(&ctx).unwrap();
        let a = args_of(&ctx);
        assert!(
            has_seq(&a, &["--ro-bind-try", &s(&socket), &s(&socket)]),
            "the socket is not locked: {a:?}"
        );
    }

    /// SAM's program names are made and locked also where a start shows
    /// only the folder holding SAM's programs writable, not the home: an
    /// extra writable folder `~/.cargo` (a Rust IDE, say), or
    /// `~/.cargo/bin` opened with the app. Such a start shows no start
    /// place writable, so the preparation of the start places ends early;
    /// SAM's program names are made before that (owner decision of
    /// 2026-11-30).
    #[test]
    fn program_names_are_guarded_where_only_their_folder_is_writable() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let bin = home.join(".cargo/bin");
        fs::create_dir_all(&bin).unwrap();
        program_at(&bin.join("sam-jail"), "#!/bin/sh\n");
        program_at(&bin.join("sam-jail-run"), "#!/bin/sh\n");
        let missing = [bin.join("sam-jail-gui"), bin.join("sam-xdg-dbus-proxy")];
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let mut cargo = PermissionSet::strict_gui();
        cargo.filesystem.custom_write = vec![s(&home.join(".cargo"))];
        let mut opened = PermissionSet::strict_gui();
        opened.filesystem.opened_files = Access::Rw;
        for (what, p, args) in [
            ("an extra writable folder", cargo, vec![]),
            ("a folder opened with the app", opened, vec![s(&bin)]),
        ] {
            for m in &missing {
                let _ = fs::remove_file(m);
            }
            let mut ctx = start_beside(&p, &home, &bin);
            ctx.args = args;
            assert!(
                !writes_start_places(&ctx),
                "{what}: control: this start shows a start place writable"
            );
            prepare_home_protection(&ctx).unwrap();
            for m in &missing {
                assert_placeholder(m);
            }
            let a = args_of(&ctx);
            for m in &missing {
                assert!(
                    has_seq(&a, &["--ro-bind-try", &s(m), &s(m)]),
                    "{what}: {m:?} is not locked: {a:?}"
                );
            }
        }
    }

    /// Where the home is a link (`/home/u` to `/var/home/u`), SAM's programs
    /// lie under the home's real path (the running program's path has its
    /// links resolved), and a running launch of that home that watches the
    /// place as empty is still found: the name is not made there, as under
    /// the home's own name. Without such a launch it is made (owner
    /// decision of 2026-11-30).
    #[test]
    fn a_program_name_under_the_homes_real_path_follows_a_running_launchs_watch() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let real_home = base.join("var/home/u");
        let bin = real_home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        let home = base.join("home");
        std::os::unix::fs::symlink(&real_home, &home).unwrap();
        program_at(&bin.join("sam-jail-run"), "#!/bin/sh\n");
        let gui = bin.join("sam-jail-gui");
        let ctx = start_beside(&full_rw(), &home, &bin);
        let running = HomeWatch::from_lines([
            format!("home {}", hex_of(&home)).as_str(),
            format!("absent {}", hex_of(Path::new(".local/bin"))).as_str(),
        ])
        .unwrap();
        prepare_home_protection_alongside(&ctx, &hold(&ctx), std::slice::from_ref(&running))
            .unwrap();
        assert!(
            fs::symlink_metadata(&gui).is_err(),
            "made although a running launch watches it as empty"
        );
        prepare_home_protection(&ctx).unwrap();
        assert_placeholder(&gui);
    }

    /// A program name beside SAM's programs is not made inside a place
    /// that a running launch of the same home watches as empty: its watch
    /// would move the file aside at once and say so, and the place stays
    /// watched by both launches, as a start place does. Here SAM's
    /// programs were installed into `~/.local/bin` after that launch
    /// started without it. Without such a launch, the name is made (owner
    /// decision of 2026-11-30).
    #[test]
    fn a_program_name_a_running_launch_watches_as_empty_is_not_made() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        program_at(&bin.join("sam-jail-run"), "#!/bin/sh\n");
        let gui = bin.join("sam-jail-gui");
        let ctx = start_beside(&full_rw(), &home, &bin);
        let running = HomeWatch::from_lines([
            format!("home {}", hex_of(&home)).as_str(),
            format!("absent {}", hex_of(Path::new(".local/bin"))).as_str(),
        ])
        .unwrap();
        prepare_home_protection_alongside(&ctx, &hold(&ctx), std::slice::from_ref(&running))
            .unwrap();
        assert!(
            fs::symlink_metadata(&gui).is_err(),
            "made although a running launch watches it as empty"
        );
        prepare_home_protection(&ctx).unwrap();
        assert!(gui.is_file(), "made without such a launch");
    }

    /// A start with the permissions `p`, the home `home` and no user
    /// folders, its extra folders granted as they lead now: SAM remembered
    /// each where it led when the person granted it (decision 7 of
    /// 2026-11-23), so these tests judge the rules that follow that
    /// comparison.
    fn ctx_for(p: &PermissionSet, home: impl AsRef<Path>) -> LaunchContext {
        let mut c = sample_context();
        c.host.home = home.as_ref().to_path_buf();
        c.host.xdg_dirs.clear();
        c.permissions = p.clone();
        sam_core::places::remember_new_folders(None, p, &mut c.folder_places);
        c
    }

    fn full_rw() -> PermissionSet {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        p
    }

    /// The security page says in the gap paragraph of rule C1 that a
    /// credential store missing when the app starts is not hidden exactly
    /// while SAM neither hides nor watches it: with the whole home and no
    /// `~/.config/gh` at the start, nothing covers the place, so a store a
    /// program outside the sandbox makes there while the app runs is
    /// visible. Control: an existing `~/.config/gh` is hidden. It never
    /// requires the gap to stay: a change that closes it fails here until
    /// it also updates the rule.
    #[test]
    fn rule_c1_says_whether_a_store_missing_at_the_start_is_hidden() {
        use crate::file_rules_doc::{gap, page, rule};
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        let gh = home.join(".config/gh");
        let gh_s = gh.to_str().unwrap();
        let p = full_rw();
        assert!(!p.filesystem.hidden_files);
        let hidden = |args: &[String]| {
            has_seq(args, &["--tmpfs", gh_s])
                || has_seq(args, &["--ro-bind", "/dev/null", gh_s])
                || watched_places(&p, &home).iter().any(|w| w == ".config/gh")
        };
        let missing = hidden(&args_of(&ctx_for(&p, &home)));
        fs::create_dir_all(&gh).unwrap();
        assert!(
            hidden(&args_of(&ctx_for(&p, &home))),
            "control: an existing ~/.config/gh is hidden"
        );
        let page = page();
        let gaps = gap(rule(&page, "C1"));
        let marker = "missing when the app starts";
        assert_eq!(
            !missing,
            gaps.contains(marker),
            "rule C1, marker {marker:?}: the code hides a missing store: {missing}; gap paragraph: {gaps}"
        );
    }

    /// The security page says in the gap paragraph of rule C3 that SAM
    /// does not lock what a link inside a start place leads to exactly
    /// while the sandbox leaves it writable: with `~/.config/tmux/plugins`
    /// a link to `~/work/dots/tmux`, both with the whole home writable and
    /// with a private home and `~/work` an extra writable folder, no
    /// read-only bind covers `~/work/dots/tmux`. Controls: the start place
    /// itself is locked with the whole home, and `~/work` is bound writable
    /// with the private home. It never requires the gap to
    /// stay: a change that closes it fails here until it also updates the
    /// rule.
    #[test]
    fn rule_c3_says_whether_links_inside_start_places_are_locked() {
        use crate::file_rules_doc::{gap, page, rule};
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join(".config/tmux")).unwrap();
        fs::create_dir_all(home.join("work/dots/tmux")).unwrap();
        let target = home.join("work/dots/tmux");
        std::os::unix::fs::symlink(&target, home.join(".config/tmux/plugins")).unwrap();
        let t_s = target.to_str().unwrap();
        let page = page();
        let gaps = gap(rule(&page, "C3"));
        let marker = "`~/.config/tmux/plugins`";
        let whole = full_rw();
        let mut private = PermissionSet::strict_gui();
        private.filesystem.custom_write = vec![home.join("work").to_str().unwrap().to_string()];
        for (case, p) in [
            ("the whole home writable", whole),
            ("~/work writable", private),
        ] {
            let args = args_of(&ctx_for(&p, &home));
            if p.filesystem.home {
                let place = home.join(".config/tmux");
                let place = place.to_str().unwrap();
                assert!(
                    has_seq(&args, &["--ro-bind-try", place, place]),
                    "control, {case}: the start place is locked: {args:?}"
                );
            } else {
                let work = home.join("work");
                let work = work.to_str().unwrap();
                assert!(
                    has_seq(&args, &["--bind-try", work, work])
                        || has_seq(&args, &["--bind", work, work]),
                    "control, {case}: ~/work is bound writable: {args:?}"
                );
            }
            let locked = has_seq(&args, &["--ro-bind-try", t_s, t_s])
                || has_seq(&args, &["--ro-bind", t_s, t_s]);
            assert_eq!(
                locked,
                !gaps.contains(marker),
                "rule C3, marker {marker}, {case}: the code locks the link's target: {locked}; gap paragraph: {gaps}"
            );
        }
    }

    /// The start's note for the fonts and theme files SAM skips for a link
    /// ([`sam_core::places::own_place_links_note`]), if it names `~/{rel}`.
    fn link_note<'a>(notes: &'a [String], rel: &str) -> Option<&'a String> {
        let place = format!("~/{rel}");
        notes.iter().find(|n| {
            n.contains("SAM does not follow such a link for your fonts and theme files")
                && n.contains(&place)
        })
    }

    /// Whether a note says that SAM does not bind `~/{rel}` on its own, in
    /// any of its forms: for a guarded place, or for a link
    /// ([`link_note`]).
    fn own_note(notes: &[String], rel: &str) -> bool {
        link_note(notes, rel).is_some()
            || notes.iter().any(|n| {
                n.contains(&format!(
                    "SAM does not bind ~/{rel} for this app on its own"
                ))
            })
    }

    /// The watch kept on disk while an app runs comes back as it was, odd
    /// names included; a damaged record never names a place outside the
    /// home or the home itself, which the last look would move aside.
    #[test]
    fn a_watch_read_back_from_disk_never_reaches_outside_the_home() {
        use std::os::unix::ffi::OsStrExt;
        let hex = |s: &[u8]| -> String { s.iter().map(|b| format!("{b:02x}")).collect() };
        let w = HomeWatch {
            home: PathBuf::from("/home/u"),
            absent: vec![".bash_profile".into(), ".config/auto start\nx".into()],
            links: vec![(".config/git".into(), PathBuf::from("/home/u/dots/git"))],
        };
        let lines = w.to_lines();
        let back = HomeWatch::from_lines(lines.iter().map(String::as_str)).unwrap();
        assert_eq!(back.home, w.home);
        assert_eq!(back.absent, w.absent);
        assert_eq!(back.links, w.links);
        for bad in [b"/etc/profile".as_slice(), b"".as_slice()] {
            let rec = [
                format!("home {}", hex(Path::new("/home/u").as_os_str().as_bytes())),
                format!("absent {}", hex(bad)),
            ];
            assert!(
                HomeWatch::from_lines(rec.iter().map(String::as_str)).is_none(),
                "{:?} was taken as a place",
                String::from_utf8_lossy(bad)
            );
        }
        // A line of a known kind with parts missing or too many is a
        // damaged record, not one to pass over (mutation run over PR 95).
        let h = hex(b"/home/u");
        let home = format!("home {h}");
        let place = hex(b".bashrc");
        let good = format!("absent {place}");
        assert!(HomeWatch::from_lines([home.as_str(), good.as_str()].into_iter()).is_some());
        for bad in [
            "home".to_string(),
            format!("home {h} {h}"),
            "absent".to_string(),
            format!("absent {place} {place}"),
            format!("link {place}"),
            format!("link {place} {place} {place}"),
        ] {
            let rec = [home.as_str(), bad.as_str()];
            assert!(HomeWatch::from_lines(rec.into_iter()).is_none(), "{bad:?}");
        }
    }

    /// A new start file is taken out of its place whatever happens, and
    /// never silently (audit L-F2): past 1000 earlier copies, into SAM's
    /// folder; when SAM's folder cannot take it, renamed in place to a name
    /// nothing reads; when nothing works, reported as still there.
    #[test]
    fn a_new_start_file_never_stays_silently() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let w = HomeWatch::before(&ctx_for(&full_rw(), &home)).unwrap();

        // 1001 earlier copies in SAM's folder.
        let aside = t.path().join("aside");
        fs::create_dir_all(&aside).unwrap();
        fs::write(aside.join(".bash_profile"), "old").unwrap();
        for n in 1..=1000 {
            fs::write(aside.join(format!(".bash_profile.{n}")), "old").unwrap();
        }
        fs::write(home.join(".bash_profile"), "evil").unwrap();
        let m = w.settle(&aside);
        let it = m.iter().find(|m| m.place == ".bash_profile").unwrap();
        assert_eq!(
            (it.how, it.to.clone()),
            (Aside::Moved, aside.join(".bash_profile.1001"))
        );
        assert!(!home.join(".bash_profile").exists());

        // SAM's folder cannot take it (here: its place is a file).
        let blocked = t.path().join("blocked");
        fs::write(&blocked, "").unwrap();
        fs::write(home.join(".bash_profile"), "evil").unwrap();
        let m = w.settle(&blocked.join("aside"));
        let it = m.iter().find(|m| m.place == ".bash_profile").unwrap();
        assert_eq!(it.how, Aside::Renamed);
        assert_eq!(it.to, home.join(".bash_profile.sam-moved-aside"));
        assert!(!home.join(".bash_profile").exists());

        // Nothing works (a home folder SAM cannot change): said so.
        let locked = t.path().join("locked");
        fs::create_dir_all(&locked).unwrap();
        let w2 = HomeWatch::before(&ctx_for(&full_rw(), &locked)).unwrap();
        fs::write(locked.join(".zshrc"), "evil").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let m = w2.settle(&blocked.join("aside"));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        let it = m.iter().find(|m| m.place == ".zshrc").unwrap();
        assert_eq!(it.how, Aside::Failed, "{m:?}");
    }

    /// Two launches watching one place both look when an app plants a file
    /// there; the first moves it aside. For the second, the place is already
    /// empty: it reports nothing, never "deleted" or "COULD NOT BE REMOVED"
    /// for a file that sits in the first one's folder. A place that is still
    /// there is reported as before, whichever way it went. (`put_aside` was
    /// a closure before this check; the mutant without the check is the old
    /// code and reports the empty place as `Deleted` or `Failed`.)
    #[test]
    fn a_place_another_look_already_emptied_is_not_reported() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let aside = t.path().join("aside");
        // SAM's folder cannot be made: a file is in its way.
        let blocked = t.path().join("blocked");
        fs::write(&blocked, "").unwrap();
        let unusable = blocked.join("aside");

        // Already empty: nothing to report, whatever else would fail.
        for may_delete in [true, false] {
            for to in [&aside, &unusable] {
                assert_eq!(
                    put_aside(&home, to, ".bash_profile", may_delete),
                    None,
                    "may_delete {may_delete}, aside {to:?}"
                );
            }
        }

        // Still there: moved, or renamed in place, as before.
        fs::write(home.join(".bash_profile"), "evil").unwrap();
        assert_eq!(
            put_aside(&home, &aside, ".bash_profile", true),
            Some((aside.join(".bash_profile"), Aside::Moved))
        );
        assert_eq!(
            fs::read_to_string(aside.join(".bash_profile")).unwrap(),
            "evil"
        );
        fs::write(home.join(".bash_profile"), "evil").unwrap();
        assert_eq!(
            put_aside(&home, &unusable, ".bash_profile", false),
            Some((home.join(".bash_profile.sam-moved-aside"), Aside::Renamed))
        );

        // Still there and nothing can move it: deleted where that is
        // allowed (a name too long for the in-place rename), else said.
        let long = "x".repeat(250);
        fs::write(home.join(&long), "evil").unwrap();
        assert_eq!(
            put_aside(&home, &unusable, &long, true),
            Some((home.join(&long), Aside::Deleted))
        );
        assert!(fs::symlink_metadata(home.join(&long)).is_err());
        let locked = t.path().join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join(".zshrc"), "evil").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let stuck = [true, false].map(|d| put_aside(&locked, &unusable, ".zshrc", d));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        for got in stuck {
            assert_eq!(got, Some((locked.join(".zshrc"), Aside::Failed)));
        }
        assert!(locked.join(".zshrc").exists());
    }

    /// Start folders under another config or data folder in the home
    /// (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`) are protected like the usual
    /// ones, and the new places are on the list (audit S-F6).
    #[test]
    fn start_places_follow_other_config_and_data_folders() {
        let t = tempfile::tempdir().unwrap();
        let home = &fs::canonicalize(t.path()).unwrap().join("u");
        let p = protected_places_with(home, Some(home.join("cfg")), Some(home.join("data/")));
        for want in [
            "cfg/autostart",
            "cfg/systemd",
            "data/applications",
            "data/systemd",
            ".config/autostart",
            ".local/share/systemd",
            ".config/pipewire",
            ".config/sway",
        ] {
            assert!(p.iter().any(|x| x == want), "{want} missing");
        }
        // The usual folders, or ones outside the home, add nothing.
        let plain =
            protected_places_with(home, Some(home.join(".config")), Some("/elsewhere".into()));
        assert_eq!(plain.len(), PROTECTED_RO.len());
        // A config folder that is the home itself adds only the file SAM
        // reads the user folders from, never the start places at the top of
        // the home (`~/autostart`), nor the home itself.
        let same = protected_places_with(home, Some(home.to_path_buf()), None);
        assert_eq!(
            same.len(),
            PROTECTED_RO.len() + 1,
            "{:?}",
            &same[PROTECTED_RO.len()..]
        );
        assert_eq!(&same[PROTECTED_RO.len()..], ["user-dirs.dirs"]);
    }

    /// Start places follow `XDG_CONFIG_HOME` and `XDG_DATA_HOME` also when
    /// they name the home's real place or hold `..`; a name that is not
    /// text is found, and a record read back holds only plain names
    /// (review B2 R53, R54).
    #[test]
    fn start_places_follow_config_folders_by_where_they_lead() {
        use std::os::unix::ffi::OsStrExt;
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let real = root.join("data/u");
        fs::create_dir_all(real.join("cfg")).unwrap();
        fs::create_dir_all(real.join("x")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        let home = root.join("home/u");
        std::os::unix::fs::symlink(&real, &home).unwrap();
        for config in [
            real.join("cfg"),
            home.join("x/../cfg"),
            real.join("x/../cfg"),
        ] {
            let p = protected_places_with(&home, Some(config.clone()), None);
            assert!(
                p.iter().any(|x| x == "cfg/autostart"),
                "{}: {:?}",
                config.display(),
                &p[PROTECTED_RO.len()..]
            );
            assert!(p.iter().all(|x| !x.contains("..")), "{p:?}");
        }
        let outside = protected_places_with(&home, Some(home.join("../elsewhere")), None);
        assert_eq!(
            outside.len(),
            PROTECTED_RO.len(),
            "{:?}",
            &outside[PROTECTED_RO.len()..]
        );
        // A name that is not text.
        let odd = home.join(std::ffi::OsStr::from_bytes(b"cfg-\xff"));
        assert_eq!(odd_config_folder(None, Some(&odd)), Some(odd.clone()));
        assert_eq!(odd_config_folder(Some(&home.join("cfg")), None), None);
        // Records read back.
        let line = |kind: &str, p: &str| {
            let hex: String = p.bytes().map(|b| format!("{b:02x}")).collect();
            format!("{kind} {hex}")
        };
        let home_line = line("home", "/home/u");
        // A place with `..` (an older SAM wrote such names) is left out;
        // the rest of the record still counts. Any other damage makes the
        // whole record unreadable.
        let good = line("absent", ".config/x");
        for bad in ["./x", "/x", ""] {
            assert!(
                HomeWatch::from_lines([home_line.as_str(), line("absent", bad).as_str()]).is_none(),
                "{bad} accepted"
            );
        }
        for bad in ["../x", ".config/../../x", "x/../cfg/autostart"] {
            let w = HomeWatch::from_lines([
                home_line.as_str(),
                line("absent", bad).as_str(),
                format!("{} {}", line("link", bad), &line("", "/x")[1..]).as_str(),
                good.as_str(),
            ])
            .unwrap();
            assert_eq!(w.absent, [".config/x"], "{bad}");
            assert!(w.links.is_empty(), "{bad}");
        }
        // A name that holds `..` stops the start as well.
        assert_eq!(
            odd_config_folder(Some(&home.join("x/../cfg")), None),
            Some(home.join("x/../cfg"))
        );
    }

    /// A config folder reached through a link in the home is protected
    /// under both names, and the link itself stays watched: the desktop
    /// follows the name, so an app that swapped the link for its own
    /// folder would otherwise go unnoticed (independent review of PR 134).
    #[test]
    fn a_linked_config_folder_stays_watched_under_both_names() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("u");
        fs::create_dir_all(home.join("dotfiles/cfg")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/cfg"), home.join("cfg")).unwrap();
        let p = protected_places_with(&home, Some(home.join("cfg")), None);
        for want in ["cfg/autostart", "dotfiles/cfg/autostart"] {
            assert!(p.iter().any(|x| x == want), "{want} missing: {p:?}");
        }
        let watched = sam_core::places::ancestors_of(p.iter().map(String::as_str));
        assert!(watched.iter().any(|x| x == "cfg"), "{watched:?}");
    }

    /// Paths are resolved through links also where they do not exist yet,
    /// the way Bubblewrap and the app see them (audit S-F3).
    #[test]
    fn paths_are_resolved_through_links_also_where_they_do_not_exist_yet() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("real")).unwrap();
        std::os::unix::fs::symlink(t.path().join("real"), t.path().join("link")).unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        assert_eq!(
            resolve(&t.path().join("link/missing/deeper")),
            base.join("real/missing/deeper")
        );
        assert_eq!(resolve(Path::new("/")), PathBuf::from("/"));
    }

    /// A path that leads into a granted folder through a link counts as
    /// visible, and one outside every grant does not (audit S-F3).
    #[test]
    fn a_path_through_a_link_into_a_grant_is_visible() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("file"), "x").unwrap();
        std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
        let mut ctx = sample_context();
        ctx.permissions.filesystem.custom_read = vec![real.to_string_lossy().into_owned()];
        assert!(visible_in_sandbox(&t.path().join("link/file"), &ctx));
        assert!(visible_in_sandbox(&real.join("file"), &ctx));
        assert!(!visible_in_sandbox(&t.path().join("other"), &ctx));
    }

    /// Without a real home folder nothing starts: full home access would
    /// otherwise bind the whole computer (audit S-F12).
    #[test]
    fn a_missing_home_folder_stops_the_start() {
        for bad in ["/", "relative/home", ""] {
            let mut ctx = sample_context();
            ctx.host.home = PathBuf::from(bad);
            let e = Bubblewrap
                .build(&ctx)
                .map(|c| c.args)
                .unwrap_err()
                .to_string();
            assert!(e.contains("home folder is not set"), "{bad:?}: {e}");
        }
        assert!(Bubblewrap.build(&sample_context()).is_ok());
        // The root user's home is one folder below `/`: that is a home.
        let mut ctx = sample_context();
        ctx.host.home = PathBuf::from("/root");
        assert!(Bubblewrap.build(&ctx).is_ok());
    }

    /// SAM's own folders stay hidden when a granted folder contains them,
    /// and nothing extra is added when no grant shows them.
    #[test]
    fn sams_own_folders_stay_hidden_inside_a_granted_folder() {
        let t = tempfile::tempdir().unwrap();
        let sam = t.path().join("samdata");
        fs::create_dir(&sam).unwrap();
        let mut ctx = sample_context();
        ctx.sam_dirs = vec![sam.clone()];
        let sam_s = sam.to_string_lossy().into_owned();
        assert!(
            !has_seq(&args_of(&ctx), &["--tmpfs", &sam_s]),
            "not hidden when nothing shows it"
        );
        ctx.permissions.filesystem.custom_read = vec![t.path().to_string_lossy().into_owned()];
        assert!(
            has_seq(&args_of(&ctx), &["--tmpfs", &sam_s]),
            "hidden inside the granted folder"
        );
    }

    /// Links leave the sandbox through the portal: web and mail links go to
    /// the person's browser or mail program as asked; any other kind
    /// (`steam://`, `vscode://`, a program's own scheme) makes the portal
    /// ask first with its app chooser, so an app cannot start another
    /// program by a link (audit L-F14). The real script, with a stand-in
    /// for gdbus that records what it was asked to send.
    #[test]
    fn links_to_other_programs_ask_first() {
        let t = tempfile::tempdir().unwrap();
        let shim = t.path().join("xdg-open");
        fs::write(&shim, OPEN_SHIM).unwrap();
        let rec = t.path().join("sent");
        let gdbus = t.path().join("gdbus");
        fs::write(
            &gdbus,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n", rec.display()),
        )
        .unwrap();
        fs::set_permissions(&gdbus, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let sent = |url: &str| {
            let ok = std::process::Command::new("sh")
                .arg(&shim)
                .arg(url)
                .env("PATH", format!("{}:/usr/bin:/bin", t.path().display()))
                .status()
                .unwrap()
                .success();
            assert!(ok, "{url}");
            fs::read_to_string(&rec).unwrap()
        };
        for plain in [
            "https://example.org/?q=1",
            "http://example.org",
            "mailto:a@example.org",
        ] {
            let s = sent(plain);
            assert!(
                s.contains("@a{sv} {}") && !s.contains("ask"),
                "{plain}: {s}"
            );
            assert!(s.lines().any(|l| l == plain), "{s}");
        }
        for other in ["steam://run/1", "vscode://file/x", "x-custom:anything"] {
            let s = sent(other);
            assert!(s.contains("{'ask': <true>}"), "{other}: {s}");
        }
    }

    /// Keys, credential stores, start places (also behind a link) and SAM's
    /// own files named on the command line are never shared, whatever the
    /// home is called; an ordinary file is, and so is a folder that only
    /// holds SAM's folder (SAM's folder is hidden inside it) (audit D-M2,
    /// S-F13).
    #[test]
    fn keys_start_places_and_sams_files_are_never_opened() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        for d in [
            ".ssh",
            ".config/vivaldi/Default",
            "dotfiles",
            "Games/sam",
            "work",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            ".ssh/id_ed25519",
            ".netrc",
            ".config/vivaldi/Default/Login Data",
            "dotfiles/bashrc",
            "Games/sam/record.json",
            "work/a.txt",
        ] {
            fs::write(home.join(f), "x").unwrap();
        }
        std::os::unix::fs::symlink(home.join("dotfiles/bashrc"), home.join(".bashrc")).unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = home.clone();
        ctx.sam_dirs = vec![home.join("Games/sam")];
        ctx.permissions.filesystem.opened_files = Access::Rw;
        for arg in [
            ".ssh/id_ed25519",
            ".netrc",
            ".config/vivaldi/Default/Login Data",
            ".bashrc",
            "dotfiles",
            "dotfiles/bashrc",
            "Games/sam/record.json",
        ] {
            ctx.args = vec![arg.into()];
            assert_eq!(opened_paths(&ctx), vec![], "{arg} is not shared");
        }
        for arg in ["work/a.txt", "Games"] {
            ctx.args = vec![arg.into()];
            assert_eq!(opened_paths(&ctx).len(), 1, "{arg} is shared");
        }
    }

    /// SAM's folder is hidden also when a grant shows only something inside
    /// it (audit S-F13): the grant does not reach SAM's files.
    #[test]
    fn a_grant_inside_sams_folder_does_not_show_it() {
        let t = tempfile::tempdir().unwrap();
        let sam = t.path().join("sam");
        fs::create_dir_all(sam.join("data/apps")).unwrap();
        let mut ctx = ctx_for(&PermissionSet::strict_gui(), t.path().join("home"));
        ctx.sam_dirs = vec![sam.clone()];
        let s = sam.to_string_lossy().into_owned();
        assert!(
            !has_seq(&args_of(&ctx), &["--tmpfs", &s]),
            "nothing shows it"
        );
        ctx.permissions.filesystem.custom_read =
            vec![sam.join("data/apps").to_string_lossy().into_owned()];
        assert!(has_seq(&args_of(&ctx), &["--tmpfs", &s]), "hidden");
    }

    /// Files named on the command line are judged with the home as named
    /// and as reached (a home under a link), by the name they are given
    /// (a file reached through `~/.config` is not shared), and a file a
    /// grant already shows is not added again.
    #[test]
    fn opened_files_are_judged_by_name_and_by_where_they_lead() {
        let t = tempfile::tempdir().unwrap();
        let real_home = t.path().join("real");
        for d in [".config/myapp", "work", "Documents"] {
            fs::create_dir_all(real_home.join(d)).unwrap();
        }
        for f in [".config/myapp/settings", "work/a.txt", "Documents/b.txt"] {
            fs::write(real_home.join(f), "x").unwrap();
        }
        std::os::unix::fs::symlink(real_home.join("work/a.txt"), real_home.join(".config/lnk"))
            .unwrap();
        let home = t.path().join("home");
        std::os::unix::fs::symlink(&real_home, &home).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.opened_files = Access::Rw;
        let mut ctx = ctx_for(&p, &home);
        ctx.owd = home.clone();
        let opened = |ctx: &mut LaunchContext, arg: PathBuf| {
            ctx.args = vec![arg.to_string_lossy().into_owned()];
            opened_paths(ctx)
        };
        assert_eq!(
            opened(&mut ctx, real_home.join(".config/myapp/settings")),
            vec![],
            "settings under the home as reached"
        );
        assert_eq!(
            opened(&mut ctx, home.join(".config/lnk")),
            vec![],
            "named through ~/.config"
        );
        assert_eq!(
            opened(&mut ctx, home.join("work/a.txt")).len(),
            1,
            "control"
        );
        ctx.permissions.filesystem.documents = Access::Rw;
        ctx.host
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        assert_eq!(
            opened(&mut ctx, home.join("Documents/b.txt")),
            vec![],
            "already shown by the Documents grant"
        );
    }

    /// Files and folders named on the command line are not shared wherever
    /// SAM refuses a place for them (docs/security.md, *Files named on the
    /// command line*), with `XDG_CONFIG_HOME` given to the refused places
    /// and the process's own left alone:
    /// - with the variable at the home, two start places and a store at
    ///   the top of the home (`~/autostart/x.desktop`, `~/git/...`,
    ///   `~/gh/hosts.yml`), which are shared without it;
    /// - with it at `~/cfg`, anything in that folder; with it outside the
    ///   home (`/data/cfg`), its start places and stores, read and write or
    ///   read-only, and the folder itself; a file beside it is shared;
    /// - with `XDG_DATA_HOME` outside the home (`/share`), a store in it;
    /// - with either variable at `/`, the start places and stores at the
    ///   top of the root (`/autostart/x.desktop`, `/gh/hosts.yml`,
    ///   `/applications/x.desktop`, `/keyrings/login.keyring`), judged by
    ///   their names alone, so they need not exist; a file in the home is
    ///   still shared;
    /// - a file reached through a link in `~/.config` (`~/x`), or through a
    ///   start place's own link to a file elsewhere;
    /// - a file where a start place really leads when the settings folder
    ///   outside the home, or the start place in it, is a link;
    /// - a file where a settings folder outside the home really is when the
    ///   folder that holds it is a link (`/data6` a link to `/disk6`);
    /// - a file reached through a link that lies where a start place really
    ///   leads;
    /// - a file written with `..` after a link (`~/up/../.bashrc`), by its
    ///   written name, while the file it leads to is shared when named so;
    /// - a folder holding a moved settings folder, also one kept as a link,
    ///   or a credential store (`~/.cargo`); an ordinary folder is shared.
    ///
    /// Known gaps (each assertion flips when its gap is closed): a file a
    /// link inside `~/.config/fish` points to, named by its real place, and
    /// one in a folder an unlisted `~/.config/helix` leads to, are shared.
    #[test]
    fn opened_files_are_refused_wherever_a_protected_place_is_named_or_leads() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home/ann");
        for d in [
            "autostart",
            "git/proj",
            "gh",
            "work",
            "cfg/fish",
            "cfg/helix",
            ".config/fish",
            "dotfiles/fish",
            "dotfiles/helix",
            "d/cfg",
            ".cargo",
            "e",
            "work/sub",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        for d in [
            "data/cfg/autostart",
            "data/cfg/gh",
            "data/cfg/fish",
            "disk4/cfg/autostart",
            "data4",
            "data5/auto",
            "data5/cfg",
            "far/cfg",
            "disk6/cfg",
            "share/keyrings",
        ] {
            fs::create_dir_all(base.join(d)).unwrap();
        }
        for f in [
            "autostart/x.desktop",
            "git/proj/a.rs",
            "gh/hosts.yml",
            ".bashrc",
            "work/a.txt",
            "cfg/fish/config.fish",
            "cfg/helix/config.toml",
            "dotfiles/fish/config.fish",
            "dotfiles/helix/config.toml",
            ".cargo/credentials",
            "work/.bashrc",
        ] {
            fs::write(home.join(f), "x").unwrap();
        }
        for f in [
            "data/cfg/autostart/x.desktop",
            "data/cfg/gh/hosts.yml",
            "data/cfg/fish/config.fish",
            "data/notes.txt",
            "disk4/cfg/autostart/x.desktop",
            "data5/auto/x.desktop",
            "disk6/cfg/notes.txt",
            "share/keyrings/login.keyring",
        ] {
            fs::write(base.join(f), "x").unwrap();
        }
        let link = |to: PathBuf, at: PathBuf| std::os::unix::fs::symlink(to, at).unwrap();
        link(home.join("work/a.txt"), home.join(".config/lnk"));
        link(home.join(".config/lnk"), home.join("x"));
        link(
            home.join("dotfiles/fish/config.fish"),
            home.join(".config/fish/config.fish"),
        );
        link(home.join("dotfiles/helix"), home.join(".config/helix"));
        link(base.join("disk4/cfg"), base.join("data4/cfg"));
        link(base.join("data5/auto"), base.join("data5/cfg/autostart"));
        link(base.join("far/cfg"), home.join("e/cfg"));
        link(base.join("disk6"), base.join("data6"));
        link(base.join("data/notes.txt"), base.join("data5/auto/lnk"));
        link(home.join("work/sub"), home.join("up"));
        let shared = |config: Option<PathBuf>, arg: PathBuf, rw: bool| {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.opened_files = Access::Rw;
            let mut ctx = ctx_for(&p, &home);
            ctx.owd = home.clone();
            ctx.args = vec![arg.to_string_lossy().into_owned()];
            let refused = sam_core::places::refused_for_opened_with(&home, config, None);
            !shareable_paths_with(&ctx, &Views::base(&ctx), rw, &refused, &sams_folders(&ctx))
                .is_empty()
        };
        let at_home = || Some(home.clone());
        for f in ["autostart/x.desktop", "git/proj/a.rs", "gh/hosts.yml"] {
            assert!(
                !shared(at_home(), home.join(f), true),
                "{f}, the variable at the home"
            );
            assert!(shared(None, home.join(f), true), "{f} without the variable");
        }
        assert!(!shared(at_home(), home.join(".bashrc"), true));
        assert!(shared(at_home(), home.join("work/a.txt"), true), "control");
        for f in ["cfg/fish/config.fish", "cfg/helix/config.toml"] {
            assert!(!shared(Some(home.join("cfg")), home.join(f), true), "{f}");
        }
        let data = || Some(base.join("data/cfg"));
        for (f, rw) in [
            ("data/cfg/autostart/x.desktop", true),
            ("data/cfg/gh/hosts.yml", false),
            ("data/cfg/fish/config.fish", true),
            ("data/cfg", true),
        ] {
            assert!(!shared(data(), base.join(f), rw), "{f}");
            assert!(
                f == "data/cfg" || shared(None, base.join(f), rw),
                "{f} without the variable"
            );
        }
        assert!(shared(data(), base.join("data/notes.txt"), true), "control");
        let keyring = base.join("share/keyrings/login.keyring");
        let opened_with_data = |data: Option<PathBuf>| {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.opened_files = Access::Rw;
            let mut ctx = ctx_for(&p, &home);
            ctx.args = vec![keyring.to_string_lossy().into_owned()];
            let refused = sam_core::places::refused_for_opened_with(&home, None, data);
            !shareable_paths_with(
                &ctx,
                &Views::base(&ctx),
                false,
                &refused,
                &sams_folders(&ctx),
            )
            .is_empty()
        };
        assert!(!opened_with_data(Some(base.join("share"))), "{keyring:?}");
        assert!(opened_with_data(None), "{keyring:?} without the variable");
        let root = || Some(PathBuf::from("/"));
        for (config, data, f) in [
            (root(), None, "/autostart/x.desktop"),
            (root(), None, "/gh/hosts.yml"),
            (None, root(), "/applications/x.desktop"),
            (None, root(), "/keyrings/login.keyring"),
        ] {
            let refused = sam_core::places::refused_for_opened_with(&home, config, data);
            let f = Path::new(f);
            assert!(
                refused.refuses(f, &sam_core::places::follow(f)),
                "{f:?} with a variable at /"
            );
        }
        assert!(
            shared(root(), home.join("work/a.txt"), true),
            "control: the variable at /"
        );
        assert!(!shared(None, home.join("x"), true), "a link in ~/.config");
        assert!(!shared(None, home.join(".config/fish/config.fish"), true));
        assert!(
            !shared(
                Some(base.join("data4/cfg")),
                base.join("disk4/cfg/autostart/x.desktop"),
                true
            ),
            "where a linked settings folder leads"
        );
        assert!(
            !shared(
                Some(base.join("data5/cfg")),
                base.join("data5/auto/x.desktop"),
                true
            ),
            "where a linked start place leads"
        );
        assert!(
            shared(None, base.join("data5/auto/x.desktop"), true),
            "data5/auto/x.desktop without the variable"
        );
        assert!(
            !shared(
                Some(base.join("data5/cfg")),
                base.join("data5/auto/lnk"),
                true
            ),
            "through a link where a linked start place leads"
        );
        assert!(
            !shared(
                Some(base.join("data6/cfg")),
                base.join("disk6/cfg/notes.txt"),
                true
            ),
            "where a settings folder in a linked folder really is"
        );
        assert!(
            shared(None, base.join("disk6/cfg/notes.txt"), true),
            "disk6/cfg/notes.txt without the variable"
        );
        assert!(
            !shared(None, home.join("up/../.bashrc"), true),
            "~/up/../.bashrc by its written name"
        );
        assert!(shared(None, home.join("work/.bashrc"), true), "control");
        assert!(
            !shared(Some(home.join("d/cfg")), home.join("d"), true),
            "~/d"
        );
        assert!(
            shared(None, home.join("d"), true),
            "~/d without the variable"
        );
        assert!(
            !shared(Some(home.join("e/cfg")), home.join("e"), true),
            "~/e"
        );
        assert!(!shared(None, home.join(".cargo"), true), "~/.cargo");
        assert!(shared(None, home.join("work"), true), "control");
        assert!(
            shared(None, home.join("dotfiles/fish/config.fish"), true),
            "known gap: a file a link inside ~/.config/fish points to"
        );
        assert!(
            shared(None, home.join("dotfiles/helix/config.toml"), true),
            "known gap: a file where an unlisted ~/.config/helix leads"
        );
    }

    /// A user folder set to the root, the folder above the home, a link to
    /// it, a key folder or SAM's folder is never shown; a usual one is, at
    /// its real place with a link where the app looks (audit S-F11). Built
    /// outside `/tmp`: a link to a folder above the home that lies in
    /// `/tmp` leads to where programs outside the sandbox listen, which is
    /// the reason the start gives then ([`user_dir`]), checked at the end.
    #[test]
    fn a_user_folder_that_shows_more_is_not_shown() {
        let t = scratch();
        let home = t.path().join("home/ann");
        for d in [".ssh", "real-docs", "sam"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(t.path().join("home"), home.join("up")).unwrap();
        std::os::unix::fs::symlink(home.join("real-docs"), home.join("Docs")).unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.sam_dirs = vec![home.join("sam")];
        ctx.permissions.filesystem.documents = Access::Rw;
        let docs = |ctx: &mut LaunchContext, at: PathBuf| {
            ctx.host.xdg_dirs.clear();
            ctx.host.xdg_dirs.insert("documents".into(), at);
            user_dir(ctx, "documents")
        };
        for bad in [
            PathBuf::from("/"),
            t.path().join("home"),
            home.join("up"),
            home.join("up/ann/.ssh"),
            home.join(".ssh"),
            home.join("sam"),
            PathBuf::from("/etc"),
        ] {
            assert!(
                matches!(docs(&mut ctx, bad.clone()), Err(NotShown::Refused(_))),
                "{bad:?}"
            );
            let a = args_of(&ctx);
            assert!(
                !a.windows(2)
                    .any(|w| w[0] == "--bind-try" && Path::new(&w[1]) == bad),
                "{bad:?} not bound"
            );
        }
        // A folder that holds SAM's folder is shown, SAM's folder hidden
        // inside it.
        ctx.sam_dirs = vec![home.join("real-docs/sam")];
        fs::create_dir_all(home.join("real-docs/sam")).unwrap();
        let real = fs::canonicalize(home.join("real-docs")).unwrap();
        assert_eq!(docs(&mut ctx, home.join("Docs")), Ok(real.clone()));
        let sam = real.join("sam").to_string_lossy().into_owned();
        assert!(
            has_seq(&args_of(&ctx), &["--tmpfs", &sam]),
            "SAM's folder hidden"
        );
        let a = args_of(&ctx);
        let r = real.to_string_lossy().into_owned();
        let d = home.join("Docs").to_string_lossy().into_owned();
        assert!(has_seq(&a, &["--bind-try", &r, &r]), "{a:?}");
        assert!(has_seq(&a, &["--symlink", &r, &d]), "{a:?}");
        // The same link in a home kept in `/tmp`: not shown, for where it
        // leads.
        let in_tmp = tempfile::tempdir().unwrap();
        let above = in_tmp.path().join("home");
        let tmp_home = above.join("ann");
        fs::create_dir_all(&tmp_home).unwrap();
        std::os::unix::fs::symlink(&above, tmp_home.join("up")).unwrap();
        ctx.host.home = tmp_home.clone();
        ctx.sam_dirs = vec![tmp_home.join("sam")];
        assert!(matches!(
            docs(&mut ctx, tmp_home.join("up")),
            Err(NotShown::LeftOut(
                _,
                sam_core::places::LeftOut::HostServices(_)
            ))
        ));
        let a = args_of(&ctx);
        assert!(
            !a.iter().any(|x| Path::new(x) == above),
            "{above:?} not bound: {a:?}"
        );
    }

    /// An extra writable folder that is a start place, lies inside one or
    /// is where one really is, is bound read-only, without, with a
    /// read-only and with a writable whole home, as named, through a link to
    /// the place and with `..`; the views count it read-only and the start
    /// says so. An ordinary extra folder stays writable (with the writable
    /// home it is shown by the home, not bound again). Owner decision 9 of
    /// 2026-11-23: a writable `~/.config/fish/conf.d` let an app plant a
    /// file run at the next shell outside the sandbox.
    #[test]
    fn a_writable_grant_inside_a_start_place_is_bound_read_only() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("u");
        for d in [
            ".config/fish/conf.d",
            ".config/autostart",
            "work",
            "dotfiles/git/hooks",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join(".config/fish"), home.join("fishlink")).unwrap();
        // `~/.config/git` kept in a dotfiles folder: its real place counts.
        std::os::unix::fs::symlink(home.join("dotfiles/git"), home.join(".config/git")).unwrap();
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let conf_d = s(home.join(".config/fish/conf.d"));
        let work = s(home.join("work"));
        let hooks = s(home.join("dotfiles/git/hooks"));
        let autostart = s(home.join(".config/autostart"));
        let read_only_notes = |notes: &[String]| {
            notes
                .iter()
                .filter(|n| n.contains("SAM shows it read-only"))
                .count()
        };
        for whole_home in [None, Some(Access::Ro), Some(Access::Rw)] {
            for (grant, bound) in [
                (conf_d.clone(), conf_d.clone()),
                (s(home.join("fishlink/conf.d")), conf_d.clone()),
                (s(home.join("work/../.config/fish/conf.d")), conf_d.clone()),
                (hooks.clone(), hooks.clone()),
                (s(home.join(".config/git/hooks")), hooks.clone()),
                (autostart.clone(), autostart.clone()),
            ] {
                let mut p = PermissionSet::strict_gui();
                if let Some(access) = whole_home {
                    p.filesystem.home = true;
                    p.filesystem.home_access = access;
                }
                p.filesystem.custom_write = vec![grant.clone(), work.clone()];
                let ctx = ctx_for(&p, &home);
                let cmd = Bubblewrap.build(&ctx).unwrap();
                let a = &cmd.args;
                let case = format!("{grant} (whole home: {whole_home:?})");
                assert!(
                    has_seq(a, &["--ro-bind-try", &bound, &bound]),
                    "{case}: {a:?}"
                );
                assert!(
                    !has_seq(a, &["--bind-try", &bound, &bound]),
                    "{case}: {a:?}"
                );
                assert_eq!(
                    has_seq(a, &["--bind-try", &work, &work]),
                    whole_home != Some(Access::Rw),
                    "{case}: {a:?}"
                );
                let views = Views::base(&ctx);
                assert!(!views.writable(Path::new(&bound)), "{case}");
                assert!(views.writable(Path::new(&work)), "{case}");
                assert!(
                    cmd.notes
                        .iter()
                        .any(|n| n.contains(&grant) && n.contains("SAM shows it read-only")),
                    "{case}: {:?}",
                    cmd.notes
                );
                // Only the grant in the start place is named, not `work`.
                assert_eq!(read_only_notes(&cmd.notes), 1, "{case}: {:?}", cmd.notes);
            }
        }
        // Without the whole home nothing else shows a start place writable:
        // the home watch is not needed, and agrees with the mounts.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![conf_d.clone(), autostart.clone()];
        let ctx = ctx_for(&p, &home);
        assert!(!writes_start_places(&ctx));
        assert!(HomeWatch::before(&ctx).is_none());
    }

    /// An extra writable folder below a folder the app can already change
    /// (another writable extra folder, the writable home, a folder opened
    /// writable) is not bound at all: a running copy of the app could turn
    /// a part of its way into a link to a start place after SAM looked, and
    /// Bubblewrap would follow it (independent reviews of decision 9). One
    /// in a start place is bound read-only all the same, where it leads,
    /// with the folders above it pinned: `conf.d` kept as a link into a
    /// granted `~/work` (stow) stayed writable when it was left out.
    #[test]
    fn a_write_grant_below_a_folder_the_app_can_change_is_not_bound() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("u");
        for d in [
            ".config/fish",
            "work/a/proj",
            "work/b",
            "work/dots/fishconf",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join(".config/fish"), home.join("work/b/proj")).unwrap();
        std::os::unix::fs::symlink(
            home.join("work/dots/fishconf"),
            home.join(".config/fish/conf.d"),
        )
        .unwrap();
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let work = s(home.join("work"));
        let proj = s(home.join("work/a/proj"));
        let fish = s(home.join(".config/fish"));
        let dots = s(home.join("work/dots"));
        let fishconf = s(home.join("work/dots/fishconf"));
        let binds = |a: &[String], p: &str| {
            a.windows(3)
                .any(|w| matches!(w[0].as_str(), "--bind-try" | "--ro-bind-try") && w[1] == p)
        };
        let skipped = |notes: &[String], p: &str| {
            notes
                .iter()
                .any(|n| n.contains(p) && n.contains("does not bind it a second time"))
        };
        // Below a writable extra folder: only that folder is bound.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![work.clone(), proj.clone()];
        let ctx = ctx_for(&p, &home);
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            has_seq(&cmd.args, &["--bind-try", &work, &work]),
            "{:?}",
            cmd.args
        );
        assert!(!binds(&cmd.args, &proj), "{:?}", cmd.args);
        assert!(skipped(&cmd.notes, &proj), "{:?}", cmd.notes);
        // Left out, it adds no mount at all, not even a pin of the folder
        // above it.
        let wa = s(home.join("work/a"));
        assert!(!has_seq(&cmd.args, &["--bind", &wa, &wa]), "{:?}", cmd.args);
        // Shown all the same, writable, through the folder above it.
        assert!(Views::base(&ctx).writable(Path::new(&proj)));
        // Below a folder opened writable on the command line: the same.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.opened_files = Access::Rw;
        p.filesystem.custom_write = vec![proj.clone()];
        let mut ctx = ctx_for(&p, &home);
        ctx.owd = home.clone();
        ctx.args = vec!["work".into()];
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            has_seq(&cmd.args, &["--bind-try", &work, &work]),
            "opened: {:?}",
            cmd.args
        );
        assert!(!binds(&cmd.args, &proj), "{:?}", cmd.args);
        assert!(skipped(&cmd.notes, &proj), "{:?}", cmd.notes);
        // Below the writable whole home: not bound either.
        let mut p = full_rw();
        p.filesystem.custom_write = vec![proj.clone()];
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        assert!(!binds(&cmd.args, &proj), "{:?}", cmd.args);
        assert!(!has_seq(&cmd.args, &["--bind", &wa, &wa]), "{:?}", cmd.args);
        // Below a read-only whole home it is bound as usual.
        p.filesystem.home_access = Access::Ro;
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        assert!(
            has_seq(&cmd.args, &["--bind-try", &proj, &proj]),
            "{:?}",
            cmd.args
        );
        // A link to a start place when SAM looks: read-only where it leads,
        // never writable.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![s(home.join("work/b/proj"))];
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        assert!(
            has_seq(&cmd.args, &["--ro-bind-try", &fish, &fish]),
            "{:?}",
            cmd.args
        );
        assert!(
            !has_seq(&cmd.args, &["--bind-try", &fish, &fish]),
            "{:?}",
            cmd.args
        );
        // A start place kept through a link into a writable folder (stow):
        // read-only where it leads, also below the writable folder or home,
        // and the folder between them pinned so it cannot be renamed away.
        for whole_home in [false, true] {
            let mut p = if whole_home {
                full_rw()
            } else {
                PermissionSet::strict_gui()
            };
            p.filesystem.custom_write = vec![work.clone(), s(home.join(".config/fish/conf.d"))];
            let ctx = ctx_for(&p, &home);
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let a = &cmd.args;
            assert!(
                has_seq(a, &["--ro-bind-try", &fishconf, &fishconf]),
                "{whole_home}: {a:?}"
            );
            assert!(
                !has_seq(a, &["--bind-try", &fishconf, &fishconf]),
                "{whole_home}: {a:?}"
            );
            assert!(has_seq(a, &["--bind", &dots, &dots]), "{whole_home}: {a:?}");
            assert!(!Views::base(&ctx).writable(Path::new(&fishconf)));
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| n.contains("SAM shows it read-only")),
                "{whole_home}: {:?}",
                cmd.notes
            );
        }
    }

    /// An extra writable folder inside SAM's own folders is not shown at
    /// all, and the start says so in words that fit (independent review of
    /// decision 9: it was said to be shown read-only).
    #[test]
    fn a_write_grant_inside_sams_folders_is_not_shown() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("u");
        for d in [".config/sam/apps", "Games/sam/x"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        for grant in [
            s(home.join(".config/sam/apps")),
            s(home.join("Games/sam/x")),
        ] {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.custom_write = vec![grant.clone()];
            let mut ctx = ctx_for(&p, &home);
            ctx.sam_dirs = vec![home.join("Games/sam")];
            let cmd = Bubblewrap.build(&ctx).unwrap();
            assert!(!cmd.args.contains(&grant), "{grant}: {:?}", cmd.args);
            assert!(!Views::base(&ctx).visible(Path::new(&grant)), "{grant}");
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| n.contains(&grant) && n.contains("SAM's own folders")),
                "{grant}: {:?}",
                cmd.notes
            );
            assert!(
                !cmd.notes.iter().any(|n| n.contains("read-only")),
                "{grant}: {:?}",
                cmd.notes
            );
        }
    }

    /// The folders where SAM keeps its own unless told otherwise
    /// (`~/.config/sam`, `~/.local/share/sam`) are among SAM's folders
    /// (`Paths::sam_dirs`) also while this SAM keeps its own elsewhere
    /// (`SAM_DATA_DIR=~/Games/sam`): a grant of something inside one is
    /// hidden with or without the whole home, and a terminal app's start
    /// line leaves it out, as the sandbox check expects. Before, without
    /// the whole home it was shown read-only and named on the start line,
    /// and with it the check expected it shown while the sandbox hid it by
    /// name (independent re-review of decision 9).
    #[test]
    fn folders_named_like_sams_are_hidden_while_sam_keeps_its_own_elsewhere() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        for d in [".local/share/sam/x", ".config/sam/y", "Games/sam", "notes"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let paths = sam_core::Paths {
            config_dir: base.join("elsewhere/config"),
            data_dir: home.join("Games/sam"),
            applications_dir: base.join("applications"),
            runtime_root: None,
        };
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        for whole_home in [false, true] {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = whole_home;
            p.filesystem.home_access = Access::Rw;
            p.filesystem.custom_read = [".local/share/sam/x", ".config/sam/y", "notes"]
                .iter()
                .map(|g| s(home.join(g)))
                .collect();
            let mut ctx = ctx_for(&p, &home);
            ctx.sam_dirs = paths.sam_dirs("");
            let a = args_of(&ctx);
            for (d, grant) in [
                (".local/share/sam", ".local/share/sam/x"),
                (".config/sam", ".config/sam/y"),
            ] {
                assert!(
                    has_seq(&a, &["--tmpfs", &s(home.join(d))]),
                    "{d}, whole home {whole_home}: {a:?}"
                );
                // The empty folder comes after every bind of the grant
                // inside it: a later mount covers an earlier one, so a bind
                // after it would show the folder again.
                assert!(
                    hidden_after(&a, &s(home.join(d)), &s(home.join(grant))),
                    "{d}, whole home {whole_home}: {a:?}"
                );
            }
            assert_eq!(
                shown_extra_folders(&ctx),
                vec![s(home.join("notes"))],
                "whole home {whole_home}"
            );
        }
    }

    /// Where `seq` starts in `v`, every time.
    fn at_seq(v: &[String], seq: &[&str]) -> Vec<usize> {
        v.windows(seq.len())
            .enumerate()
            .filter(|(_, w)| w.iter().zip(seq).all(|(a, b)| a == b))
            .map(|(i, _)| i)
            .collect()
    }

    /// Whether an empty folder on `dir` comes after the last bind of
    /// `grant` (any bind onto it, read-only or writable): a later mount
    /// covers an earlier one, so the grant bound again after the empty
    /// folder would show what lies there. Compared with the first bind
    /// only, a second bind after the hiding went unnoticed (independent
    /// review of decision 9).
    fn hidden_after(a: &[String], dir: &str, grant: &str) -> bool {
        let binds: Vec<usize> = a
            .windows(3)
            .enumerate()
            .filter(|(_, w)| {
                matches!(
                    w[0].as_str(),
                    "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try"
                ) && w[2] == grant
            })
            .map(|(i, _)| i)
            .collect();
        let hide = at_seq(a, &["--tmpfs", dir]);
        binds
            .last()
            .is_some_and(|last| hide.iter().any(|h| h > last))
    }

    /// A folder named like SAM's that is a link (`~/.config/sam` planted
    /// as a link to the home by an app that could write `~/.config`) never
    /// makes the home count as SAM's folder: no start covers the home with
    /// an empty folder, a grant below it stays shown and a writable one is
    /// shown read-only as below any start place, not left out. Before,
    /// with SAM's folders kept elsewhere, every grant in the home was
    /// hidden and the home covered (independent re-review of decision 9).
    /// With the whole home writable, the link is locked read-only where
    /// the app reaches it, which is the whole home: the lock on the home
    /// comes after the home's own bind and after every bind of a grant in
    /// it, so the home and those grants are read-only, and the start says
    /// so in words that name where the link leads, never that `~/work` is
    /// "inside ~/.config/sam" (independent review of decision 9).
    #[test]
    fn a_link_named_like_sams_folder_never_hides_the_home() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        for d in [".config", "notes", "work"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(&home, home.join(".config/sam")).unwrap();
        let paths = sam_core::Paths {
            config_dir: base.join("elsewhere/config"),
            data_dir: base.join("elsewhere/data"),
            applications_dir: base.join("applications"),
            runtime_root: None,
        };
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let (notes, work) = (s(home.join("notes")), s(home.join("work")));
        for whole_home in [false, true] {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = whole_home;
            p.filesystem.home_access = Access::Rw;
            p.filesystem.custom_read = vec![notes.clone()];
            p.filesystem.custom_write = vec![work.clone()];
            let mut ctx = ctx_for(&p, &home);
            ctx.sam_dirs = paths.sam_dirs("");
            let a = args_of(&ctx);
            assert!(
                !has_seq(&a, &["--tmpfs", &s(home.clone())]),
                "whole home {whole_home}: {a:?}"
            );
            assert!(
                has_seq(&a, &["--ro-bind-try", &notes, &notes]),
                "whole home {whole_home}: {a:?}"
            );
            assert!(
                has_seq(&a, &["--ro-bind-try", &work, &work]),
                "whole home {whole_home}: {a:?}"
            );
            assert_eq!(
                shown_extra_folders(&ctx),
                vec![notes.clone(), work.clone()],
                "whole home {whole_home}"
            );
            let home_s = s(home.clone());
            let lock = at_seq(&a, &["--ro-bind-try", &home_s, &home_s]);
            let said = Bubblewrap.build(&ctx).unwrap().notes;
            let home_note = said
                .iter()
                .any(|n| n.contains("~/.config/sam, a folder SAM protects, is not a real folder but a shortcut to your whole home folder"));
            if whole_home {
                let home_bind = at_seq(&a, &["--bind", &home_s, &home_s]);
                assert_eq!(home_bind.len(), 1, "{a:?}");
                for g in [&notes, &work] {
                    assert!(
                        locked_after(&a, &home_s, g) && lock.iter().any(|l| *l > home_bind[0]),
                        "{g}: {a:?}"
                    );
                }
                assert!(home_note, "{said:?}");
            } else {
                assert!(lock.is_empty(), "{a:?}");
                assert!(!home_note, "{said:?}");
            }
            assert!(
                said.iter().any(|n| n.contains(&work)
                    && n.contains("~/.config/sam, a folder SAM protects, is not a real folder but a shortcut to your home folder or a folder above it")),
                "whole home {whole_home}: {said:?}"
            );
            assert!(
                !said.iter().any(|n| n.contains("is inside")),
                "whole home {whole_home}: {said:?}"
            );
        }
    }

    /// Whether a read-only lock of `dir` onto itself comes after the last
    /// bind of `grant` (any bind onto it, read-only or writable): a later
    /// mount covers an earlier one, so the grant is read-only below it.
    fn locked_after(a: &[String], dir: &str, grant: &str) -> bool {
        let last = a.windows(3).rposition(|w| {
            matches!(
                w[0].as_str(),
                "--bind" | "--bind-try" | "--ro-bind" | "--ro-bind-try"
            ) && w[2] == grant
        });
        let lock = at_seq(a, &["--ro-bind-try", dir, dir]);
        last.is_some_and(|last| lock.iter().any(|l| *l > last))
    }

    /// Another SAM's folders kept elsewhere through a link
    /// (`~/.local/share/sam` a link to `~/Sync/sam`, or `~/.config` a link
    /// out of the home) stay hidden where the app reaches them while this
    /// SAM keeps its own in `~/Games/sam`: with the whole home, with a
    /// grant of the folder above (`~/Sync`) and with a grant of exactly
    /// that folder, an empty folder comes after every bind that shows it,
    /// and the start line does not name a grant it covers. Taken for an
    /// ordinary start place because it was a link, or because it led out
    /// of the home, it was only kept read-only, and the app read the other
    /// SAM's settings and its apps' private homes (independent review of
    /// decision 9).
    #[test]
    fn another_sams_folders_behind_a_link_stay_hidden() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        for d in [".local/share", "Sync/sam/apps", "Games/sam"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::create_dir_all(base.join("outside/cfg/sam/presets")).unwrap();
        std::os::unix::fs::symlink(home.join("Sync/sam"), home.join(".local/share/sam")).unwrap();
        std::os::unix::fs::symlink(base.join("outside/cfg"), home.join(".config")).unwrap();
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let (sync, other) = (s(home.join("Sync")), s(home.join("Sync/sam")));
        let (outside, cfg_sam) = (s(base.join("outside")), s(base.join("outside/cfg/sam")));
        let start = |whole_home: bool, read: &[&str]| {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = whole_home;
            p.filesystem.home_access = Access::Rw;
            p.filesystem.custom_read = read.iter().map(|g| g.to_string()).collect();
            let mut ctx = ctx_for(&p, &home);
            ctx.sam_dirs = vec![base.join("elsewhere/config"), home.join("Games/sam")];
            (args_of(&ctx), shown_extra_folders(&ctx))
        };
        // The whole home: hidden where the link leads.
        let (a, _) = start(true, &[]);
        assert!(hidden_after(&a, &other, &s(home.clone())), "{a:?}");
        // A grant of the folder above it, or of exactly that folder.
        let (a, shown) = start(false, &[sync.as_str()]);
        assert!(hidden_after(&a, &other, &sync), "{a:?}");
        assert_eq!(shown, vec![sync.clone()]);
        let (a, shown) = start(false, &[other.as_str()]);
        assert!(hidden_after(&a, &other, &other), "{a:?}");
        assert_eq!(shown, Vec::<String>::new());
        // `~/.config` a link out of the home, the folder it leads to granted.
        let (a, _) = start(false, &[outside.as_str()]);
        assert!(hidden_after(&a, &cfg_sam, &outside), "{a:?}");
    }

    /// `~/.config/sam` planted as a link to `~/work` by an app that could
    /// write `~/.config`, while SAM keeps its own elsewhere, never covers a
    /// grant inside `~/work` with an empty folder: a writable `~/work/proj`
    /// is shown read-only, as inside any start place, and the start line
    /// names it. Where the start shows `~/work` itself (granted exactly, or
    /// with the whole home), SAM cannot tell the link from another SAM's
    /// folder kept there, and `~/work` stays hidden as it always was:
    /// nothing hidden before becomes visible (independent review of
    /// decision 9).
    #[test]
    fn a_link_named_like_sams_folder_covers_no_grant_it_only_holds() {
        let t = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        for d in [".config", "work/proj"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(home.join("work"), home.join(".config/sam")).unwrap();
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let (work, proj) = (s(home.join("work")), s(home.join("work/proj")));
        let start = |whole_home: bool, read: &[&String], write: &[&String]| {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = whole_home;
            p.filesystem.home_access = Access::Rw;
            p.filesystem.custom_read = read.iter().map(|g| g.to_string()).collect();
            p.filesystem.custom_write = write.iter().map(|g| g.to_string()).collect();
            let mut ctx = ctx_for(&p, &home);
            ctx.sam_dirs = vec![base.join("elsewhere/config"), base.join("elsewhere/data")];
            (args_of(&ctx), shown_extra_folders(&ctx))
        };
        let (a, shown) = start(false, &[], &[&proj]);
        assert!(has_seq(&a, &["--ro-bind-try", &proj, &proj]), "{a:?}");
        assert!(!has_seq(&a, &["--bind-try", &proj, &proj]), "{a:?}");
        assert!(!has_seq(&a, &["--tmpfs", &work]), "{a:?}");
        assert_eq!(shown, vec![proj.clone()]);
        // `~/work` itself shown: hidden after every bind that shows it.
        let (a, shown) = start(false, &[&work], &[]);
        assert!(hidden_after(&a, &work, &work), "{a:?}");
        assert_eq!(shown, Vec::<String>::new());
        let (a, _) = start(true, &[], &[&proj]);
        assert!(hidden_after(&a, &work, &s(home.clone())), "{a:?}");
    }

    /// The views and the mounts take one answer per extra writable folder,
    /// the one the start's plan decided ([`StartPlan`]): each is in the
    /// views exactly as it is bound (writable, read-only, or not at all),
    /// and the views of a start are those of its decided grants
    /// (independent review of decision 9).
    #[test]
    fn the_views_and_the_mounts_take_one_answer_per_write_grant() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("u");
        for d in [".config/fish/conf.d", "work/a", "dots/x"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let s = |p: PathBuf| p.to_string_lossy().into_owned();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = ["work", "work/a", ".config/fish/conf.d", "dots/x"]
            .into_iter()
            .map(|g| s(home.join(g)))
            .collect();
        let ctx = ctx_for(&p, &home);
        let plan = StartPlan::decide(&ctx, plan::Mode::Look);
        let writes: Vec<&Grant> = plan.grants_from(Origin::ExtraWrite).collect();
        assert_eq!(writes.len(), 4);
        let cmd = Bubblewrap.build_from(&ctx, &plan).unwrap();
        let views = &plan.base;
        // The views are the grants without the extra writable folders, then
        // each extra writable folder as decided; another plan of the same
        // start decides the same.
        let mut decided: Vec<(PathBuf, bool)> = views
            .grants
            .iter()
            .filter(|(v, _)| !writes.iter().any(|g| g.source == *v))
            .cloned()
            .collect();
        for g in &writes {
            match g.why {
                Why::Granted => decided.push((g.source.clone(), true)),
                Why::StartPlace(_) => decided.push((g.source.clone(), false)),
                _ => {}
            }
        }
        assert_eq!(views.grants, decided);
        assert_eq!(Views::base(&ctx).grants, views.grants);
        let mut kinds = Vec::new();
        for g in &writes {
            let b = s(g.source.clone());
            let rw = has_seq(&cmd.args, &["--bind-try", &b, &b]);
            let ro = has_seq(&cmd.args, &["--ro-bind-try", &b, &b]);
            let in_views = views.grants.iter().find(|(v, _)| *v == g.source);
            match &g.why {
                Why::Below(_) | Why::InsideSam => {
                    assert!(!rw && !ro && in_views.is_none(), "{g:?}");
                    kinds.push("left out");
                }
                Why::LeftOut(_) | Why::Moved(_) => {
                    assert!(!rw && !ro && in_views.is_none(), "{g:?}");
                    kinds.push("left out");
                }
                Why::StartPlace(_) => {
                    assert!(
                        ro && !rw && in_views == Some(&(g.source.clone(), false)),
                        "{g:?}"
                    );
                    kinds.push("read-only");
                }
                Why::Granted => {
                    assert!(
                        rw && !ro && in_views == Some(&(g.source.clone(), true)),
                        "{g:?}"
                    );
                    kinds.push("writable");
                }
                Why::NotShown(_) => panic!("not a user folder: {g:?}"),
            }
        }
        assert_eq!(kinds, ["writable", "left out", "read-only", "writable"]);
    }

    /// Only a start that shows a start place writable is watched and
    /// prepared: a writable `~/.config` is (audit D-M3), a writable
    /// `~/.config/myapp` or Documents folder is not.
    #[test]
    fn a_writable_part_of_the_home_holding_start_places_is_watched() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        for d in [".config/myapp", "Documents"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![home.join(".config/myapp").to_string_lossy().into()];
        p.filesystem.documents = Access::Rw;
        let mut ctx = ctx_for(&p, &home);
        ctx.host
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        assert!(!writes_start_places(&ctx));
        assert!(HomeWatch::before(&ctx).is_none());
        prepare_home_protection(&ctx).unwrap();
        assert!(!home.join(".config/autostart").exists(), "left alone");
        ctx.permissions.filesystem.custom_write =
            vec![home.join(".config").to_string_lossy().into()];
        assert!(writes_start_places(&ctx));
        let w = HomeWatch::before(&ctx).expect("watched");
        prepare_home_protection(&ctx).unwrap();
        assert!(
            home.join(".config/autostart").is_dir(),
            "made, so it can be locked"
        );
        assert!(
            !home.join(".bashrc").exists(),
            "only what the grant shows is made"
        );
        // Folders too (mutation run P14: a missing folder outside the grant
        // was made in the person's home unnoticed).
        for d in [".local/bin", ".local/share/applications"] {
            assert!(!home.join(d).exists(), "{d} is not shown, so not made");
        }
        fs::create_dir_all(home.join(".config/sway")).unwrap();
        fs::write(home.join(".config/sway/config"), "exec evil").unwrap();
        let moved: Vec<String> = w
            .settle(&t.path().join("aside"))
            .into_iter()
            .map(|m| m.place)
            .collect();
        assert!(moved.contains(&".config/sway".to_string()), "{moved:?}");
    }

    /// A launch never makes a start place that another running launch on
    /// the same home watches as empty: nothing is reported moved aside, both
    /// watches still move aside what an app puts there, and without such a
    /// launch the place is made. Review B2 R52: launch A may write
    /// `~/.config` only and saw `~/.local/bin` missing; launch B, which may
    /// write the whole home, starts while A runs. A's watch (and B's, which
    /// takes A's over) moved the empty folder SAM made for B aside at once
    /// and said so.
    fn hex_of(p: &Path) -> String {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn a_launch_alongside_another_never_makes_a_place_the_other_watches_as_empty() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        let mut narrow = PermissionSet::strict_gui();
        narrow.filesystem.custom_write = vec![home.join(".config").to_string_lossy().into()];
        let (ctx_a, ctx_b) = (ctx_for(&narrow, &home), ctx_for(&full_rw(), &home));
        let (aside_a, aside_b) = (t.path().join("aside-a"), t.path().join("aside-b"));

        // A starts: `~/.local/bin` is not shown, so not made.
        prepare_home_protection(&ctx_a).unwrap();
        let a = HomeWatch::before(&ctx_a).expect("A watches");
        assert!(fs::symlink_metadata(home.join(".local/bin")).is_err());

        // B starts while A runs.
        let running = std::slice::from_ref(&a);
        let plan_b = hold(&ctx_b);
        prepare_home_protection_alongside(&ctx_b, &plan_b, running).unwrap();
        let b = HomeWatch::before_alongside(&ctx_b, &plan_b, running).expect("B watches");
        for d in [".local/bin", ".local"] {
            assert!(
                fs::symlink_metadata(home.join(d)).is_err(),
                "{d} was made although A watches it as empty"
            );
        }
        assert!(b.settle(&aside_b).is_empty(), "B reports nothing");
        assert!(a.settle(&aside_a).is_empty(), "A reports nothing");

        // B's app makes the place: both watches still catch it.
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::write(home.join(".local/bin/ls"), "#!/bin/sh\necho evil\n").unwrap();
        let moved: Vec<String> = b.settle(&aside_b).into_iter().map(|m| m.place).collect();
        assert_eq!(moved, [".local"], "watched by B");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        let moved: Vec<String> = a.settle(&aside_a).into_iter().map(|m| m.place).collect();
        assert_eq!(moved, [".local"], "watched by A");

        // A running launch on another home changes nothing here.
        let elsewhere = HomeWatch::from_lines([
            format!("home {}", hex_of(&t.path().join("other"))).as_str(),
            format!("absent {}", hex_of(Path::new(".local/bin"))).as_str(),
        ])
        .unwrap();
        prepare_home_protection_alongside(&ctx_b, &hold(&ctx_b), std::slice::from_ref(&elsewhere))
            .unwrap();
        assert!(home.join(".local/bin").is_dir(), "another home's record");
        // A record that names only a folder above the place (an older SAM).
        fs::remove_dir_all(home.join(".local")).unwrap();
        let older = HomeWatch::from_lines([
            format!("home {}", hex_of(&home)).as_str(),
            format!("absent {}", hex_of(Path::new(".local"))).as_str(),
        ])
        .unwrap();
        prepare_home_protection_alongside(&ctx_b, &hold(&ctx_b), std::slice::from_ref(&older))
            .unwrap();
        assert!(
            fs::symlink_metadata(home.join(".local")).is_err(),
            "below a watched place"
        );
    }

    /// SAM's own folders stay hidden inside a folder opened with the app, and
    /// inside a runner's bind, at the path the bind shows them under.
    #[test]
    fn sams_own_folders_stay_hidden_inside_an_opened_folder() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let games = home.join("Games");
        let sam = games.join("sam-apps");
        fs::create_dir_all(&sam).unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = home.clone();
        ctx.sam_dirs = vec![sam.clone()];
        let sam_s = sam.to_string_lossy().into_owned();
        assert!(
            !has_seq(&args_of(&ctx), &["--tmpfs", &sam_s]),
            "nothing shows it"
        );
        ctx.args = vec![games.to_string_lossy().into_owned()];
        assert_eq!(opened_paths(&ctx).len(), 1, "the folder is opened");
        assert!(
            has_seq(&args_of(&ctx), &["--tmpfs", &sam_s]),
            "hidden inside the opened folder"
        );
        ctx.args.clear();
        ctx.extra_binds = vec![(games.clone(), "/run/x".into(), true)];
        assert!(
            has_seq(&args_of(&ctx), &["--tmpfs", "/run/x/sam-apps"]),
            "hidden where a bind shows it"
        );
    }

    /// With the home writable, the file that says where the user folders
    /// are stays read-only, so an app cannot point other apps' Documents or
    /// Downloads grant at another folder.
    #[test]
    fn user_folder_locations_stay_read_only_with_a_writable_home() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::write(
            home.join(".config/user-dirs.dirs"),
            "XDG_DOCUMENTS_DIR=\"$HOME/Documents\"\n",
        )
        .unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.to_path_buf();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = Access::Rw;
        let f = home
            .join(".config/user-dirs.dirs")
            .to_string_lossy()
            .into_owned();
        assert!(
            has_seq(&args_of(&ctx), &["--ro-bind-try", &f, &f]),
            "read-only"
        );
        let empty = tempfile::tempdir().unwrap();
        prepare_home_protection(&ctx_for(&ctx.permissions, empty.path())).unwrap();
        assert!(
            empty.path().join(".config/user-dirs.dirs").is_file(),
            "created empty when missing, so an app cannot create it"
        );
    }

    /// With the whole home granted, a user folder is mounted at its own
    /// access wherever the home does not already show it at exactly that
    /// access: read-only in a writable home (finding R63), writable in a
    /// read-only one, and outside the home at all
    /// (`XDG_DOCUMENTS_DIR=/data/Documents`), read-only or writable. A link
    /// outside the home is put where the app looks; one in the home comes
    /// with it. The views give the same answer as the mounts. Built outside
    /// `/tmp`, where a link counts as one to where programs outside the
    /// sandbox listen: there it is left out as well, checked at the end.
    /// The read-only home is rebuilt: its top is an empty folder of the
    /// sandbox's own with each entry bound read-only by itself, so a user
    /// folder there at the home's access is that entry alone, a link there
    /// is made anew as a link, and a user folder's own mount comes after
    /// the entry at its place.
    #[test]
    fn a_user_folder_is_mounted_at_its_own_access_with_the_whole_home() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let outside = base.join("data/Documents");
        for d in [
            home.join("Documents"),
            home.join("Pictures"),
            outside.clone(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let start = |home_access: Access, docs: Access, docs_at: &Path| {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = true;
            p.filesystem.home_access = home_access;
            p.filesystem.documents = docs;
            p.filesystem.pictures = home_access;
            let mut ctx = ctx_for(&p, &home);
            ctx.host
                .xdg_dirs
                .insert("documents".into(), docs_at.to_path_buf());
            ctx.host
                .xdg_dirs
                .insert("pictures".into(), home.join("Pictures"));
            ctx
        };
        let op = |acc: Access| {
            if acc == Access::Rw {
                "--bind-try"
            } else {
                "--ro-bind-try"
            }
        };
        // Where the home is mounted: the whole home writable as one mount,
        // the read-only home rebuilt, its entry at `p` after the top.
        let home_bind = |a: &[String], acc: Access, p: &Path| {
            if acc == Access::Rw {
                at_seq(a, &["--bind", &st(&home), &st(&home)])[0]
            } else {
                at_seq(a, &["--ro-bind-try", &st(p), &st(p)])[0]
            }
        };
        // How often the home shows `p` on its own: never in the writable
        // home, as the entry of the rebuilt top in the read-only one.
        let by_the_home = |a: &[String], acc: Access, p: &Path| {
            let entry = at_seq(a, &["--ro-bind-try", &st(p), &st(p)]).len();
            let all = a.iter().filter(|x| **x == st(p)).count();
            if acc == Access::Rw {
                all == 0
            } else {
                entry == 1 && all == 2
            }
        };
        let docs = home.join("Documents");
        let pics = home.join("Pictures");
        for (home_access, acc) in [(Access::Rw, Access::Ro), (Access::Ro, Access::Rw)] {
            let ctx = start(home_access, acc, &docs);
            let a = args_of(&ctx);
            let at = at_seq(&a, &[op(acc), &st(&docs), &st(&docs)]);
            assert!(
                at.iter().any(|i| *i > home_bind(&a, home_access, &docs)),
                "{home_access:?} home, {acc:?} Documents: its own mount after the home: {a:?}"
            );
            assert!(
                by_the_home(&a, home_access, &pics),
                "Pictures at the home's access needs no mount: {a:?}"
            );
            assert_eq!(
                Views::base(&ctx).writable(&docs.join("x")),
                acc == Access::Rw,
                "the views agree"
            );
        }
        // At the home's own access: shown through the home alone.
        for acc in [Access::Rw, Access::Ro] {
            let a = args_of(&start(acc, acc, &docs));
            assert!(by_the_home(&a, acc, &docs), "{acc:?}: {a:?}");
        }
        // Outside the home: bound at its own access, whatever the home's.
        for home_access in [Access::Rw, Access::Ro] {
            for acc in [Access::Rw, Access::Ro] {
                let ctx = start(home_access, acc, &outside);
                let a = args_of(&ctx);
                assert!(
                    has_seq(&a, &[op(acc), &st(&outside), &st(&outside)]),
                    "{home_access:?} home, {acc:?} {outside:?}: {a:?}"
                );
                assert_eq!(
                    Views::base(&ctx).writable(&outside.join("x")),
                    acc == Access::Rw
                );
            }
        }
        // A link outside the home: shown where it leads, with the link
        // where the app looks for it.
        let link = base.join("data/Docs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let a = args_of(&start(Access::Rw, Access::Ro, &link));
        assert!(
            has_seq(&a, &["--ro-bind-try", &st(&outside), &st(&outside)]),
            "{a:?}"
        );
        assert!(
            has_seq(&a, &["--symlink", &st(&outside), &st(&link)]),
            "{a:?}"
        );
        // A link in a read-only home: the home shows the link itself, made
        // anew as a link at the top it rebuilds, and nothing is bound there.
        let in_home = home.join("Docs");
        std::os::unix::fs::symlink(&outside, &in_home).unwrap();
        let a = args_of(&start(Access::Ro, Access::Rw, &in_home));
        assert!(
            has_seq(&a, &["--bind-try", &st(&outside), &st(&outside)]),
            "{a:?}"
        );
        assert!(
            has_seq(&a, &["--symlink", &st(&outside), &st(&in_home)]),
            "{a:?}"
        );
        assert_eq!(a.iter().filter(|x| **x == st(&in_home)).count(), 1, "{a:?}");
        // In a writable home the app could have put that link there: where
        // it leads is not shown, and the start names the link. Both rules
        // for user folders refuse it; the one for planted links that lead
        // out of what the home shows says why ([`user_dir`]).
        let ctx = start(Access::Rw, Access::Ro, &in_home);
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            !cmd.args.iter().any(|x| *x == st(&outside)),
            "{:?}",
            cmd.args
        );
        assert!(
            cmd.notes
                .iter()
                .any(|n| names(n, &in_home) && n.contains("may have made that link")),
            "{:?}",
            cmd.notes
        );
        assert!(!Views::base(&ctx).visible(&outside.join("x")));
        assert_eq!(
            sam_core::places::user_folder_link_the_app_can_change(
                &ctx.permissions,
                &ctx.host,
                &in_home
            ),
            Some(in_home.clone())
        );
        assert!(matches!(
            user_dir(&ctx, "documents"),
            Err(NotShown::LeftOut(_, sam_core::places::LeftOut::Link(l))) if l == in_home
        ));
        // A user folder that shows more than one is still not shown.
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let a = args_of(&start(Access::Rw, Access::Ro, &home.join(".ssh")));
        let ssh = st(&home.join(".ssh"));
        assert!(
            !has_seq(&a, &["--ro-bind-try", &ssh, &ssh]),
            "refused: {a:?}"
        );
        // A link outside the home in `/tmp`: whoever made it, it leads to
        // where programs outside the sandbox listen, so it is not mounted,
        // read-only or writable, and the start says why.
        let in_tmp = tempfile::tempdir().unwrap();
        let tmp_link = fs::canonicalize(in_tmp.path()).unwrap().join("Docs");
        std::os::unix::fs::symlink(&outside, &tmp_link).unwrap();
        for (home_access, acc) in [(Access::Rw, Access::Ro), (Access::Ro, Access::Rw)] {
            let ctx = start(home_access, acc, &tmp_link);
            let cmd = Bubblewrap.build(&ctx).unwrap();
            // Not mounted (the rebuilt read-only home makes the link
            // `~/Docs` made above anew, naming it as its target).
            assert!(
                !cmd.args.windows(3).any(
                    |w| w[0].contains("bind") && (w[1] == st(&outside) || w[2] == st(&outside))
                ),
                "{home_access:?} home, {acc:?}: {:?}",
                cmd.args
            );
            assert!(
                cmd.notes.iter().any(|n| n.contains(&st(&tmp_link))
                    && n.contains("where programs outside the sandbox listen")),
                "{:?}",
                cmd.notes
            );
            assert!(!Views::base(&ctx).visible(&outside.join("x")));
        }
    }

    /// A start file kept as a link into a read-only user folder
    /// (`~/.bashrc` to `~/Documents/dotfiles/bashrc`) with the whole home
    /// writable is read-only: the folder's own read-only mount comes after
    /// the home (finding R63). A writable user folder inside it that holds
    /// the file (Desktop set to `~/Documents/dotfiles`) is mounted writable
    /// after the read-only one, though the home has that access too, and
    /// the start file is locked after both.
    #[test]
    fn a_start_file_linked_into_a_read_only_user_folder_is_never_writable() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let dots = home.join("Documents/dotfiles");
        fs::create_dir_all(&dots).unwrap();
        fs::write(dots.join("bashrc"), "# rc\n").unwrap();
        std::os::unix::fs::symlink(dots.join("bashrc"), home.join(".bashrc")).unwrap();
        let mut p = full_rw();
        p.filesystem.documents = Access::Ro;
        let mut ctx = ctx_for(&p, &home);
        ctx.host
            .xdg_dirs
            .insert("documents".into(), home.join("Documents"));
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let docs = st(&home.join("Documents"));
        let a = args_of(&ctx);
        let h = at_seq(&a, &["--bind", &st(&home), &st(&home)])[0];
        let ro = at_seq(&a, &["--ro-bind-try", &docs, &docs]);
        assert!(ro.iter().any(|i| *i > h), "{a:?}");
        assert!(!Views::base(&ctx).writable(&dots.join("bashrc")));
        // A writable user folder inside the read-only one: mounted after
        // it, and the start file locked after both.
        ctx.permissions.filesystem.desktop = Access::Rw;
        ctx.host.xdg_dirs.insert("desktop".into(), dots.clone());
        let a = args_of(&ctx);
        let rw = at_seq(&a, &["--bind-try", &st(&dots), &st(&dots)]);
        assert!(
            rw.iter()
                .any(|i| *i > at_seq(&a, &["--ro-bind-try", &docs, &docs])[0]),
            "{a:?}"
        );
        assert!(Views::base(&ctx).writable(&dots.join("bashrc")));
        assert!(
            locked_after(&a, &st(&dots.join("bashrc")), &st(&dots)),
            "{a:?}"
        );
    }

    /// A user folder reached through a link the app could have put there
    /// is not shown where the link leads: with the whole home writable,
    /// `mv ~/Downloads ~/D; ln -s /data/elsewhere ~/Downloads` in one start
    /// showed `/data/elsewhere` writable in the next, any place on the
    /// computer the app chose. Also a link in a writable user folder
    /// (Downloads set to `~/Documents/dl`, Documents writable) without the
    /// whole home, and a link inside a link's target. A link in a folder
    /// the app cannot change is followed as before. The start names the
    /// link, and the views agree with the mounts. Where the link leads out
    /// of what the home shows, the rule for planted links refuses it too
    /// and says why ([`user_dir`]); one to a place the home shows anyway is
    /// refused by this rule alone. Built outside `/tmp`, where every link
    /// counts as one to where programs outside the sandbox listen.
    #[test]
    fn a_user_folder_behind_a_link_the_app_could_plant_is_not_shown() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let elsewhere = base.join("data/elsewhere");
        for d in [home.join("Documents"), home.join("D"), elsewhere.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let planted = home.join("Downloads");
        std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();
        let start = |p: &PermissionSet, downloads: &Path| {
            let mut ctx = ctx_for(p, &home);
            ctx.permissions.filesystem.downloads = Access::Rw;
            ctx.host
                .xdg_dirs
                .insert("downloads".into(), downloads.to_path_buf());
            ctx.host
                .xdg_dirs
                .insert("documents".into(), home.join("Documents"));
            ctx
        };
        let refused = |ctx: &LaunchContext, link: &Path| {
            let cmd = Bubblewrap.build(ctx).unwrap();
            assert!(
                !cmd.args.iter().any(|x| *x == st(&elsewhere)),
                "{:?}",
                cmd.args
            );
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| names(n, link) && n.contains("may have made that link")),
                "{:?}",
                cmd.notes
            );
            assert!(!Views::base(ctx).visible(&elsewhere.join("x")));
            let dir = ctx.host.xdg_dir("downloads").unwrap();
            assert_eq!(
                sam_core::places::user_folder_link_the_app_can_change(
                    &ctx.permissions,
                    &ctx.host,
                    dir
                )
                .as_deref(),
                Some(link)
            );
            assert!(matches!(
                user_dir(ctx, "downloads"),
                Err(NotShown::LeftOut(_, sam_core::places::LeftOut::Link(l))) if l == link
            ));
        };
        // The writable whole home holds the link.
        refused(&start(&full_rw(), &planted), &planted);
        // One to a place the writable home shows anyway (`~/D`), set
        // read-only: refused by this rule alone, which names the link, so
        // it gets no read-only mount of its own there.
        let to_home = home.join("Dl");
        std::os::unix::fs::symlink(home.join("D"), &to_home).unwrap();
        let mut ctx = start(&full_rw(), &to_home);
        ctx.permissions.filesystem.downloads = Access::Ro;
        let cmd = Bubblewrap.build(&ctx).unwrap();
        let d = st(&home.join("D"));
        assert!(
            !has_seq(&cmd.args, &["--ro-bind-try", &d, &d]),
            "{:?}",
            cmd.args
        );
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains(&st(&to_home)) && n.contains("the app may have put it there")),
            "{:?}",
            cmd.notes
        );
        assert!(matches!(
            user_dir(&ctx, "downloads"),
            Err(NotShown::Link(_, l)) if l == to_home
        ));
        // A writable user folder holds it, without the whole home.
        let dl = home.join("Documents/dl");
        std::os::unix::fs::symlink(&elsewhere, &dl).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Rw;
        refused(&start(&p, &dl), &dl);
        // A link inside a link's target: `~/D/dl` reached through `/data/d`,
        // a link the app cannot change, into the writable home.
        let into_home = base.join("data/d");
        std::os::unix::fs::symlink(home.join("D"), &into_home).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join("D/dl")).unwrap();
        refused(
            &start(&full_rw(), &into_home.join("dl")),
            &home.join("D/dl"),
        );
        // A link in a folder the app cannot change is followed: the home
        // read-only, or Documents read-only.
        let mut p = full_rw();
        p.filesystem.home_access = Access::Ro;
        let a = args_of(&start(&p, &planted));
        assert!(
            has_seq(&a, &["--bind-try", &st(&elsewhere), &st(&elsewhere)]),
            "{a:?}"
        );
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Ro;
        let a = args_of(&start(&p, &dl));
        assert!(
            has_seq(&a, &["--bind-try", &st(&elsewhere), &st(&elsewhere)]),
            "{a:?}"
        );
    }

    /// A user folder set to `/tmp` or to a folder in it where programs
    /// outside the sandbox listen (`/tmp/tmux-1000`) is not shown, with or
    /// without the whole home: bound over the sandbox's own `/tmp`, it
    /// handed the app the host's terminal multiplexers and SSH agents,
    /// read-only too (`tmux -S /tmp/tmux-1000/default new-window …` runs
    /// outside the sandbox). The start says why. An ordinary folder in
    /// `/tmp` is shown.
    #[test]
    fn a_user_folder_where_outside_programs_listen_is_not_shown() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(&home).unwrap();
        for p in [full_rw(), PermissionSet::strict_gui()] {
            for (at, acc) in [("/tmp", Access::Ro), ("/tmp/tmux-1000", Access::Rw)] {
                let mut ctx = ctx_for(&p, &home);
                ctx.permissions.filesystem.downloads = acc;
                ctx.host.xdg_dirs.insert("downloads".into(), at.into());
                let cmd = Bubblewrap.build(&ctx).unwrap();
                assert!(
                    !cmd.args
                        .windows(2)
                        .any(|w| w[0].ends_with("bind-try") && w[1] == at),
                    "{at}: {:?}",
                    cmd.args
                );
                assert!(
                    cmd.notes.iter().any(
                        |n| n.contains(at) && n.contains("programs outside the sandbox listen")
                    ),
                    "{at}: {:?}",
                    cmd.notes
                );
                assert!(matches!(
                    user_dir(&ctx, "downloads"),
                    Err(NotShown::Sockets(_))
                ));
            }
        }
        assert!(sam_core::places::user_folder_place(Path::new("/tmp/exchange"), &home).is_some());
    }

    /// An extra folder granted read and write inside a read-only user
    /// folder under the writable whole home (`~/Documents/proj`, Documents
    /// read-only) is bound writable after the read-only folder, as the
    /// switch says and the sandbox check expects: the app cannot change
    /// its way, since the read-only folder is a mount of its own. Before,
    /// it was taken as lying below the writable home, left out, and so
    /// read-only, while the start said the app could already change it.
    /// The same inside a read-only extra folder. One right below the
    /// writable home is still not bound a second time.
    #[test]
    fn a_write_grant_inside_a_read_only_user_folder_stays_writable() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["Documents/proj", "ref/proj", "work"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let docs = st(&home.join("Documents"));
        let reference = st(&home.join("ref"));
        let below = |notes: &[String], p: &str| {
            notes
                .iter()
                .any(|n| n.contains(p) && n.contains("does not bind it a second time"))
        };
        for (inside, ro) in [("Documents/proj", &docs), ("ref/proj", &reference)] {
            let proj = st(&home.join(inside));
            let mut p = full_rw();
            p.filesystem.documents = Access::Ro;
            p.filesystem.custom_read = vec![reference.clone()];
            p.filesystem.custom_write = vec![proj.clone(), st(&home.join("work"))];
            let mut ctx = ctx_for(&p, &home);
            ctx.host
                .xdg_dirs
                .insert("documents".into(), home.join("Documents"));
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let ro_at = at_seq(&cmd.args, &["--ro-bind-try", ro, ro]);
            let rw_at = at_seq(&cmd.args, &["--bind-try", &proj, &proj]);
            assert!(
                rw_at.iter().any(|w| ro_at.iter().any(|r| w > r)),
                "{inside}: writable after the read-only folder: {:?}",
                cmd.args
            );
            assert!(!below(&cmd.notes, &proj), "{inside}: {:?}", cmd.notes);
            assert!(Views::base(&ctx).writable(&home.join(inside).join("x")));
            // Right below the writable home: shown by it, not bound again.
            let work = st(&home.join("work"));
            assert!(
                !has_seq(&cmd.args, &["--bind-try", &work, &work]),
                "{:?}",
                cmd.args
            );
            assert!(below(&cmd.notes, &work), "{:?}", cmd.notes);
        }
    }

    /// A link inside a read-only folder under the writable whole home
    /// counts as one the app could have put there: such a folder is not
    /// mounted at all when the sandbox refuses it (Documents itself a link
    /// to `~/Dropbox/Documents` in the writable home), so the home shows
    /// it writable; and where it is mounted, the app may have written
    /// there in an earlier start, before it was set read-only. Taken as
    /// read-only, `mv ~/Dropbox/Documents/Downloads ~/x; ln -s /srv/data
    /// ~/Dropbox/Documents/Downloads` in one start bound `/srv/data`
    /// writable as Downloads in the next (review of finding R63). The same
    /// inside a read-only extra folder. Each such link leads out of what
    /// the home shows, so the rule for planted links refuses it too and
    /// says why ([`user_dir`]). Built outside `/tmp`, where every link
    /// counts as one to where programs outside the sandbox listen.
    #[test]
    fn a_link_inside_a_read_only_folder_in_the_writable_home_is_not_followed() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let elsewhere = base.join("srv/data");
        let dropbox_docs = home.join("Dropbox/Documents");
        for d in [
            dropbox_docs.clone(),
            home.join("Docs"),
            home.join("ref"),
            elsewhere.clone(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&dropbox_docs, home.join("Documents")).unwrap();
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let start = |docs: &Path, downloads: &Path, custom_read: Vec<String>| {
            let mut p = full_rw();
            p.filesystem.documents = Access::Ro;
            p.filesystem.downloads = Access::Rw;
            p.filesystem.custom_read = custom_read;
            let mut ctx = ctx_for(&p, &home);
            ctx.host
                .xdg_dirs
                .insert("documents".into(), docs.to_path_buf());
            ctx.host
                .xdg_dirs
                .insert("downloads".into(), downloads.to_path_buf());
            ctx
        };
        let refused = |ctx: &LaunchContext, link: &Path| {
            let cmd = Bubblewrap.build(ctx).unwrap();
            assert!(
                !cmd.args.iter().any(|x| *x == st(&elsewhere)),
                "{link:?}: {:?}",
                cmd.args
            );
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| names(n, link) && n.contains("may have made that link")),
                "{:?}",
                cmd.notes
            );
            assert!(!Views::base(ctx).visible(&elsewhere.join("x")));
            let dir = ctx.host.xdg_dir("downloads").unwrap();
            assert_eq!(
                sam_core::places::user_folder_link_the_app_can_change(
                    &ctx.permissions,
                    &ctx.host,
                    dir
                )
                .as_deref(),
                Some(link)
            );
            assert!(matches!(
                user_dir(ctx, "downloads"),
                Err(NotShown::LeftOut(_, sam_core::places::LeftOut::Link(l))) if l == link
            ));
        };
        // The review's case: Documents is refused and not mounted.
        let planted = dropbox_docs.join("Downloads");
        std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();
        let ctx = start(&home.join("Documents"), &planted, Vec::new());
        assert!(matches!(
            user_dir(&ctx, "documents"),
            Err(NotShown::Link(..))
        ));
        refused(&ctx, &planted);
        // A read-only Documents the sandbox mounts.
        let dl = home.join("Docs/dl");
        std::os::unix::fs::symlink(&elsewhere, &dl).unwrap();
        let ctx = start(&home.join("Docs"), &dl, Vec::new());
        assert!(user_dir(&ctx, "documents").is_ok());
        refused(&ctx, &dl);
        // A read-only extra folder.
        let in_ref = home.join("ref/dl");
        std::os::unix::fs::symlink(&elsewhere, &in_ref).unwrap();
        refused(
            &start(&home.join("Docs"), &in_ref, vec![st(&home.join("ref"))]),
            &in_ref,
        );
    }

    /// The folders above a folder bound at an access of its own inside a
    /// folder the app can change are pinned: above a read-only user folder
    /// (`~/Sync/Documents` read-only under the writable home), above a
    /// read-only extra folder (`~/work/ref`), and so above a writable
    /// extra folder inside a read-only one (`~/Sync/Documents/proj`), with
    /// or without the whole home. A second start of the app with these
    /// permissions could otherwise rename a folder above (`mv ~/Sync
    /// ~/S2`), which carries the mount along, and put a link in its place
    /// between SAM's look and the mount, so the next start bound where the
    /// link led (review of finding R63). A folder that is a grant of its
    /// own, such as the home, is a mount already.
    #[test]
    fn the_folders_above_a_folder_bound_at_its_own_access_are_pinned() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["Sync/Documents/proj", "work/ref", "Sync/a/Documents"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let pinned_before = |a: &[String], pin: &Path, op: &str, inside: &Path| {
            let (pin, inside) = (st(pin), st(inside));
            let pins = at_seq(a, &["--bind", &pin, &pin]);
            let mounts = at_seq(a, &[op, &inside, &inside]);
            assert!(
                !mounts.is_empty() && pins.iter().any(|p| mounts.iter().any(|m| p < m)),
                "{pin} pinned before {op} {inside}: {a:?}"
            );
        };
        let mut p = full_rw();
        p.filesystem.documents = Access::Ro;
        p.filesystem.custom_read = vec![st(&home.join("work/ref"))];
        p.filesystem.custom_write = vec![st(&home.join("Sync/Documents/proj"))];
        let mut ctx = ctx_for(&p, &home);
        ctx.host
            .xdg_dirs
            .insert("documents".into(), home.join("Sync/Documents"));
        let a = args_of(&ctx);
        pinned_before(
            &a,
            &home.join("Sync"),
            "--ro-bind-try",
            &home.join("Sync/Documents"),
        );
        pinned_before(
            &a,
            &home.join("work"),
            "--ro-bind-try",
            &home.join("work/ref"),
        );
        pinned_before(
            &a,
            &home.join("Sync"),
            "--bind-try",
            &home.join("Sync/Documents/proj"),
        );
        assert_eq!(
            at_seq(&a, &["--bind", &st(&home), &st(&home)]).len(),
            1,
            "the home is bound once: {a:?}"
        );
        // Without the whole home: below a writable extra folder.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.documents = Access::Ro;
        p.filesystem.custom_write = vec![st(&home.join("Sync"))];
        let mut ctx = ctx_for(&p, &home);
        ctx.host
            .xdg_dirs
            .insert("documents".into(), home.join("Sync/a/Documents"));
        let a = args_of(&ctx);
        pinned_before(
            &a,
            &home.join("Sync/a"),
            "--ro-bind-try",
            &home.join("Sync/a/Documents"),
        );
        // Below a folder opened read-only inside a writable extra folder:
        // the start shows the opened `~/work/sub` through `~/work`, so it
        // binds nothing for it, but the write grant `~/work/sub/proj` lies
        // below a read-only grant and is bound writable on its own. Its
        // own place is the only guarded one below `~/work`, so only that
        // pins `~/work/sub`.
        fs::create_dir_all(home.join("work/sub/proj")).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.opened_files = Access::Ro;
        p.filesystem.custom_write = vec![st(&home.join("work")), st(&home.join("work/sub/proj"))];
        let mut ctx = ctx_for(&p, &home);
        ctx.owd = home.clone();
        ctx.args = vec!["work/sub".into()];
        let a = args_of(&ctx);
        let proj = st(&home.join("work/sub/proj"));
        assert!(
            has_seq(&a, &["--bind-try", &proj, &proj]),
            "{proj} bound writable: {a:?}"
        );
        pinned_before(
            &a,
            &home.join("work/sub"),
            "--bind-try",
            &home.join("work/sub/proj"),
        );
    }

    /// Two user folders set to one place with different access (Music
    /// read and write, Pictures read-only, both `~/Media`) take the
    /// stricter one, whatever their order in `XDG_DIR_KEYS`: `~/Media` is
    /// read-only, in the mounts as in the views, with the whole home
    /// writable, read-only or not granted, and the start names the folders
    /// and the rule (owner decision of 2026-11-27). The folder listed last
    /// decided before, so Pictures read-only and Videos read and write at
    /// one place showed it writable. All at one access, nothing changes.
    #[test]
    fn user_folders_at_one_place_take_the_stricter_access() {
        fn user_folder_switch<'a>(f: &'a mut FilesystemPerms, key: &str) -> &'a mut Access {
            match key {
                "documents" => &mut f.documents,
                "downloads" => &mut f.downloads,
                "music" => &mut f.music,
                "pictures" => &mut f.pictures,
                "videos" => &mut f.videos,
                "desktop" => &mut f.desktop,
                _ => unreachable!("{key}"),
            }
        }
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let media = home.join("Media");
        fs::create_dir_all(&media).unwrap();
        let m = media.to_string_lossy().into_owned();
        // What the mounts show at `~/Media`: the last bind of it, or the
        // home's access.
        let mounted_rw = |a: &[String], home_rw: bool| {
            let rw = at_seq(a, &["--bind-try", &m, &m]).last().copied();
            let ro = at_seq(a, &["--ro-bind-try", &m, &m]).last().copied();
            match (rw, ro) {
                (None, None) => home_rw,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(w), Some(r)) => w > r,
            }
        };
        let (rw, ro) = (Access::Rw, Access::Ro);
        // Every ordered pair of user folders, one read and write and one
        // read-only, and two at one access for the control.
        let mut cases: Vec<(Vec<(&str, Access)>, bool)> = Vec::new();
        for a in XDG_DIR_KEYS {
            for b in XDG_DIR_KEYS.iter().filter(|b| **b != a) {
                cases.push((vec![(a, rw), (b, ro)], false));
            }
        }
        cases.push((vec![("music", rw), ("videos", rw)], true));
        cases.push((vec![("music", ro), ("videos", ro)], false));
        // Every case checked, so each order and each part shows when it
        // goes wrong.
        let mut wrong = Vec::new();
        for home_access in [Some(rw), Some(ro), None] {
            for (set, want) in &cases {
                let mut p = PermissionSet::strict_gui();
                if let Some(acc) = home_access {
                    p.filesystem.home = true;
                    p.filesystem.home_access = acc;
                }
                let mut ctx = ctx_for(&p, &home);
                for (key, acc) in set {
                    *user_folder_switch(&mut ctx.permissions.filesystem, key) = *acc;
                    ctx.host.xdg_dirs.insert((*key).into(), media.clone());
                }
                let cmd = Bubblewrap.build(&ctx).unwrap();
                let a = cmd.args.clone();
                let case = format!("{home_access:?} home, {set:?}");
                if mounted_rw(&a, home_access == Some(rw)) != *want {
                    wrong.push(format!("{case}: mounted writable is not {want}"));
                }
                if Views::base(&ctx).writable(&media.join("x")) != *want {
                    wrong.push(format!("{case}: the views say writable is not {want}"));
                }
                let named = cmd
                    .notes
                    .iter()
                    .any(|n| n.contains("/Media") && n.contains("stricter setting wins"));
                let mixed = set.iter().any(|(_, a)| *a == rw) && set.iter().any(|(_, a)| *a == ro);
                if named != mixed {
                    wrong.push(format!("{case}: named {named}: {:?}", cmd.notes));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The folders SAM always binds read-only (the fonts and the font
    /// settings) are never pinned where their read-only bind is still the
    /// topmost mount, on them or inside them: with the whole home writable
    /// and an extra read-only folder inside a font folder
    /// (`~/.fonts/licensed`), a pin of `~/.fonts` was bound after its
    /// read-only bind (equal depth, stable order) and made the font folder
    /// writable, which the start never allowed before the pins of finding
    /// R63. The folders above it the app can change are still pinned.
    #[test]
    fn a_folder_bound_read_only_for_the_fonts_is_never_pinned() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in [
            ".fonts/licensed",
            ".local/share/fonts/a/licensed",
            ".config/fontconfig/conf.d",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut p = full_rw();
        p.filesystem.custom_read = vec![
            st(&home.join(".fonts/licensed")),
            st(&home.join(".local/share/fonts/a/licensed")),
            st(&home.join(".config/fontconfig/conf.d")),
        ];
        let ctx = ctx_for(&p, &home);
        let a = args_of(&ctx);
        for (ro, inside) in [
            (".fonts", ".fonts"),
            (".local/share/fonts", ".local/share/fonts/a"),
            (".config/fontconfig", ".config/fontconfig"),
        ] {
            let (ro, inside) = (st(&home.join(ro)), st(&home.join(inside)));
            assert!(
                !at_seq(&a, &["--ro-bind-try", &ro, &ro]).is_empty(),
                "{ro} bound read-only: {a:?}"
            );
            for pin in [&ro, &inside] {
                assert!(
                    at_seq(&a, &["--bind", pin, pin]).is_empty(),
                    "{pin} never pinned: {a:?}"
                );
            }
        }
        let share = st(&home.join(".local/share"));
        assert!(
            !at_seq(&a, &["--bind", &share, &share]).is_empty(),
            "the folder above is pinned: {a:?}"
        );
    }

    /// A place bound writable somewhere else (an extra writable folder, a
    /// file opened writable, a writable bind of SAM's, each outside the
    /// home) does not cover the fonts and the font settings: their
    /// read-only bind is still the topmost mount, so they are never pinned
    /// writable, as in a start without it. Counted as bound writable after
    /// a font place, or as a writable mount between it and the folder,
    /// any writable bind anywhere had the pin of `~/.fonts` made the font
    /// folder writable. Each way is checked on its own, so each one shows
    /// when it counts.
    #[test]
    fn a_place_bound_writable_elsewhere_leaves_the_font_folders_unpinned() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut lost = Vec::new();
        for way in [
            "extra writable folder",
            "opened file",
            "SAM's writable bind",
        ] {
            let t = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            for d in [
                ".fonts/licensed",
                ".local/share/fonts/a/licensed",
                ".config/fontconfig/conf.d",
            ] {
                fs::create_dir_all(home.join(d)).unwrap();
            }
            let shared = home.parent().unwrap().join("shared");
            fs::create_dir_all(&shared).unwrap();
            let doc = home.parent().unwrap().join("doc.txt");
            fs::write(&doc, "").unwrap();
            let mut p = full_rw();
            p.filesystem.custom_read = vec![
                st(&home.join(".fonts/licensed")),
                st(&home.join(".local/share/fonts/a/licensed")),
                st(&home.join(".config/fontconfig/conf.d")),
            ];
            if way == "extra writable folder" {
                p.filesystem.custom_write = vec![st(&shared)];
            }
            let mut ctx = ctx_for(&p, &home);
            if way == "opened file" {
                ctx.permissions.filesystem.opened_files = Access::Rw;
                ctx.args = vec![st(&doc)];
                assert_eq!(opened_paths(&ctx), vec![(doc.clone(), true)]);
            } else if way == "SAM's writable bind" {
                ctx.extra_binds = vec![(shared.clone(), "/run/x".into(), true)];
            }
            let a = args_of(&ctx);
            let shared = st(&shared);
            let doc = st(&doc);
            let bound = match way {
                "extra writable folder" => has_seq(&a, &["--bind-try", &shared, &shared]),
                "opened file" => has_seq(&a, &["--bind-try", &doc, &doc]),
                _ => has_seq(&a, &["--bind", &shared, "/run/x"]),
            };
            assert!(bound, "{way}: bound writable: {a:?}");
            for (ro, inside) in [
                (".fonts", ".fonts"),
                (".local/share/fonts", ".local/share/fonts/a"),
                (".config/fontconfig", ".config/fontconfig"),
            ] {
                let (ro, inside) = (st(&home.join(ro)), st(&home.join(inside)));
                assert!(
                    !at_seq(&a, &["--ro-bind-try", &ro, &ro]).is_empty(),
                    "{way}: {ro} bound read-only: {a:?}"
                );
                for pin in [&ro, &inside] {
                    if !at_seq(&a, &["--bind", pin, pin]).is_empty() {
                        lost.push(format!("{way}: {pin} pinned writable"));
                    }
                }
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// A writable extra folder inside a place SAM binds read-only for the
    /// fonts or the themes, or at one, is bound after it and writable: a
    /// start file kept as a link into it (`~/.bashrc` to
    /// `~/.fonts/work/dots/bashrc`) keeps the pins of the folders above
    /// where its guard lands (review B2 S3, R50), so the app cannot rename
    /// `dots` away with the guard. Skipped on or inside the whole read-only
    /// place, those pins were lost. The read-only place itself, where it
    /// is still the topmost mount, stays unpinned.
    ///
    /// SAM does not bind a font or theme place on its own that holds a
    /// place it protects ([`sam_core::places::own_place_decision`]),
    /// except where a grant shows it anyway (the whole home writable, the
    /// writable folder at the place itself); so with the start file's
    /// target inside, the
    /// place is bound read-only only there or where it is also an extra
    /// read-only folder; the pins stay all the same. The same with an extra
    /// read-only folder inside instead (`~/.fonts/work/dots/licensed`),
    /// where SAM's own read-only bind is made: `dots` is pinned after the
    /// writable folder and before the extra one.
    #[test]
    fn a_writable_folder_inside_a_read_only_font_or_theme_place_keeps_its_pins() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        // The read-only place, the writable extra folder, the permissions:
        // the whole home writable with the font folder an extra read-only
        // folder (so the writable one inside is bound on its own), no home
        // with the writable folder at the font folder, and no home with the
        // host themes shown.
        let mut fonts = full_rw();
        fonts.filesystem.custom_read = vec![".fonts".into()];
        let mut themes = PermissionSet::strict_gui();
        themes.advanced.host_themes = true;
        let cases = [
            (".fonts", ".fonts/work", fonts),
            (".fonts", ".fonts", PermissionSet::strict_gui()),
            (".config/gtk-3.0", ".config/gtk-3.0", themes.clone()),
            (".config/gtk-3.0", ".config/gtk-3.0/work", themes),
        ];
        let mut lost = Vec::new();
        for ((ro_rel, work, p), start_file) in cases
            .iter()
            .flat_map(|c| [(c.clone(), true), (c.clone(), false)])
        {
            let mut p = p.clone();
            let t = scratch();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            let dots = home.join(work).join("dots");
            let licensed = dots.join("licensed");
            fs::create_dir_all(&licensed).unwrap();
            let in_home =
                |v: &[String]| -> Vec<String> { v.iter().map(|c| st(&home.join(c))).collect() };
            p.filesystem.custom_read = in_home(&p.filesystem.custom_read);
            p.filesystem.custom_write = in_home(&[work.to_string()]);
            let guarded = if start_file {
                fs::write(dots.join("bashrc"), "").unwrap();
                std::os::unix::fs::symlink(dots.join("bashrc"), home.join(".bashrc")).unwrap();
                format!("{}/bashrc", st(&dots))
            } else {
                p.filesystem.custom_read.push(st(&licensed));
                st(&licensed)
            };
            let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
            let a = cmd.args;
            let (ro, work, dots) = (st(&home.join(ro_rel)), st(&home.join(work)), st(&dots));
            let first = |seq: &[&str]| at_seq(&a, seq).first().copied();
            let case = format!("{ro} ({}, start file {start_file})", p.filesystem.home);
            let ro_bind = first(&["--ro-bind-try", &ro, &ro]);
            // With the start file's target inside, SAM's own bind of the
            // place is left out in a private home, and says why; an extra
            // read-only folder at the place is still bound. With the whole
            // home writable, or the writable folder at the place itself,
            // which show the place anyway, SAM's own bind is made all the
            // same.
            let home_rw = p.filesystem.home && p.filesystem.home_access == Access::Rw;
            let shown_writable = home_rw || ro == work;
            let notes_own = |says: &str| {
                cmd.notes.iter().any(|n| {
                    (n.contains(&format!(
                        "SAM does not bind ~/{ro_rel} for this app on its own"
                    )) || link_note(std::slice::from_ref(n), ro_rel).is_some())
                        && n.contains(says)
                })
            };
            assert_eq!(
                notes_own("a place SAM protects"),
                start_file && !shown_writable,
                "{case}: {:?}",
                cmd.notes
            );
            if shown_writable {
                assert!(!notes_own(""), "{case}: own bind made: {:?}", cmd.notes);
            }
            let extra_at_place = p.filesystem.custom_read.contains(&ro);
            assert_eq!(
                ro_bind.is_some(),
                !start_file || shown_writable || extra_at_place,
                "{case}: bound read-only: {a:?}"
            );
            let write = first(&["--bind-try", &work, &work]).expect("bound writable");
            if let Some(ro_bind) = ro_bind {
                assert!(ro_bind < write, "{case}: {work} after {ro}: {a:?}");
            }
            let pin = first(&["--bind", &dots, &dots]);
            let guard = first(&["--ro-bind-try", &guarded, &guarded]).expect("guarded");
            // Every case checked, so each one shows when its pin is lost.
            if !pin.is_some_and(|pin| write < pin && pin < guard) {
                lost.push(format!(
                    "{case}: {dots} pinned after {work} ({write}) and before the guard ({guard}): {pin:?}"
                ));
            }
            if ro != work {
                assert!(
                    first(&["--bind", &ro, &ro]).is_none(),
                    "{case}: {ro} never pinned: {a:?}"
                );
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// A writable user folder inside a font folder under the writable
    /// whole home (`XDG_MUSIC_DIR=~/.fonts/work`) gets no mount of its own,
    /// since the home already shows it writable, so the read-only bind of
    /// `~/.fonts` stays the topmost mount there. The folders above a start
    /// file kept as a link into it (`~/.bashrc` to
    /// `~/.fonts/work/dots/bashrc`) are then not pinned: judged from the
    /// views, which record the user folder writable, `dots` was pinned
    /// after the read-only bind and made writable inside the read-only font
    /// folder. The font folder stays read-only, and nothing in it is bound
    /// writable. The same for an extra read-only folder inside
    /// (`~/.fonts/work/dots/licensed`), whose folders above are pinned as
    /// those above a start file.
    ///
    /// With the start file's target inside, the font folder holds a place
    /// SAM protects; with the whole home writable SAM binds it read-only
    /// all the same ([`sam_core::places::own_place_decision`]): the home
    /// shows it anyway, and the start file is still locked after it.
    #[test]
    fn a_writable_user_folder_the_home_shows_inside_a_font_folder_adds_no_pin() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        for start_file in [false, true] {
            let t = scratch();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            let work = home.join(".fonts/work");
            let dots = work.join("dots");
            let licensed = dots.join("licensed");
            fs::create_dir_all(&licensed).unwrap();
            let mut p = full_rw();
            p.filesystem.music = Access::Rw;
            if start_file {
                fs::write(dots.join("bashrc"), "").unwrap();
                std::os::unix::fs::symlink(dots.join("bashrc"), home.join(".bashrc")).unwrap();
            } else {
                p.filesystem.custom_read = vec![st(&licensed)];
            }
            let mut ctx = ctx_for(&p, &home);
            ctx.host.xdg_dirs.insert("music".into(), work.clone());
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let a = &cmd.args;
            let fonts = st(&home.join(".fonts"));
            if start_file {
                assert!(!own_note(&cmd.notes, ".fonts"), "{:?}", cmd.notes);
                let bashrc = st(&dots.join("bashrc"));
                assert!(
                    has_seq(a, &["--ro-bind-try", &bashrc, &bashrc]),
                    "the start file stays locked: {a:?}"
                );
            }
            assert!(
                !at_seq(a, &["--ro-bind-try", &fonts, &fonts]).is_empty(),
                "start file {start_file}: {fonts} bound read-only: {a:?}"
            );
            let writable_inside: Vec<&[String]> = a
                .windows(3)
                .filter(|w| {
                    (w[0] == "--bind" || w[0] == "--bind-try")
                        && w[1] == w[2]
                        && Path::new(&w[1]).starts_with(&fonts)
                })
                .collect();
            assert!(
                writable_inside.is_empty(),
                "nothing inside {fonts} bound writable: {writable_inside:?}"
            );
        }
    }

    /// With the whole home writable and hidden files on, the app made
    /// `~/.aws` a link to the home in one start: in the next, every font
    /// place led into a guarded place, SAM left out their read-only binds,
    /// and the home showed `~/.fonts`, `~/.local/share/fonts` and
    /// `~/.config/fontconfig` writable, so the app could plant fonts and
    /// fontconfig rules that programs outside the sandbox load. They stay
    /// bound read-only, as without the link
    /// ([`sam_core::places::own_place_decision`]), and no note says SAM
    /// skipped them.
    #[test]
    fn a_guarded_link_to_the_home_keeps_the_font_places_read_only() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let places = [".fonts", ".local/share/fonts", ".config/fontconfig"];
        for d in places {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(&home, home.join(".aws")).unwrap();
        let mut p = full_rw();
        p.filesystem.hidden_files = true;
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        for rel in places {
            let at = st(&home.join(rel));
            assert!(
                has_seq(&cmd.args, &["--ro-bind-try", &at, &at]),
                "~/{rel} bound read-only: {:?}",
                cmd.args
            );
            assert!(!own_note(&cmd.notes, rel), "{:?}", cmd.notes);
        }
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`) and
    /// writable, the app made a missing `~/.fonts` a link to the real place
    /// of `~/.ssh` (`/data/u/.ssh`, which it can read in
    /// `/proc/self/mountinfo`): that place lies in the home where it really
    /// is, so the whole home counted as showing it writable, and the next
    /// start bound `/data/u/.ssh` read-only at that name. The sandbox shows
    /// the home only as `/home/u`, so the keys were hidden there and stayed
    /// readable at `/data/u/.ssh`. The same with SAM's own folder
    /// (`/data/u/.local/share/sam`, which holds other apps' private homes).
    /// SAM follows no link at a font place
    /// ([`sam_core::places::own_place_decision`]): here it leaves `~/.fonts`
    /// out and names the link and where it leads. Where the fonts are real
    /// folders, they stay bound read-only under the home's name, also with
    /// `~/.aws` made a link to the home's real place (hidden files on).
    #[test]
    fn a_font_link_to_the_real_place_of_a_home_behind_a_link_binds_no_guarded_place() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        for guarded_rel in [".ssh", ".local/share/sam"] {
            let t = scratch();
            let base = fs::canonicalize(t.path()).unwrap();
            let real = base.join("data/u");
            let named = base.join("home/u");
            fs::create_dir_all(real.join(guarded_rel)).unwrap();
            fs::write(real.join(guarded_rel).join("id_ed25519"), "secret").unwrap();
            fs::create_dir_all(base.join("home")).unwrap();
            std::os::unix::fs::symlink(&real, &named).unwrap();
            let target = real.join(guarded_rel);
            std::os::unix::fs::symlink(&target, real.join(".fonts")).unwrap();
            let mut ctx = ctx_for(&full_rw(), &named);
            ctx.sam_dirs = vec![named.join(".local/share/sam")];
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let target = st(&target);
            let bound: Vec<&[String]> = cmd
                .args
                .windows(3)
                .filter(|w| w[0].contains("bind") && (w[1] == target || w[2] == target))
                .collect();
            assert!(
                bound.is_empty(),
                "~/.fonts a link to {target}: never bound there: {bound:?}"
            );
            let rel = target.strip_prefix(&st(&real)).unwrap();
            assert!(
                link_note(&cmd.notes, ".fonts")
                    .is_some_and(|n| n.contains(&format!("~/.fonts (a link to ~{rel})"))),
                "{guarded_rel}: {:?}",
                cmd.notes
            );
        }
        // SAM's own folder at a name no protected place has
        // (`SAM_DATA_DIR=~/Games/sam`): guarded only as named, so
        // `/data/u/Games/sam` was bound beside the home. And in a private
        // home, the unpack folder set to `~/Apps/sam` with `~/Apps` a link
        // to another disk: `~/.fonts` made a link to the real place of that
        // folder in an earlier start with the whole home writable was
        // bound and showed every unpacked app.
        for private in [false, true] {
            let t = scratch();
            let base = fs::canonicalize(t.path()).unwrap();
            let (named, target, sams, p) = if private {
                let named = base.join("home/u");
                let disk = base.join("mnt/disk/Apps");
                fs::create_dir_all(&named).unwrap();
                fs::create_dir_all(disk.join("sam")).unwrap();
                std::os::unix::fs::symlink(&disk, named.join("Apps")).unwrap();
                (
                    named.clone(),
                    disk.join("sam"),
                    named.join("Apps/sam"),
                    PermissionSet::strict_gui(),
                )
            } else {
                let real = base.join("data/u");
                let named = base.join("home/u");
                fs::create_dir_all(real.join("Games/sam")).unwrap();
                fs::create_dir_all(base.join("home")).unwrap();
                std::os::unix::fs::symlink(&real, &named).unwrap();
                (
                    named.clone(),
                    real.join("Games/sam"),
                    named.join("Games/sam"),
                    full_rw(),
                )
            };
            fs::write(target.join("id_ed25519"), "secret").unwrap();
            std::os::unix::fs::symlink(&target, named.join(".fonts")).unwrap();
            let mut ctx = ctx_for(&p, &named);
            ctx.sam_dirs = vec![sams];
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let target = st(&target);
            let fonts = st(&named.join(".fonts"));
            let bound: Vec<&[String]> = cmd
                .args
                .windows(3)
                .filter(|w| {
                    w[0].contains("bind")
                        && [&target, &fonts]
                            .iter()
                            .any(|at| w[1] == **at || w[2] == **at)
                })
                .collect();
            assert!(
                bound.is_empty(),
                "private home {private}: ~/.fonts a link to {target}: never bound: {bound:?}"
            );
            assert!(
                link_note(&cmd.notes, ".fonts").is_some(),
                "private home {private}: {:?}",
                cmd.notes
            );
        }
        // The control: real font folders in a home behind a link, also
        // with `~/.aws` a link to the home's real place, stay bound
        // read-only where the app reaches them.
        let places = [".fonts", ".local/share/fonts", ".config/fontconfig"];
        for aws in [false, true] {
            let t = scratch();
            let base = fs::canonicalize(t.path()).unwrap();
            let real = base.join("data/u");
            let named = base.join("home/u");
            for d in places {
                fs::create_dir_all(real.join(d)).unwrap();
            }
            fs::create_dir_all(base.join("home")).unwrap();
            std::os::unix::fs::symlink(&real, &named).unwrap();
            if aws {
                std::os::unix::fs::symlink(&real, real.join(".aws")).unwrap();
            }
            let mut p = full_rw();
            p.filesystem.hidden_files = true;
            let cmd = Bubblewrap.build(&ctx_for(&p, &named)).unwrap();
            for rel in places {
                let at = st(&named.join(rel));
                assert!(
                    has_seq(&cmd.args, &["--ro-bind-try", &at, &at]),
                    "~/.aws a link {aws}: ~/{rel} bound read-only: {:?}",
                    cmd.args
                );
                assert!(
                    !own_note(&cmd.notes, rel),
                    "~/.aws a link {aws}: {:?}",
                    cmd.notes
                );
            }
        }
    }

    /// In a private or read-only home with hidden files on, a font or
    /// theme place inside an extra writable folder stays bound read-only
    /// after it, although a sensitive place leads to it: the app made
    /// `~/.config/vivaldi` a link to `~/.config/fontconfig` (or
    /// `~/.local/share/keyrings` one to `~/.local/share/fonts`, or
    /// `~/.config/vivaldi` one to `~/.config/gtk-3.0`) in one start, so in
    /// the next SAM left the read-only bind out as leading into a guarded
    /// place, and the writable folder showed the fonts settings, the fonts
    /// or the theme files writable: rules that programs outside the
    /// sandbox load ([`sam_core::places::own_place_decision`]). A font
    /// place the views do not show, made a link to a credential store
    /// inside that writable folder, stays left out: it is a link, which
    /// SAM never follows for the fonts, and bound at its own name it would
    /// show the store.
    #[test]
    fn a_writable_extra_folder_keeps_the_font_and_theme_places_in_it_read_only() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut ro_home = PermissionSet::strict_gui();
        ro_home.filesystem.home = true;
        ro_home.filesystem.home_access = Access::Ro;
        let mut themes = PermissionSet::strict_gui();
        themes.advanced.host_themes = true;
        // The permissions, the extra writable folder, the planted link and
        // the place SAM binds read-only on its own.
        let cases = [
            (
                PermissionSet::strict_gui(),
                ".config",
                ".config/vivaldi",
                ".config/fontconfig",
            ),
            (ro_home, ".config", ".config/vivaldi", ".config/fontconfig"),
            (
                PermissionSet::strict_gui(),
                ".local/share",
                ".local/share/keyrings",
                ".local/share/fonts",
            ),
            (themes, ".config", ".config/vivaldi", ".config/gtk-3.0"),
        ];
        for (p, write, link, place) in cases {
            let mut p = p.clone();
            let t = scratch();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            fs::create_dir_all(home.join(place)).unwrap();
            std::os::unix::fs::symlink(home.join(place), home.join(link)).unwrap();
            p.filesystem.hidden_files = true;
            p.filesystem.custom_write = vec![st(&home.join(write))];
            let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
            let a = &cmd.args;
            let case = format!("~/{link} a link to ~/{place}, home {}", p.filesystem.home);
            let (write, at) = (st(&home.join(write)), st(&home.join(place)));
            let writable = at_seq(a, &["--bind-try", &write, &write]);
            let read_only = at_seq(a, &["--ro-bind-try", &at, &at]);
            assert!(
                !writable.is_empty(),
                "{case}: {write} bound writable: {a:?}"
            );
            assert!(
                read_only.last() > writable.last(),
                "{case}: {at} bound read-only after {write}: {a:?}"
            );
            assert!(!own_note(&cmd.notes, place), "{case}: {:?}", cmd.notes);
        }
        // The control: `~/.fonts`, which the views do not show, made a link
        // to the token in the writable `~/.config`, stays left out.
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join(".config/gh")).unwrap();
        std::os::unix::fs::symlink(home.join(".config/gh"), home.join(".fonts")).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.hidden_files = true;
        p.filesystem.custom_write = vec![st(&home.join(".config"))];
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        let fonts = st(&home.join(".fonts"));
        assert!(
            !has_seq(&cmd.args, &["--ro-bind-try", &fonts, &fonts]),
            "{:?}",
            cmd.args
        );
        assert!(
            link_note(&cmd.notes, ".fonts")
                .is_some_and(|n| n.contains("~/.fonts (a link to ~/.config/gh)")),
            "{:?}",
            cmd.notes
        );
    }

    /// A writable user folder set to a font folder itself
    /// (`XDG_MUSIC_DIR=~/.fonts`), without the whole home or with the home
    /// read-only, gets its own writable mount at the same place as the
    /// font folder's read-only bind. That one comes after it (equal depth,
    /// stable order), so the read-only bind stays the topmost mount and
    /// the folder above an extra read-only folder inside
    /// (`~/.fonts/dots/licensed`) is not pinned: a pin there was bound
    /// after the read-only bind and made `dots` writable inside the
    /// read-only font folder. Only a writable mount strictly inside the
    /// font folder lets the app rename something there.
    #[test]
    fn a_writable_user_folder_at_a_font_folder_adds_no_pin_inside() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut read_only_home = PermissionSet::strict_gui();
        read_only_home.filesystem.home = true;
        read_only_home.filesystem.home_access = Access::Ro;
        let mut lost = Vec::new();
        for (case, mut p) in [
            ("no home", PermissionSet::strict_gui()),
            ("read-only home", read_only_home),
        ] {
            let t = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            let fonts = home.join(".fonts");
            let dots = fonts.join("dots");
            fs::create_dir_all(dots.join("licensed")).unwrap();
            p.filesystem.music = Access::Rw;
            p.filesystem.custom_read = vec![st(&dots.join("licensed"))];
            let mut ctx = ctx_for(&p, &home);
            ctx.host.xdg_dirs.insert("music".into(), fonts.clone());
            let a = args_of(&ctx);
            let (fonts, dots) = (st(&fonts), st(&dots));
            let first = |seq: &[&str]| at_seq(&a, seq).first().copied();
            let write = first(&["--bind-try", &fonts, &fonts]).expect("Music bound writable");
            // The last read-only bind there: the font folder's own (in the
            // rebuilt read-only home, the top's entry comes first).
            let ro_bind = at_seq(&a, &["--ro-bind-try", &fonts, &fonts])
                .last()
                .copied()
                .expect("bound read-only");
            assert!(write < ro_bind, "{case}: read-only on top: {a:?}");
            if first(&["--bind", &dots, &dots]).is_some() {
                lost.push(format!("{case}: {dots} pinned writable: {a:?}"));
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// A writable user folder inside a font folder in a start without the
    /// whole home (`XDG_MUSIC_DIR=~/.fonts/work`) gets its own writable
    /// mount, after the read-only bind of `~/.fonts`, so the app can
    /// rename what lies inside it. A start file kept as a link into it
    /// (`~/.bashrc` to `~/.fonts/work/dots/bashrc`) keeps the pin of
    /// `dots`, between that mount and the guard (review B2 S3, R50): left
    /// out of the writable mounts, the user folder counted as covered by
    /// the read-only bind, `dots` lost its pin, and the app could rename
    /// it away with the guard. `~/.fonts` itself stays unpinned. The same
    /// for an extra read-only folder inside (`~/.fonts/work/dots/licensed`).
    ///
    /// SAM does not bind a font folder on its own that holds a place it
    /// protects ([`sam_core::places::own_place_decision`]): with the start
    /// file's target inside,
    /// `~/.fonts` is not bound read-only, the start says why, and `dots`
    /// keeps its pin.
    #[test]
    fn a_writable_user_folder_inside_a_font_folder_in_a_private_home_keeps_its_pins() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        for start_file in [false, true] {
            let t = scratch();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            let work = home.join(".fonts/work");
            let dots = work.join("dots");
            let licensed = dots.join("licensed");
            fs::create_dir_all(&licensed).unwrap();
            let mut p = PermissionSet::strict_gui();
            p.filesystem.music = Access::Rw;
            let guarded = if start_file {
                fs::write(dots.join("bashrc"), "").unwrap();
                std::os::unix::fs::symlink(dots.join("bashrc"), home.join(".bashrc")).unwrap();
                st(&dots.join("bashrc"))
            } else {
                p.filesystem.custom_read = vec![st(&licensed)];
                st(&licensed)
            };
            let mut ctx = ctx_for(&p, &home);
            ctx.host.xdg_dirs.insert("music".into(), work.clone());
            let cmd = Bubblewrap.build(&ctx).unwrap();
            let a = &cmd.args;
            let (fonts, work, dots) = (st(&home.join(".fonts")), st(&work), st(&dots));
            let first = |seq: &[&str]| at_seq(a, seq).first().copied();
            let ro_bind = first(&["--ro-bind-try", &fonts, &fonts]);
            let write = first(&["--bind-try", &work, &work]).expect("Music bound writable");
            if start_file {
                assert!(ro_bind.is_none(), "{fonts} holds a protected place: {a:?}");
                assert!(
                    cmd.notes.iter().any(|n| n
                        .contains("SAM does not bind ~/.fonts for this app on its own")
                        && n.contains("a place SAM protects")),
                    "{:?}",
                    cmd.notes
                );
            } else {
                let ro_bind = ro_bind.expect("bound read-only");
                assert!(ro_bind < write, "{work} after {fonts}: {a:?}");
            }
            let guard = first(&["--ro-bind-try", &guarded, &guarded]).expect("guarded");
            let pin = first(&["--bind", &dots, &dots]);
            assert!(
                pin.is_some_and(|pin| write < pin && pin < guard),
                "start file {start_file}: {dots} pinned after {work} ({write}) and before the guard ({guard}): {pin:?}: {a:?}"
            );
            assert!(
                first(&["--bind", &fonts, &fonts]).is_none(),
                "{fonts} never pinned: {a:?}"
            );
        }
    }

    /// A font folder opened with the app, or bound writable by SAM itself,
    /// is bound writable after its read-only bind at its own place, so it
    /// is writable and the folders inside it are pinned as everywhere: the
    /// folder above an extra read-only folder inside it
    /// (`~/.fonts/dots/licensed`) cannot be renamed away with that mount.
    /// Counted as read-only on top, `~/.fonts/dots` lost its pin. Each
    /// way of binding it writable is checked on its own, so each one shows
    /// when it is no longer counted.
    #[test]
    fn a_font_folder_opened_or_bound_writable_keeps_the_pins_inside() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut lost = Vec::new();
        for way in ["opened", "SAM's bind"] {
            let t = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(t.path()).unwrap().join("home");
            let fonts = home.join(".fonts");
            let dots = fonts.join("dots");
            fs::create_dir_all(dots.join("licensed")).unwrap();
            let shared = home.parent().unwrap().join("shared");
            fs::create_dir_all(&shared).unwrap();
            let mut p = PermissionSet::strict_gui();
            p.filesystem.custom_read = vec![st(&dots.join("licensed"))];
            let mut ctx = ctx_for(&p, &home);
            if way == "opened" {
                ctx.permissions.filesystem.opened_files = Access::Rw;
                ctx.args = vec![st(&fonts)];
                assert_eq!(opened_paths(&ctx), vec![(fonts.clone(), true)]);
            } else {
                ctx.extra_binds = vec![(shared.clone(), fonts.clone(), true)];
            }
            let a = args_of(&ctx);
            let (fonts, dots) = (st(&fonts), st(&dots));
            let first = |seq: &[&str]| at_seq(&a, seq).first().copied();
            first(&["--ro-bind-try", &fonts, &fonts]).expect("bound read-only");
            if way == "opened" {
                first(&["--bind-try", &fonts, &fonts]).expect("opened writable");
            }
            if first(&["--bind", &dots, &dots]).is_none() {
                lost.push(format!("{way}: {dots} not pinned: {a:?}"));
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// With the whole home granted, credential files are covered with
    /// `/dev/null`, which the app sees but cannot open, and credential
    /// folders with an empty folder.
    #[test]
    fn credential_files_and_folders_in_the_home_are_masked() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        fs::write(home.join(".netrc"), "machine x password y").unwrap();
        fs::create_dir(home.join(".aws")).unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        let mut ctx = sample_context();
        ctx.host.home = home.to_path_buf();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = Access::Rw;
        let a = args_of(&ctx);
        let p = |n: &str| home.join(n).to_string_lossy().into_owned();
        assert!(
            has_seq(&a, &["--ro-bind", "/dev/null", &p(".netrc")]),
            "{a:?}"
        );
        assert!(has_seq(&a, &["--tmpfs", &p(".aws")]));
        assert!(has_seq(&a, &["--tmpfs", &p(".ssh")]));
        assert!(
            !has_seq(&a, &["--tmpfs", &p(".netrc")]),
            "a file is not covered by a folder"
        );
    }

    /// Protected folders are created in the real home only before a start
    /// that can write the home, never otherwise.
    #[test]
    fn home_protection_is_prepared_only_for_a_writable_home() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let mut p = sample_context().permissions;
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        prepare_home_protection(&ctx_for(&p, home)).unwrap();
        assert!(
            !home.join(".config/autostart").exists(),
            "a read-only home is left alone"
        );
        p.filesystem.home_access = Access::Rw;
        prepare_home_protection(&ctx_for(&p, home)).unwrap();
        assert!(home.join(".config/autostart").is_dir() && home.join(".bashrc").is_file());
    }

    /// Only proper variable names are set inside the sandbox, and no value
    /// with a NUL byte.
    #[test]
    fn only_proper_variable_names_are_set() {
        let mut ctx = sample_context();
        for (k, v) in [
            ("_OK", "1"),
            ("Z9", "2"),
            ("9BAD", "3"),
            ("A-B", "4"),
            ("NUL", "a\0b"),
        ] {
            ctx.permissions.environment.set.insert(k.into(), v.into());
        }
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--setenv", "_OK", "1"]) && has_seq(&a, &["--setenv", "Z9", "2"]));
        for bad in ["9BAD", "A-B", "NUL"] {
            assert!(!has_seq(&a, &["--setenv", bad]), "{bad} is refused");
        }
    }

    /// Review SB-5: with SAM's helper, the app's own variables (set ones,
    /// its AppImage variables, `$OWD`) are not given to Bubblewrap, whose
    /// first program is the helper, but handed to the helper to set for the
    /// app alone; SAM's own variables stay with Bubblewrap. Without the
    /// helper, Bubblewrap sets them all, as before. Audit L-F16: `$OWD` is
    /// the folder the app starts in.
    #[test]
    fn the_apps_variables_go_to_the_helper_never_to_its_start() {
        let mut ctx = sample_context();
        ctx.permissions
            .environment
            .set
            .insert("LD_PRELOAD".into(), "/opt/app/usr/lib/libx.so".into());
        ctx.owd = "/home/u/private/clientX".into();
        let direct = Bubblewrap.build(&ctx).unwrap();
        assert!(has_seq(
            &direct.args,
            &["--setenv", "LD_PRELOAD", "/opt/app/usr/lib/libx.so"]
        ));
        assert!(direct.exec_env.is_empty());
        ctx.helper = Some(sam_core::sandbox::SandboxHelper {
            binary: "/usr/bin/sam-jail-run".into(),
            spec: "/tmp/spec.json".into(),
        });
        let helped = Bubblewrap.build(&ctx).unwrap();
        for own in ["LD_PRELOAD", "APPDIR", "OWD"] {
            assert!(
                !has_seq(&helped.args, &["--setenv", own]),
                "{own} not for the helper's start"
            );
            assert!(
                helped.exec_env.iter().any(|(k, _)| k == own),
                "{own} for the app"
            );
        }
        assert!(has_seq(
            &helped.args,
            &["--setenv", "SAM_SANDBOX", "bubblewrap"]
        ));
        let owd: Vec<&str> = helped
            .exec_env
            .iter()
            .filter(|(k, _)| k == "OWD")
            .map(|(_, v)| v.as_str())
            .collect();
        let home = ctx.host.home.to_string_lossy();
        assert_eq!(owd, [home.as_ref()], "the folder the app starts in");
        assert!(has_seq(&helped.args, &["--chdir", &home]));
    }

    /// SAM's helper folder /run/sam/bin comes first on the app's PATH only
    /// when there is something in it for the app: the link openers (they
    /// need the desktop bus) and Room service's stand-in for Bubblewrap.
    /// With the bus the app gets the full folder; without the bus but with
    /// Room service only the stand-in's folder; with neither, no folder
    /// and a PATH without it.
    #[test]
    fn the_helper_folder_comes_first_on_path_only_where_it_holds_helpers() {
        const WITH: &str = "/run/sam/bin:/usr/local/bin:/usr/bin:/bin";
        const WITHOUT: &str = "/usr/local/bin:/usr/bin:/bin";
        // The two folders SAM prepares in the app's own runtime folder.
        let run = sample_context().runtime_dir;
        let full = run.join("bin").to_string_lossy().into_owned();
        let rooms_only = run.join("bin-rooms").to_string_lossy().into_owned();
        for bus in [DbusMode::None, DbusMode::Filtered, DbusMode::Full] {
            for rooms in [false, true] {
                let mut ctx = sample_context();
                ctx.permissions.dbus.session.mode = bus;
                ctx.room_socket = rooms.then(|| "/run/user/1000/sam/x/rooms".into());
                let a = args_of(&ctx);
                let case = format!("bus {bus:?}, Room service {rooms}");
                let (folder, path) = match (bus, rooms) {
                    (DbusMode::None, false) => (None, WITHOUT),
                    (DbusMode::None, true) => (Some(rooms_only.as_str()), WITH),
                    _ => (Some(full.as_str()), WITH),
                };
                // PATH is set exactly once, so no later value can win.
                let paths: Vec<&str> = a
                    .windows(3)
                    .filter(|w| w[0] == "--setenv" && w[1] == "PATH")
                    .map(|w| w[2].as_str())
                    .collect();
                assert_eq!(paths, [path], "{case}: PATH");
                let shown: Vec<&str> = a
                    .windows(3)
                    .filter(|w| w[2] == "/run/sam/bin")
                    .map(|w| {
                        assert_eq!(w[0], "--ro-bind-try", "{case}: shown read-only");
                        w[1].as_str()
                    })
                    .collect();
                assert_eq!(shown, folder.into_iter().collect::<Vec<_>>(), "{case}");
            }
        }
    }

    /// The value of the last `--setenv key` in `a`: the one the app sees.
    fn env_in(a: &[String], key: &str) -> Option<String> {
        a.windows(3)
            .rev()
            .find(|w| w[0] == "--setenv" && w[1] == key)
            .map(|w| w[2].clone())
    }

    /// The last way out of a start place, when SAM can neither move nor
    /// rename what an app put there, deletes it: a file, a folder with
    /// everything in it, and a link (never what it points to).
    #[test]
    fn what_cannot_be_moved_aside_is_deleted_whatever_it_is() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("evil.desktop");
        fs::write(&file, "x").unwrap();
        let dir = t.path().join("autostart");
        fs::create_dir_all(dir.join("deep/er")).unwrap();
        fs::write(dir.join("deep/er/evil.desktop"), "x").unwrap();
        let kept = t.path().join("kept");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join("mine"), "x").unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&kept, &link).unwrap();
        for p in [&file, &dir, &link] {
            assert!(remove_any(p), "{p:?} reported as still there");
            assert!(fs::symlink_metadata(p).is_err(), "{p:?} is still there");
        }
        assert!(
            kept.join("mine").is_file(),
            "the link's target is left alone"
        );
        assert!(remove_any(&t.path().join("never-was")), "nothing there");
    }

    /// A start place that appears with the folder above it (`~/.config`
    /// and `~/.config/autostart` both new) is moved aside once, inside the
    /// folder above, not once more on its own.
    #[test]
    fn a_new_folder_above_start_places_is_moved_aside_once_as_a_whole() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let w = HomeWatch::before(&ctx_for(&full_rw(), &home)).unwrap();
        assert!(w.absent.iter().any(|a| a == ".config/autostart"));
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        fs::write(home.join(".config/autostart/evil.desktop"), "x").unwrap();
        let aside = t.path().join("aside");
        let m = w.settle(&aside);
        let places: Vec<&str> = m.iter().map(|m| m.place.as_str()).collect();
        assert_eq!(places, [".config"], "{m:?}");
        assert!(aside.join(".config/autostart/evil.desktop").is_file());
        assert!(!home.join(".config").exists());
    }

    /// The watch follows the way a protected link leads inside the home:
    /// a further link on it that the app replaces, or a missing part of it
    /// that the app creates, is moved aside after the start and the link
    /// put back, so the protected name leads where it led before; a launch
    /// alongside another takes over what that one saw (review B2 S3, R51).
    #[test]
    fn the_way_a_protected_link_leads_is_watched() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join("store/cfg")).unwrap();
        fs::write(home.join("store/cfg/profile"), "echo mine\n").unwrap();
        let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, home.join(at)).unwrap();
        link("cfg/profile", ".profile");
        link("store/cfg", "cfg");
        link(".dotfiles/zshrc", ".zshrc");
        let ctx = ctx_for(&full_rw(), &home);
        let w = HomeWatch::before(&ctx).unwrap();
        let cfg = ("cfg".to_string(), PathBuf::from("store/cfg"));
        assert!(w.links.contains(&cfg), "{w:?}");
        assert!(w.absent.contains(&".dotfiles".to_string()), "{w:?}");
        // Kept on disk, the watch keeps these places.
        let back = HomeWatch::from_lines(w.to_lines().iter().map(String::as_str)).unwrap();
        assert_eq!((&back.links, &back.absent), (&w.links, &w.absent));
        // A launch alongside another takes over what that one saw.
        let other = HomeWatch {
            home: home.clone(),
            absent: vec!["cfg".into()],
            links: vec![(".dotfiles".into(), PathBuf::from("elsewhere"))],
        };
        let w2 = HomeWatch::before_alongside(&ctx, &hold(&ctx), &[other]).unwrap();
        assert!(w2.absent.contains(&"cfg".to_string()), "{w2:?}");
        assert!(
            w2.links
                .contains(&(".dotfiles".to_string(), PathBuf::from("elsewhere"))),
            "{w2:?}"
        );
        // The app replaces the second link and creates the missing part.
        fs::remove_file(home.join("cfg")).unwrap();
        fs::create_dir(home.join("cfg")).unwrap();
        fs::write(home.join("cfg/profile"), "echo pwned\n").unwrap();
        fs::create_dir(home.join(".dotfiles")).unwrap();
        fs::write(home.join(".dotfiles/zshrc"), "echo pwned\n").unwrap();
        let m = w.settle(&t.path().join("aside"));
        assert_eq!(
            fs::read_to_string(home.join(".profile")).unwrap(),
            "echo mine\n"
        );
        assert!(!home.join(".zshrc").exists(), "{m:?}");
        let places: Vec<&str> = m.iter().map(|m| m.place.as_str()).collect();
        assert!(
            places.contains(&"cfg") && places.contains(&".dotfiles"),
            "{m:?}"
        );
    }

    /// A folder on the way to a watched link that the app swaps for a link
    /// of its own is moved aside, also when the link it holds has the same
    /// text; a launch alongside another takes over every place that one
    /// recorded, also those no longer on today's way; and a place only on
    /// the way is never deleted, only moved aside or reported (review of
    /// PR 128).
    #[test]
    fn a_way_turned_into_a_link_is_undone_and_never_by_deleting() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["dots", "stow/zsh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("stow/zsh/zshrc"), "echo mine\n").unwrap();
        let link = |to: &str, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
        link("dots/zsh/zshrc", &home.join(".zshrc"));
        link("../stow/zsh", &home.join("dots/zsh"));
        let ctx = ctx_for(&full_rw(), &home);
        let w = HomeWatch::before(&ctx).unwrap();
        let zsh = ("dots/zsh".to_string(), PathBuf::from("../stow/zsh"));
        assert!(w.links.contains(&zsh), "{w:?}");
        // The app renames `~/dots`, builds the same link in a folder of
        // its own and puts a link to that folder in the place of `~/dots`.
        fs::rename(home.join("dots"), home.join("dots-old")).unwrap();
        for d in ["p/dots", "p/stow/zsh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("p/stow/zsh/zshrc"), "echo pwned\n").unwrap();
        link("../stow/zsh", &home.join("p/dots/zsh"));
        link("p/dots", &home.join("dots"));
        let m = w.settle(&t.path().join("aside"));
        assert!(m.iter().any(|m| m.place == "dots"), "{m:?}");
        assert!(
            !fs::read_to_string(home.join(".zshrc")).is_ok_and(|s| s.contains("pwned")),
            "{m:?}"
        );
        // A launch alongside: every place the other one recorded.
        let other = HomeWatch {
            home: home.clone(),
            absent: vec!["gone/way".into()],
            links: vec![("old/link".into(), PathBuf::from("x"))],
        };
        let w2 = HomeWatch::before_alongside(&ctx, &hold(&ctx), &[other]).unwrap();
        assert!(w2.absent.contains(&"gone/way".to_string()), "{w2:?}");
        assert!(
            w2.links
                .contains(&("old/link".to_string(), PathBuf::from("x"))),
            "{w2:?}"
        );
        // A place only on the way that cannot be moved (SAM's folder is a
        // file, the home cannot be changed) is reported, never deleted.
        let locked = fs::canonicalize(t.path()).unwrap().join("locked");
        fs::create_dir_all(&locked).unwrap();
        link(".dotfiles/zprofile", &locked.join(".zprofile"));
        let w3 = HomeWatch::before(&ctx_for(&full_rw(), &locked)).unwrap();
        assert!(w3.absent.contains(&".dotfiles".to_string()), "{w3:?}");
        fs::create_dir(locked.join(".dotfiles")).unwrap();
        fs::write(locked.join(".dotfiles/zprofile"), "echo pwned\n").unwrap();
        let blocked = t.path().join("blocked");
        fs::write(&blocked, "").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let m = w3.settle(&blocked.join("aside"));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        let it = m.iter().find(|m| m.place == ".dotfiles").unwrap();
        assert_eq!(it.how, Aside::Failed, "{m:?}");
        assert!(locked.join(".dotfiles/zprofile").exists(), "never deleted");
    }

    /// Next to a shown system path, links to the system's data and settings
    /// are shown too (`/usr/share/X11/xkb` → `xkeyboard-config-2`), once;
    /// links to anywhere else are not, and neither are links that stay
    /// inside the path (shown already).
    #[test]
    fn links_beside_a_shown_system_path_bring_only_allowed_targets() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let shown = root.join("shown");
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(shown.join("sub")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        let link = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
        link(Path::new("/etc"), &shown.join("settings"));
        link(Path::new("/etc"), &shown.join("settings-again"));
        link(&elsewhere, &shown.join("out"));
        link(&shown.join("sub"), &shown.join("inner"));
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let ro = |p: &str| ["--ro-bind-try".to_string(), p.into(), p.into()];
        let mut a = Args::default();
        ro_follow(&mut a, &shown);
        assert_eq!(a.v, [ro(&s(&shown)), ro("/etc")].concat());
        // The path itself a link: to an allowed place, or anywhere else.
        link(Path::new("/etc"), &root.join("to-etc"));
        link(&elsewhere, &root.join("to-elsewhere"));
        let mut a = Args::default();
        ro_follow(&mut a, &root.join("to-etc"));
        ro_follow(&mut a, &root.join("to-elsewhere"));
        assert_eq!(
            a.v,
            [
                ro(&s(&root.join("to-etc"))),
                ro("/etc"),
                ro(&s(&root.join("to-elsewhere")))
            ]
            .concat()
        );
    }

    /// A top-level path of the system is copied as it is on the host: a
    /// link stays a link, a real folder is shown read-only, and anything
    /// else (a file, nothing) is left out.
    #[test]
    fn top_level_system_paths_are_copied_as_they_are() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("lib64");
        fs::create_dir(&dir).unwrap();
        let link = t.path().join("lib");
        std::os::unix::fs::symlink("usr/lib", &link).unwrap();
        let file = t.path().join("lib32");
        fs::write(&file, "").unwrap();
        let s = |p: &Path| p.to_string_lossy().into_owned();
        let of = |p: &Path| {
            let mut a = Args::default();
            mirror(&mut a, &s(p));
            a.v
        };
        assert_eq!(of(&dir), ["--ro-bind-try", &s(&dir), &s(&dir)]);
        assert_eq!(of(&link), ["--symlink", "usr/lib", &s(&link)]);
        assert!(of(&file).is_empty(), "a file");
        assert!(of(&t.path().join("libx32")).is_empty(), "nothing there");
    }

    /// An empty argument (the folder the app was started in) and options
    /// are never taken as files to share, even where a file of that name
    /// exists.
    #[test]
    fn empty_arguments_and_options_open_nothing() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        let proj = home.join("proj");
        fs::create_dir(&proj).unwrap();
        fs::write(proj.join("-v"), "").unwrap();
        fs::write(proj.join("notes.txt"), "").unwrap();
        let mut ctx = ctx_for(&PermissionSet::strict_gui(), &home);
        ctx.owd = proj.clone();
        for arg in ["", "-v"] {
            ctx.args = vec![arg.into()];
            assert_eq!(opened_paths(&ctx), [], "{arg:?}");
        }
        // Control: a plain name there is shared.
        ctx.args = vec!["notes.txt".into()];
        assert_eq!(opened_paths(&ctx), [(proj.join("notes.txt"), true)]);
    }

    /// The host's name server settings are shown with the network only:
    /// an app without it sees none of them.
    #[test]
    fn name_server_settings_are_shown_with_the_network_only() {
        for mode in [NetworkMode::None, NetworkMode::Localhost, NetworkMode::Full] {
            let mut ctx = sample_context();
            ctx.permissions.network.mode = mode;
            let a = args_of(&ctx);
            let full = mode == NetworkMode::Full;
            for p in ["/etc/resolv.conf", "/etc/services", "/run/systemd/resolve"] {
                assert_eq!(
                    has_seq(&a, &["--ro-bind-try", p, p]),
                    full,
                    "{p} with network {mode:?}"
                );
            }
        }
    }

    /// The host's theme settings in the home are shown, read-only, only
    /// when asked for and the home is not shown anyway (and only where
    /// they are there, with no link on their way in the home).
    #[test]
    fn host_themes_are_shown_only_when_asked_for_without_the_home() {
        let t = scratch();
        let dir = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(dir.join(".config/gtk-3.0")).unwrap();
        fs::create_dir_all(dir.join(".icons")).unwrap();
        fs::write(dir.join(".config/kdeglobals"), "").unwrap();
        for (themes, home, shown) in [
            (false, false, false),
            (true, false, true),
            (true, true, false),
            (false, true, false),
        ] {
            let mut ctx = ctx_for(&PermissionSet::strict_gui(), &dir);
            ctx.permissions.advanced.host_themes = themes;
            ctx.permissions.filesystem.home = home;
            ctx.permissions.filesystem.home_access = Access::Rw;
            let a = args_of(&ctx);
            for t in [".config/gtk-3.0", ".config/kdeglobals", ".icons"] {
                let p = dir.join(t).to_string_lossy().into_owned();
                assert_eq!(
                    has_seq(&a, &["--ro-bind-try", &p, &p]),
                    shown,
                    "{t}: themes {themes}, home {home}"
                );
                if !shown {
                    assert!(!a.contains(&p), "{t} is not named at all: {a:?}");
                }
            }
        }
    }

    /// The file chooser's bookmarks and servers in the theme folders are
    /// hidden (an empty read-only file in their place) only where SAM shows
    /// the theme settings on its own, with no home shown. Without the
    /// theme settings, an empty read-only file there kept the app from
    /// saving bookmarks of its own and told it that the host has such a
    /// file. Built in a real home, where the files exist.
    #[test]
    fn theme_private_files_are_hidden_only_when_the_theme_settings_are_shown() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        fs::create_dir_all(home.join(".config/gtk-3.0")).unwrap();
        let files = [".config/gtk-3.0/bookmarks", ".config/gtk-3.0/servers"];
        for f in files {
            fs::write(home.join(f), "file:///x\n").unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        for (themes, whole_home) in [(false, false), (true, false), (true, true), (false, true)] {
            let mut p = PermissionSet::strict_gui();
            p.advanced.host_themes = themes;
            p.filesystem.home = whole_home;
            p.filesystem.home_access = Access::Ro;
            let a = args_of(&ctx_for(&p, &home));
            for f in files {
                let at = st(&home.join(f));
                assert_eq!(
                    has_seq(&a, &["--ro-bind", "/dev/null", &at]),
                    themes && !whole_home,
                    "{f}: themes {themes}, home {whole_home}: {a:?}"
                );
                if !themes && !whole_home {
                    assert!(!a.contains(&at), "{f} is not named at all: {a:?}");
                }
            }
        }
    }

    /// A bundled library is replaced only by a plain file of the system's
    /// own (the copy found is checked by
    /// `system_copies_replace_only_bundled_libraries_by_plain_name`):
    /// never by a file elsewhere, nor by a folder.
    #[test]
    fn only_a_system_file_replaces_a_bundled_library() {
        let t = tempfile::tempdir().unwrap();
        let elsewhere = t.path().join("libc.so.6");
        fs::write(&elsewhere, "").unwrap();
        assert!(!system_copy_ok(&elsewhere), "a file outside /usr and /lib");
        assert!(!system_copy_ok(Path::new("/usr/lib")), "a folder");
        assert!(!system_copy_ok(Path::new("/usr/lib/no-such-lib.so.1")));
    }

    /// What SAM says about Bubblewrap names what is wrong, and only that.
    #[test]
    fn the_bubblewrap_status_says_what_is_missing_and_nothing_else() {
        let ok = sample_context().host;
        let s = Bubblewrap.status(&ok);
        assert!(s.installed && s.usable && s.notes.is_empty(), "{s:?}");

        let mut none = ok.clone();
        none.tools.bwrap = None;
        let s = Bubblewrap.status(&none);
        let hint =
            sam_core::i18n::tr("Bubblewrap is not installed. Install the 'bubblewrap' package.");
        assert!(!s.installed && !s.usable);
        assert_eq!(s.notes, [hint]);

        let mut closed = ok.clone();
        closed.userns.max_user_namespaces = Some(0);
        let s = Bubblewrap.status(&closed);
        assert!(s.installed && !s.usable);
        assert_eq!(s.notes, [closed.userns.explain()]);
    }

    /// Without the whole system (`host_runtime` Minimal), the shared data
    /// of sound and of D-Bus is shown with their permissions, and only
    /// then; the sound settings in /etc in any case. Either sound
    /// permission is enough.
    #[test]
    fn sound_and_bus_data_come_with_their_permissions() {
        for (sound, raw, bus) in [
            (false, false, DbusMode::None),
            (true, false, DbusMode::None),
            (false, true, DbusMode::None),
            (false, false, DbusMode::Filtered),
        ] {
            let mut ctx = sample_context();
            let p = &mut ctx.permissions;
            p.advanced.host_runtime = HostRuntime::Minimal;
            p.audio.enabled = sound;
            p.audio.alsa_raw = raw;
            p.dbus.session.mode = bus;
            let a = args_of(&ctx);
            let case = format!("sound {sound}, raw {raw}, bus {bus:?}");
            let ro = |p: &str| has_seq(&a, &["--ro-bind-try", p, p]);
            assert_eq!(ro("/usr/share/alsa"), sound || raw, "{case}");
            assert_eq!(ro("/usr/share/pipewire"), sound || raw, "{case}");
            assert_eq!(ro("/etc/asound.conf"), sound || raw, "{case}");
            assert_eq!(ro("/etc/pulse"), sound || raw, "{case}");
            assert_eq!(ro("/usr/share/dbus-1"), bus != DbusMode::None, "{case}");
        }
    }

    /// The device trees in /sys and udev's device data are shown with any
    /// one device permission that needs them, and never without one.
    #[test]
    fn device_information_comes_with_each_device_permission() {
        type Grant = fn(&mut DevicePerms);
        let grants: [(&str, Grant); 6] = [
            ("none", |_| {}),
            ("gpu", |d| d.gpu = true),
            ("usb", |d| d.usb = true),
            ("input", |d| d.input = true),
            ("gamepads", |d| d.gamepads = true),
            ("webcam", |d| d.webcam = true),
        ];
        for (name, grant) in grants {
            let mut ctx = sample_context();
            grant(&mut ctx.permissions.devices);
            let a = args_of(&ctx);
            for p in [
                "/sys/dev",
                "/sys/devices",
                "/sys/bus",
                "/sys/class",
                "/run/udev/data",
            ] {
                assert_eq!(
                    has_seq(&a, &["--ro-bind-try", p, p]),
                    name != "none",
                    "{p} with {name}"
                );
            }
        }
    }

    /// The X11 cookie is passed on only when the host has one and SAM
    /// wrote the sandbox's copy: a cookie bind of a missing file stops the
    /// start, and a copy left from before is not the host's.
    #[test]
    fn the_x11_cookie_is_passed_on_only_when_both_are_there() {
        let t = tempfile::tempdir().unwrap();
        for (host_cookie, written) in [(true, false), (false, true), (true, true)] {
            let run = t.path().join(format!("{host_cookie}-{written}"));
            fs::create_dir_all(&run).unwrap();
            if written {
                fs::write(run.join("Xauthority"), "cookie").unwrap();
            }
            let mut ctx = sample_context();
            ctx.permissions.display.x11 = true;
            ctx.runtime_dir = run.clone();
            if !host_cookie {
                ctx.host.sockets.xauthority = None;
            }
            let a = args_of(&ctx);
            let both = host_cookie && written;
            let cookie = run.join("Xauthority").to_string_lossy().into_owned();
            assert_eq!(
                has_seq(&a, &["--ro-bind", &cookie, "/run/user/1000/Xauthority"]),
                both,
                "host cookie {host_cookie}, written {written}"
            );
            assert_eq!(
                env_in(&a, "XAUTHORITY").is_some(),
                both,
                "host cookie {host_cookie}, written {written}"
            );
        }
    }

    /// The display kind and the toolkits' backends follow what the app may
    /// use and what the host has: never a display the sandbox does not
    /// show, and none at all without a display.
    #[test]
    fn display_variables_name_only_displays_the_sandbox_shows() {
        // (Wayland allowed, X11 allowed, host has Wayland, host has X11)
        // → (XDG_SESSION_TYPE, QT_QPA_PLATFORM, GDK_BACKEND = SDL_VIDEODRIVER)
        type Want = (&'static str, Option<&'static str>, Option<&'static str>);
        let cases: [((bool, bool, bool, bool), Want); 7] = [
            (
                (true, true, true, true),
                ("wayland", None, Some("wayland,x11")),
            ),
            (
                (true, false, true, true),
                ("wayland", Some("wayland"), Some("wayland")),
            ),
            ((false, true, true, true), ("x11", Some("xcb"), Some("x11"))),
            ((false, false, true, true), ("tty", Some("offscreen"), None)),
            ((true, true, false, true), ("x11", Some("xcb"), Some("x11"))),
            (
                (true, true, true, false),
                ("wayland", Some("wayland"), Some("wayland")),
            ),
            ((true, true, false, false), ("tty", Some("offscreen"), None)),
        ];
        for ((wl, x, host_wl, host_x), (session, qt, gdk)) in cases {
            let mut ctx = sample_context();
            ctx.permissions.display.wayland = wl;
            ctx.permissions.display.x11 = x;
            if !host_wl {
                ctx.host.sockets.wayland = None;
            }
            if !host_x {
                ctx.host.sockets.x11 = None;
            }
            let a = args_of(&ctx);
            let case = format!("allowed {wl}/{x}, host {host_wl}/{host_x}");
            assert_eq!(
                env_in(&a, "XDG_SESSION_TYPE").as_deref(),
                Some(session),
                "{case}"
            );
            assert_eq!(env_in(&a, "QT_QPA_PLATFORM").as_deref(), qt, "{case}");
            assert_eq!(env_in(&a, "GDK_BACKEND").as_deref(), gdk, "{case}");
            assert_eq!(env_in(&a, "SDL_VIDEODRIVER").as_deref(), gdk, "{case}");
        }
    }

    /// The notes that a device or input method needs a bus come only when
    /// it is asked for and the bus is not granted.
    #[test]
    fn notes_about_a_missing_bus_come_only_when_it_is_missing() {
        let bt = sam_core::i18n::tr("Bluetooth needs the system D-Bus; not granted");
        let im = sam_core::i18n::tr("Input method needs the session D-Bus; not granted");
        for asked in [false, true] {
            for bus in [DbusMode::None, DbusMode::Filtered] {
                let mut ctx = sample_context();
                ctx.permissions.devices.bluetooth = asked;
                ctx.permissions.dbus.system.mode = bus;
                let notes = Bubblewrap.build(&ctx).unwrap().notes;
                let want = asked && bus == DbusMode::None;
                assert_eq!(notes.contains(&bt), want, "Bluetooth {asked}, bus {bus:?}");

                let mut ctx = sample_context();
                ctx.permissions.integrations.input_method = asked;
                ctx.permissions.dbus.session.mode = bus;
                let c = Bubblewrap.build(&ctx).unwrap();
                assert_eq!(
                    c.notes.contains(&im),
                    want,
                    "input method {asked}, bus {bus:?}"
                );
                assert_eq!(
                    env_in(&c.args, "IBUS_USE_PORTAL").is_some(),
                    asked,
                    "input method {asked}"
                );
            }
        }
    }

    /// An app started in a folder it reaches only through a link (`~/link`
    /// to a granted `/data/proj`) starts there, so relative names work.
    #[test]
    fn the_start_folder_reached_through_a_link_is_kept() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let real = root.join("proj");
        fs::create_dir(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut ctx = sample_context();
        ctx.permissions.filesystem.custom_read = vec![real.to_string_lossy().into_owned()];
        ctx.owd = link.clone();
        let a = args_of(&ctx);
        assert!(has_seq(&a, &["--chdir", &link.to_string_lossy()]), "{a:?}");
        // Control: a folder not shown at all falls back to the home.
        ctx.owd = root.clone();
        assert!(has_seq(&args_of(&ctx), &["--chdir", "/home/tester"]));
    }

    /// The sandbox's X11 display number is never the host's: 99, or 100
    /// when the host's display is :99 itself.
    #[test]
    fn the_sandbox_display_number_is_never_the_hosts() {
        let with = |d: Option<&str>| sam_core::host::Sockets {
            x11_display: d.map(String::from),
            ..Default::default()
        };
        assert_eq!(sandbox_x11_display(&with(Some(":99"))), 100);
        assert_eq!(sandbox_x11_display(&with(Some(":99.0"))), 100);
        assert_eq!(sandbox_x11_display(&with(Some(":0"))), 99);
        assert_eq!(sandbox_x11_display(&with(None)), 99);
    }

    /// The cookie copy keeps every record for the host's display, wherever
    /// it stands in the file, and an empty file gives an empty copy.
    #[test]
    fn every_cookie_for_the_display_is_copied() {
        assert!(rewrite_xauthority(&[], "0", "99").is_empty());
        let rec = |num: &str, cookie: &[u8]| {
            let mut r = vec![0x01, 0x00];
            for f in [
                b"host".as_slice(),
                num.as_bytes(),
                b"MIT-MAGIC-COOKIE-1",
                cookie,
            ] {
                r.extend_from_slice(&(f.len() as u16).to_be_bytes());
                r.extend_from_slice(f);
            }
            r
        };
        let data = [rec("1", b"a"), rec("2", b"b"), rec("0", b"c")].concat();
        assert_eq!(rewrite_xauthority(&data, "0", "99"), rec("99", b"c"));
        let data = [
            rec("0", b"a"),
            rec("1", b"b"),
            rec("2", b"c"),
            rec("0", b"d"),
        ]
        .concat();
        assert_eq!(
            rewrite_xauthority(&data, "0", "99"),
            [rec("99", b"a"), rec("99", b"d")].concat()
        );
    }

    /// Device numbers are split as the kernel numbers them: udev's data
    /// for a game controller is found under `c<major>:<minor>`.
    #[test]
    fn device_numbers_split_into_major_and_minor() {
        use std::os::unix::fs::MetadataExt;
        // Fixed by the kernel's list of devices: /dev/null is 1:3, /dev/tty 5:0.
        for (dev, major, minor) in [("/dev/null", 1, 3), ("/dev/tty", 5, 0)] {
            let rdev = fs::metadata(dev).unwrap().rdev();
            assert_eq!(
                (libc_major(rdev), libc_minor(rdev)),
                (major, minor),
                "{dev}"
            );
        }
        // An input event node 13:300 and a large major (259:5), encoded as
        // glibc's makedev does: minor bits 0-7 and 20-43, major bits 8-19
        // and 44-63.
        assert_eq!(
            (libc_major(0x0010_0d2c), libc_minor(0x0010_0d2c)),
            (13, 300)
        );
        assert_eq!((libc_major(0x0001_0305), libc_minor(0x0001_0305)), (259, 5));
    }

    /// A hidden credential is never shown again by a bind after it: with
    /// `~/.git-credentials` a link into `~/.config/git` (a protected place,
    /// bound read-only onto itself), the protected place came after the
    /// hiding and showed the real file (mutation run 2026-11-23). No hidden
    /// place has a bind of itself or of a folder above it later on, with the
    /// home writable or read-only. In the read-only home, rebuilt, the
    /// hidden places are not there at all: the last mount at or above each
    /// is an empty folder of the sandbox's own (the top, or the small
    /// folder `~/.config/git` rebuilt), and nothing is bound at them.
    #[test]
    fn no_later_bind_shows_a_hidden_credential_again() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        fs::create_dir_all(home.join(".config/git")).unwrap();
        fs::write(home.join(".config/git/credentials"), "secret").unwrap();
        std::os::unix::fs::symlink(
            home.join(".config/git/credentials"),
            home.join(".git-credentials"),
        )
        .unwrap();
        fs::write(home.join(".netrc"), "secret").unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        for access in [Access::Rw, Access::Ro] {
            let mut p = PermissionSet::strict_gui();
            p.filesystem.home = true;
            p.filesystem.home_access = access;
            let a = args_of(&ctx_for(&p, &home));
            let s = |n: &str| home.join(n).to_string_lossy().into_owned();
            let hidden: Vec<(usize, PathBuf)> = a
                .windows(3)
                .enumerate()
                .filter_map(|(i, w)| match (w[0].as_str(), w[1].as_str()) {
                    ("--ro-bind", "/dev/null") => Some((i, PathBuf::from(&w[2]))),
                    ("--tmpfs", _) => Some((i, PathBuf::from(&w[1]))),
                    _ => None,
                })
                .filter(|(_, p)| p.starts_with(&home) && *p != home)
                .collect();
            for want in [".config/git/credentials", ".netrc", ".ssh"] {
                if access == Access::Ro {
                    let place = PathBuf::from(s(want));
                    let last = a
                        .windows(3)
                        .rev()
                        .filter_map(|w| match w[0].as_str() {
                            "--tmpfs" => Some((true, PathBuf::from(&w[1]))),
                            o if o.contains("bind") => Some((false, PathBuf::from(&w[2]))),
                            _ => None,
                        })
                        .find(|(_, at)| place.starts_with(at));
                    assert!(
                        matches!(&last, Some((true, at)) if *at != place),
                        "{want} not there, home {access:?}: {last:?} {a:?}"
                    );
                    continue;
                }
                assert!(
                    hidden.iter().any(|(_, p)| p == Path::new(&s(want))),
                    "{want} hidden, home {access:?}: {a:?}"
                );
            }
            for (i, place) in &hidden {
                let later = a[i + 1..].windows(3).find(|w| {
                    w[0].contains("bind") && w[1] != "/dev/null" && place.starts_with(&w[2])
                });
                assert!(
                    later.is_none(),
                    "{place:?} is shown again by {later:?}, home {access:?}"
                );
            }
        }
    }

    /// A credential place that is neither a file nor a folder is hidden
    /// too: `~/.netrc` as a named pipe a password manager feeds (so the
    /// secret never lies on disk) or a socket was left showing, and the app
    /// could read the secret from it.
    #[test]
    fn credential_places_of_any_kind_are_hidden() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(home.join(".netrc")).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Rw;
        let a = args_of(&ctx_for(&p, &home));
        let netrc = home.join(".netrc").to_string_lossy().into_owned();
        assert!(has_seq(&a, &["--ro-bind", "/dev/null", &netrc]), "{a:?}");
    }

    /// The extra folders never follow a link the app could have planted out
    /// of what it is shown, nor a link to where programs outside the
    /// sandbox listen: with the whole home writable and `~/.fonts` a link
    /// to `/tmp/tmux-…`, the start bound the host's folder over its own
    /// `/tmp`. The places SAM shows on its own (`~/.fonts`,
    /// `~/.local/share/fonts`, `~/.config/fontconfig`, the theme files)
    /// follow no link at all, wherever it leads and whoever made it: to the
    /// sockets, to the keys, to a folder outside the home or inside it.
    /// The start says why (for a link to the sockets that danger, also
    /// where the app may have planted it), and the views and the list of
    /// extra folders agree. With the whole home writable, the place a link
    /// in the home leads to stays read-only where the home shows it, and
    /// the start says so.
    #[test]
    fn fonts_themes_and_extra_folders_never_follow_a_planted_link() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let outside = base.join("outside");
        for d in [
            home.join(".config"),
            home.join(".local/share"),
            home.join(".ssh"),
            home.join("myfonts"),
            home.join("shared"),
            outside.clone(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let sockets = tempfile::Builder::new()
            .prefix("tmux-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = sockets.path().to_path_buf();
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let link = |to: &Path, at: &Path| {
            let _ = fs::remove_file(at);
            std::os::unix::fs::symlink(to, at).unwrap();
        };
        let said = |notes: &[String], place: &str, why: &str| {
            assert!(
                notes.iter().any(|n| n.contains(place) && n.contains(why)),
                "{place}: {notes:?}"
            );
        };
        // The whole home writable: every place planted.
        link(&sock, &home.join(".fonts"));
        link(&sock, &home.join(".config/fontconfig"));
        link(&outside, &home.join(".local/share/fonts"));
        link(&sock, &home.join("shared/ro"));
        link(&outside, &home.join("shared/rw"));
        let mut p = full_rw();
        p.filesystem.custom_read = vec![st(&home.join("shared/ro"))];
        p.filesystem.custom_write = vec![st(&home.join("shared/rw"))];
        let ctx = ctx_for(&p, &home);
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            !cmd.args.iter().any(|a| a.starts_with(&st(&sock))),
            "{:?}",
            cmd.args
        );
        assert!(
            !cmd.args.iter().any(|a| *a == st(&outside)),
            "{:?}",
            cmd.args
        );
        // A planted link to the sockets gets the note that names them,
        // with no way out; one to a folder the app is not shown, the note
        // for a planted link.
        let listen = "where programs outside the sandbox listen";
        let sock_at = format!("(a link to {}, {listen})", sock.display());
        for (place, why) in [
            ("~/.fonts".to_string(), sock_at.as_str()),
            ("~/.config/fontconfig".to_string(), sock_at.as_str()),
            (
                "~/.local/share/fonts".to_string(),
                &*format!("~/.local/share/fonts (a link to {})", outside.display()),
            ),
            (st(&home.join("shared/ro")), listen),
            (st(&home.join("shared/rw")), "may have made that link"),
        ] {
            said(&cmd.notes, &place, why);
            if why.contains(listen) {
                assert!(
                    !cmd.notes
                        .iter()
                        .any(|n| n.contains(&place) && n.contains("may have made that link")),
                    "{place}: {:?}",
                    cmd.notes
                );
            }
        }
        assert!(!Views::of(&ctx).visible(&sock.join("x")));
        assert!(!Views::of(&ctx).visible(&outside.join("x")));
        assert!(shown_extra_folders(&ctx).is_empty());

        // The theme files without the whole home: a writable `~/.config`
        // holds the planted link.
        let mut p = PermissionSet::strict_gui();
        p.advanced.host_themes = true;
        p.filesystem.custom_write = vec![st(&home.join(".config"))];
        link(&outside, &home.join(".config/gtk-3.0"));
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        assert!(
            !cmd.args.iter().any(|a| *a == st(&outside)),
            "{:?}",
            cmd.args
        );
        said(
            &cmd.notes,
            &format!("~/.config/gtk-3.0 (a link to {})", outside.display()),
            "SAM does not follow such a link",
        );

        // A private home: the app cannot change the home, yet a link made
        // there by someone else is not followed: to the sockets, to the
        // keys, or to an ordinary folder.
        let private = PermissionSet::strict_gui();
        let fonts = home.join(".fonts");
        let bound = |ctx: &LaunchContext| {
            let a = args_of(ctx);
            has_seq(&a, &["--ro-bind-try", &st(&fonts), &st(&fonts)])
        };
        link(&sock, &fonts);
        let cmd = Bubblewrap.build(&ctx_for(&private, &home)).unwrap();
        assert!(!bound(&ctx_for(&private, &home)), "{:?}", cmd.args);
        said(&cmd.notes, "~/.fonts", &sock_at);
        link(&home.join(".ssh"), &fonts);
        let cmd = Bubblewrap.build(&ctx_for(&private, &home)).unwrap();
        assert!(!bound(&ctx_for(&private, &home)), "{:?}", cmd.args);
        said(
            &cmd.notes,
            "~/.fonts (a link to ~/.ssh)",
            "SAM does not follow",
        );
        link(&outside, &fonts);
        let cmd = Bubblewrap.build(&ctx_for(&private, &home)).unwrap();
        assert!(!bound(&ctx_for(&private, &home)), "{:?}", cmd.args);
        said(
            &cmd.notes,
            &format!("~/.fonts (a link to {})", outside.display()),
            "If you made the link yourself, keeping the real files at that place lets SAM show them.",
        );
        // An extra folder named by its link to the sockets, in a private
        // home: left out, the start says why.
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_read = vec![st(&home.join("shared/ro"))];
        let ctx = ctx_for(&p, &home);
        let cmd = Bubblewrap.build(&ctx).unwrap();
        assert!(
            !cmd.args.iter().any(|a| a.starts_with(&st(&sock))),
            "{:?}",
            cmd.args
        );
        said(
            &cmd.notes,
            &st(&home.join("shared/ro")),
            "where programs outside the sandbox listen",
        );
        assert!(!Views::of(&ctx).visible(&sock));

        // With the whole home writable, a link that stays in the home is
        // not bound at `~/.fonts`; the place it leads to stays read-only
        // where the home shows it, and the note says so, with no advice:
        // the home shows the place anyway.
        link(&home.join("myfonts"), &fonts);
        let ctx = ctx_for(&full_rw(), &home);
        let cmd = Bubblewrap.build(&ctx).unwrap();
        let mine = st(&home.join("myfonts"));
        assert!(
            has_seq(&cmd.args, &["--ro-bind-try", &mine, &mine]),
            "{:?}",
            cmd.args
        );
        assert!(
            !has_seq(&cmd.args, &["--ro-bind-try", &st(&fonts), &st(&fonts)]),
            "{:?}",
            cmd.args
        );
        let note = link_note(&cmd.notes, ".fonts").expect("the note names ~/.fonts");
        assert!(
            note.contains("~/.fonts (a link to ~/myfonts)")
                && note.contains("SAM keeps ~/myfonts read-only")
                && !note.contains("If you made the link yourself"),
            "{note}"
        );
    }
    /// GNU Stow and similar tools keep the font and theme settings as
    /// links (`~/.config/fontconfig` a relative link to
    /// `../dotfiles/fontconfig`, `~/.config/gtk-3.0` an absolute one), or
    /// fold a whole `~/.config` into one link. SAM binds none of them on
    /// its own, nor where they lead, and says so in one note that names
    /// each link and where it leads: a folded `~/.config` once, with only
    /// the places behind it that exist, and a link that leads nowhere as
    /// it says. Where a writable grant shows the place such a link leads
    /// to, that place stays read-only there.
    #[test]
    fn a_stow_style_link_binds_no_font_or_theme_place_and_says_so_once() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        for d in ["dotfiles/fontconfig", "dotfiles/gtk-3.0", ".config"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink("../dotfiles/fontconfig", home.join(".config/fontconfig"))
            .unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/gtk-3.0"), home.join(".config/gtk-3.0"))
            .unwrap();
        let mut p = PermissionSet::strict_gui();
        p.advanced.host_themes = true;
        let linked = |cmd: &SandboxCommand| -> Vec<String> {
            cmd.notes
                .iter()
                .filter(|n| n.contains("SAM does not follow such a link"))
                .cloned()
                .collect()
        };
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        for at in [
            ".config/fontconfig",
            ".config/gtk-3.0",
            "dotfiles/fontconfig",
            "dotfiles/gtk-3.0",
        ] {
            let at = st(&home.join(at));
            assert!(
                !cmd.args.iter().any(|a| a.starts_with(&at)),
                "{at} never bound: {:?}",
                cmd.args
            );
        }
        let notes = linked(&cmd);
        assert_eq!(notes.len(), 1, "{:?}", cmd.notes);
        assert!(
            notes[0].contains("~/.config/fontconfig (a link to ~/dotfiles/fontconfig); ~/.config/gtk-3.0 (a link to ~/dotfiles/gtk-3.0)")
                && notes[0].contains("If you made the link yourself"),
            "{}",
            notes[0]
        );
        // `~/.config` folded into one link: named once, with the places
        // behind it that exist.
        fs::remove_file(home.join(".config/fontconfig")).unwrap();
        fs::remove_file(home.join(".config/gtk-3.0")).unwrap();
        fs::remove_dir(home.join(".config")).unwrap();
        fs::create_dir_all(home.join("dotfiles/config/fontconfig")).unwrap();
        std::os::unix::fs::symlink("dotfiles/config", home.join(".config")).unwrap();
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        let notes = linked(&cmd);
        assert_eq!(notes.len(), 1, "{:?}", cmd.notes);
        assert!(
            notes[0].contains(
                "SAM does not bind ~/.config/fontconfig (behind ~/.config, a link to ~/dotfiles/config) for this app"
            ) && notes[0].matches("~/.config").count() == 2,
            "{}",
            notes[0]
        );
        let behind = st(&home.join("dotfiles/config/fontconfig"));
        assert!(
            !cmd.args.contains(&behind),
            "{behind} never bound: {:?}",
            cmd.args
        );
        // A `~/.fonts` that leads nowhere now (a second disk not mounted).
        let gone = base.join("disk/fonts");
        std::os::unix::fs::symlink(&gone, home.join(".fonts")).unwrap();
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        let notes = linked(&cmd);
        assert_eq!(notes.len(), 1, "{:?}", cmd.notes);
        assert!(
            notes[0].starts_with(&format!(
                "SAM does not bind ~/.fonts (a link to {}, which leads nowhere now); ~/.config/fontconfig",
                gone.display()
            )),
            "{}",
            notes[0]
        );
        // Where a writable grant shows the place such a link leads to,
        // that place stays read-only there, strictly inside the grant: an
        // extra writable `~/.config` you name through its link (bound at
        // `~/dotfiles/config`), and the whole home writable when it is
        // kept behind a link and `~/.config` names the home's real place
        // (`/data/u/dots/config`), where the app reaches it under the
        // home's name.
        let mut q = PermissionSet::strict_gui();
        q.filesystem.custom_write = vec![st(&home.join(".config"))];
        let cmd = Bubblewrap.build(&ctx_for(&q, &home)).unwrap();
        let grant = st(&home.join("dotfiles/config"));
        let write = at_seq(&cmd.args, &["--bind-try", &grant, &grant]);
        let ro = at_seq(&cmd.args, &["--ro-bind-try", &behind, &behind]);
        assert!(
            !write.is_empty() && ro.last() > write.last(),
            "{behind} read-only after {grant}: {:?}",
            cmd.args
        );
        assert!(
            linked(&cmd)[0].contains("SAM keeps ~/dotfiles/config/fontconfig read-only"),
            "{:?}",
            cmd.notes
        );
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let (real, named) = (base.join("data/u"), base.join("home/u"));
        fs::create_dir_all(real.join("dots/config/fontconfig")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(real.join("dots/config"), real.join(".config")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let cmd = Bubblewrap.build(&ctx_for(&full_rw(), &named)).unwrap();
        let at = st(&named.join("dots/config/fontconfig"));
        assert!(
            has_seq(&cmd.args, &["--ro-bind-try", &at, &at]),
            "{at} read-only: {:?}",
            cmd.args
        );
        let beside = st(&real.join("dots/config/fontconfig"));
        assert!(!cmd.args.contains(&beside), "{:?}", cmd.args);
    }

    /// A home kept behind a link (`/home/u` a link to `/data/u`, as
    /// Fedora Atomic's `/home` a link to `/var/home`) keeps its fonts: the
    /// link that holds the home is not one below it, so SAM binds the real
    /// font folders read-only under the home's name, in a private home and
    /// with the whole home, and says nothing about links.
    #[test]
    fn a_home_kept_behind_a_link_keeps_its_fonts() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        let places = [".fonts", ".local/share/fonts", ".config/fontconfig"];
        for d in places {
            fs::create_dir_all(real.join(d)).unwrap();
        }
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        for p in [PermissionSet::strict_gui(), full_rw()] {
            let cmd = Bubblewrap.build(&ctx_for(&p, &named)).unwrap();
            for rel in places {
                let at = st(&named.join(rel));
                assert!(
                    has_seq(&cmd.args, &["--ro-bind-try", &at, &at]),
                    "home {}: ~/{rel} bound read-only: {:?}",
                    p.filesystem.home,
                    cmd.args
                );
                assert!(!own_note(&cmd.notes, rel), "{:?}", cmd.notes);
            }
        }
    }

    /// A link at a guarded name never knocks out the read-only bind of the
    /// fonts settings where a grant shows them: in a private home with an
    /// extra writable `~/.config`, `~/.config/vivaldi` made a link to
    /// `~/.config/fontconfig`; in a private home `~/.aws` made a link to
    /// the home (a check of where guarded links lead, at or around the
    /// font places, left them all out); with the whole home writable, the
    /// same. And with the home kept behind a link (`/home/u` a link to
    /// `/data/u`), an extra writable `~/.config` is recorded at its real
    /// place `/data/u/.config`: the fonts settings are bound read-only
    /// there too, where that grant shows them (bound at their name only,
    /// they stayed writable there), with or without the planted link; at
    /// their name, which the private home shows anew, only without it.
    #[test]
    fn a_protected_link_never_knocks_out_the_read_only_font_settings() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let places = [".fonts", ".local/share/fonts", ".config/fontconfig"];
        // (a) The extra writable `~/.config` in a private home.
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in places {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(
            home.join(".config/fontconfig"),
            home.join(".config/vivaldi"),
        )
        .unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.hidden_files = true;
        p.filesystem.custom_write = vec![st(&home.join(".config"))];
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        let (config, at) = (
            st(&home.join(".config")),
            st(&home.join(".config/fontconfig")),
        );
        let write = at_seq(&cmd.args, &["--bind-try", &config, &config]);
        let ro = at_seq(&cmd.args, &["--ro-bind-try", &at, &at]);
        assert!(
            !write.is_empty() && ro.last() > write.last(),
            "{:?}",
            cmd.args
        );
        assert!(
            !own_note(&cmd.notes, ".config/fontconfig"),
            "{:?}",
            cmd.notes
        );
        fs::remove_file(home.join(".config/vivaldi")).unwrap();
        // (b), (c) `~/.aws` a link to the home, private and whole home.
        std::os::unix::fs::symlink(&home, home.join(".aws")).unwrap();
        let mut private = PermissionSet::strict_gui();
        private.filesystem.hidden_files = true;
        let mut whole = full_rw();
        whole.filesystem.hidden_files = true;
        for p in [private, whole] {
            let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
            for rel in places {
                let at = st(&home.join(rel));
                assert!(
                    has_seq(&cmd.args, &["--ro-bind-try", &at, &at]),
                    "home {}: ~/{rel}: {:?}",
                    p.filesystem.home,
                    cmd.args
                );
                assert!(!own_note(&cmd.notes, rel), "{:?}", cmd.notes);
            }
        }
        // (d) The home kept behind a link.
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        fs::create_dir_all(real.join(".config/fontconfig")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.hidden_files = true;
        p.filesystem.custom_write = vec![st(&named.join(".config"))];
        for planted in [false, true] {
            if planted {
                std::os::unix::fs::symlink(
                    named.join(".config/fontconfig"),
                    real.join(".config/vivaldi"),
                )
                .unwrap();
            }
            let cmd = Bubblewrap.build(&ctx_for(&p, &named)).unwrap();
            let config = st(&real.join(".config"));
            let write = at_seq(&cmd.args, &["--bind-try", &config, &config]);
            assert!(!write.is_empty(), "{:?}", cmd.args);
            let at = st(&real.join(".config/fontconfig"));
            let ro = at_seq(&cmd.args, &["--ro-bind-try", &at, &at]);
            assert!(
                ro.last() > write.last(),
                "planted {planted}: {at} bound read-only after {config}: {:?}",
                cmd.args
            );
            // At the home's name, in the private home, the bind is one of
            // its own that shows the place anew: only where no guarded
            // link leads into it, and the start says why.
            let at = st(&named.join(".config/fontconfig"));
            let ro = at_seq(&cmd.args, &["--ro-bind-try", &at, &at]);
            assert_eq!(
                ro.is_empty(),
                planted,
                "planted {planted}: {at}: {:?}",
                cmd.args
            );
            assert!(
                planted || ro.last() > write.last(),
                "{at} bound read-only after {config}: {:?}",
                cmd.args
            );
            assert_eq!(
                own_note(&cmd.notes, ".config/fontconfig"),
                planted,
                "{:?}",
                cmd.notes
            );
        }
    }

    /// A grant that shows a folder above a home kept behind a link (an
    /// extra read-only folder holding `/home/u`, a link to `/data/u`)
    /// shows the fonts only through that link, which leads out of what the
    /// sandbox shows: SAM binds no font place there, neither at the
    /// home's real place beside the grants nor through the link, which
    /// Bubblewrap refuses (as with `~/.config` a link, SB-6), and the start
    /// is built.
    #[test]
    fn a_grant_above_a_home_kept_behind_a_link_binds_no_font_place_beside_it() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        fs::create_dir_all(real.join(".fonts")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_read = vec![st(&base.join("home"))];
        let cmd = Bubblewrap.build(&ctx_for(&p, &named)).unwrap();
        for at in [real.join(".fonts"), named.join(".fonts")] {
            let at = st(&at);
            assert!(!cmd.args.contains(&at), "{at} not bound: {:?}", cmd.args);
        }
        assert!(!own_note(&cmd.notes, ".fonts"), "{:?}", cmd.notes);
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`), a
    /// private home and an extra `~/.config`, read-only or writable, that
    /// grant is recorded at `/data/u/.config`, where the home's protections
    /// mask a credential kept as a link into the font settings
    /// (`~/.git-credentials` a link to `~/.config/fontconfig/gc`). A second
    /// bind of the font settings at the home's name in the private home was
    /// a mount of its own that no mask reached, so the app read the
    /// credential at `~/.config/fontconfig/gc`. Now SAM binds the settings
    /// only where the grant shows them, and the start says why. Without the
    /// link they are bound at the home's name too.
    #[test]
    fn a_font_place_holding_a_credential_is_bound_only_where_a_grant_shows_it() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        fs::create_dir_all(real.join(".config/fontconfig")).unwrap();
        fs::write(real.join(".config/fontconfig/gc"), "secret").unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        let at_real = st(&real.join(".config/fontconfig"));
        let at_name = st(&named.join(".config/fontconfig"));
        let cred = real.join(".git-credentials");
        for writable in [false, true] {
            let mut p = PermissionSet::strict_gui();
            let config = vec![st(&named.join(".config"))];
            if writable {
                p.filesystem.custom_write = config;
            } else {
                p.filesystem.custom_read = config;
            }
            for linked in [true, false] {
                if linked {
                    std::os::unix::fs::symlink(named.join(".config/fontconfig/gc"), &cred).unwrap();
                }
                let cmd = Bubblewrap.build(&ctx_for(&p, &named)).unwrap();
                let case = format!("writable {writable}, linked {linked}");
                assert!(
                    has_seq(&cmd.args, &["--ro-bind-try", &at_real, &at_real]),
                    "{case}: bound where the grant shows it: {:?}",
                    cmd.args
                );
                assert_eq!(
                    has_seq(&cmd.args, &["--ro-bind-try", &at_name, &at_name]),
                    !linked,
                    "{case}: bound at the home's name: {:?}",
                    cmd.args
                );
                assert_eq!(
                    cmd.notes.iter().any(|n| n.contains(
                        "SAM does not bind ~/.config/fontconfig for this app on its own because it holds"
                    )),
                    linked,
                    "{case}: {:?}",
                    cmd.notes
                );
                if linked {
                    fs::remove_file(&cred).unwrap();
                }
            }
        }
    }

    /// A link at a font place whose target lies inside a writable grant, by
    /// a name that is not valid text, never stops the start: anyone who can
    /// write next to the target (another app with the whole home writable)
    /// could plant `~/.fonts` as a link to `~/fonts\xff` and so stop every
    /// later start of every app with such a grant. SAM makes no read-only
    /// bind there, names the link in its one note, as every other skipped
    /// link, and neither the start nor the app page says it keeps the
    /// target read-only. Both with the home read-only and `~/dotfiles`
    /// writable, and with the whole home writable. The control: by a name
    /// that is text, the target is bound read-only and the note says so.
    #[test]
    fn a_link_target_whose_name_is_not_text_is_only_named_and_the_start_runs() {
        use std::os::unix::ffi::OsStrExt;
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        let mut ro_home = PermissionSet::strict_gui();
        ro_home.filesystem.home = true;
        ro_home.filesystem.home_access = Access::Ro;
        ro_home.filesystem.custom_write = vec![st(&home.join("dotfiles"))];
        let mut rw_home = PermissionSet::strict_gui();
        rw_home.filesystem.home = true;
        rw_home.filesystem.home_access = Access::Rw;
        fs::create_dir_all(home.join(".config")).unwrap();
        let cases: [(&str, &PermissionSet, &str, &str); 2] = [
            ("read-only home", &ro_home, ".config/fontconfig", "dotfiles"),
            ("whole home writable", &rw_home, ".fonts", ""),
        ];
        for (case, p, rel, dir) in cases {
            let link = home.join(rel);
            for name in [&b"font\xffs"[..], b"fonts"] {
                let name = std::ffi::OsStr::from_bytes(name);
                let target = home.join(dir).join(name);
                fs::create_dir_all(&target).unwrap();
                let _ = fs::remove_file(&link);
                std::os::unix::fs::symlink(&target, &link).unwrap();
                let text = name.to_str().is_some();
                let case = format!("{case}, name is text {text}");
                let ctx = ctx_for(p, &home);
                let cmd = Bubblewrap
                    .build(&ctx)
                    .unwrap_or_else(|e| panic!("{case}: the start runs: {e}"));
                let shown = st(&target);
                assert_eq!(
                    has_seq(&cmd.args, &["--ro-bind-try", &shown, &shown]),
                    text,
                    "{case}: the target bound read-only: {:?}",
                    cmd.args
                );
                let at = format!("SAM does not bind ~/{rel} (a link to ");
                let note = cmd
                    .notes
                    .iter()
                    .find(|n| n.contains(&at))
                    .unwrap_or_else(|| panic!("{case}: the note names the link: {:?}", cmd.notes));
                let keeps = note.contains("read-only where the app's other folders show them");
                assert_eq!(keeps, text, "{case}: the note: {note}");
                let page = sam_core::places::own_place_links_note_from_settings(
                    p,
                    &ctx.host,
                    &sams_folders(&ctx),
                    &this_start(&ctx),
                )
                .unwrap_or_else(|| panic!("{case}: the page names the link"));
                assert!(page.contains(&at), "{case}: the page: {page}");
                assert_eq!(
                    page.contains("read-only where the app's other folders show them"),
                    text,
                    "{case}: the page: {page}"
                );
                fs::remove_file(&link).unwrap();
            }
        }
    }

    /// The file chooser's bookmarks and servers are masked only below a
    /// theme folder SAM binds: below `~/.config/gtk-3.0` kept as a link
    /// (dotfiles), which SAM does not bind, the mask followed the link and
    /// made an empty file in the sandbox's home, or in a private home kept
    /// on disk. Below a real theme folder the mask stays.
    #[test]
    fn theme_private_files_are_masked_only_below_a_bound_theme_folder() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["dots/gtk", ".config/gtk-4.0"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("dots/gtk/bookmarks"), "file:///home\n").unwrap();
        fs::write(home.join(".config/gtk-4.0/bookmarks"), "file:///home\n").unwrap();
        std::os::unix::fs::symlink(home.join("dots/gtk"), home.join(".config/gtk-3.0")).unwrap();
        let mut p = PermissionSet::strict_gui();
        p.advanced.host_themes = true;
        let cmd = Bubblewrap.build(&ctx_for(&p, &home)).unwrap();
        let linked = st(&home.join(".config/gtk-3.0/bookmarks"));
        assert!(
            !cmd.args.contains(&linked),
            "{linked} not masked: {:?}",
            cmd.args
        );
        let real = st(&home.join(".config/gtk-4.0/bookmarks"));
        assert!(
            has_seq(&cmd.args, &["--ro-bind", "/dev/null", &real]),
            "{real} masked: {:?}",
            cmd.args
        );
    }

    /// The app page and the sandbox check judge SAM's own binds from the
    /// settings alone ([`sam_core::places::GrantsShown`]): for every
    /// setting here, whether a grant shows a place, and whether SAM keeps a
    /// linked font place's target read-only, is the answer the sandbox
    /// gives ([`Views::base`]). Settings: a private home, the whole home
    /// writable and read-only, a home kept behind a link with an extra
    /// folder written by its name and by its real place, an extra folder
    /// the app may have planted as a link, and a user folder the sandbox
    /// refuses.
    #[test]
    fn the_page_and_the_sandbox_judge_own_binds_alike() {
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let real = base.join("data/u");
        let named = base.join("home/u");
        let outside = base.join("outside");
        for d in [
            ".fonts",
            ".config/fontconfig",
            ".local/share/fonts",
            "dotfiles/fontconfig",
            "Sync",
        ] {
            fs::create_dir_all(real.join(d)).unwrap();
        }
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(&real, &named).unwrap();
        std::os::unix::fs::symlink(&outside, real.join("shared")).unwrap();
        std::os::unix::fs::symlink(&outside, real.join("Sync/Documents")).unwrap();
        let ro_home = {
            let mut p = full_rw();
            p.filesystem.home_access = Access::Ro;
            p
        };
        let mut cases: Vec<(&str, PermissionSet)> = vec![
            ("private", PermissionSet::strict_gui()),
            ("whole home writable", full_rw()),
            ("whole home read-only", ro_home.clone()),
        ];
        let mut by_name = PermissionSet::strict_gui();
        by_name.filesystem.custom_write = vec![st(&named.join(".config"))];
        cases.push(("extra writable by name", by_name));
        let mut by_real = ro_home.clone();
        by_real.filesystem.custom_write = vec![st(&real.join("dotfiles"))];
        by_real.filesystem.custom_read = vec![st(&real.join(".local"))];
        cases.push(("extra folders by real place", by_real));
        let mut planted = full_rw();
        planted.filesystem.custom_read = vec![st(&named.join("shared"))];
        cases.push(("planted extra folder", planted));
        let mut refused = PermissionSet::strict_gui();
        refused.filesystem.custom_write = vec![st(&named.join("Sync"))];
        refused.filesystem.documents = Access::Ro;
        cases.push(("refused user folder", refused));
        // Also a grant's own place and the home itself, which SAM never
        // keeps read-only for a link.
        let probes: Vec<PathBuf> = [
            ".fonts",
            ".config/fontconfig",
            ".local/share/fonts",
            "dotfiles/fontconfig",
            "dotfiles",
            "Sync/Documents",
            "shared",
            "",
        ]
        .iter()
        .flat_map(|rel| [named.join(rel), real.join(rel)])
        .chain([outside.clone()])
        .collect();
        for (case, p) in cases {
            let mut ctx = ctx_for(&p, &named);
            ctx.host
                .xdg_dirs
                .insert("documents".into(), named.join("Sync/Documents"));
            let views = Views::base(&ctx);
            let sams = sams_folders(&ctx);
            let page = sam_core::places::GrantsShown::of(&p, &ctx.host, &sams, &this_start(&ctx));
            for at in &probes {
                assert_eq!(
                    page.shows(at),
                    !views.seen_at(at).is_empty(),
                    "{case}: {} shown: {page:?} / {:?}",
                    at.display(),
                    views.grants
                );
                assert_eq!(
                    page.shows_at_name(at),
                    views.visible(at),
                    "{case}: {} shown at its name: {page:?} / {:?}",
                    at.display(),
                    views.grants
                );
                let target = resolve(at);
                assert_eq!(
                    page.keeps_read_only(&named, &target),
                    !views.read_only_targets(&named, &target).is_empty(),
                    "{case}: {} kept read-only",
                    target.display()
                );
            }
        }
    }

    /// With the home read-only and Downloads writable, an extra writable
    /// folder in Downloads not made yet is not bound; the app makes it a
    /// link to the home, and the next start bound the whole home writable
    /// over its read-only bind. Now it is left out, and the start says why,
    /// as a writable folder left out: the read-only home still shows the
    /// place, so the note never says the app is not shown it. One the app
    /// makes a link to a writable user folder is still shown.
    #[test]
    fn a_planted_link_never_makes_a_read_only_home_writable() {
        let t = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(t.path()).unwrap().join("home");
        for d in ["Downloads", "Documents/sub"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let out = home.join("Downloads/out");
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        p.filesystem.downloads = Access::Rw;
        p.filesystem.documents = Access::Rw;
        p.filesystem.custom_write = vec![st(&out)];
        let ctx = |p: &PermissionSet| {
            let mut c = ctx_for(p, &home);
            c.host
                .xdg_dirs
                .insert("downloads".into(), home.join("Downloads"));
            c.host
                .xdg_dirs
                .insert("documents".into(), home.join("Documents"));
            c
        };
        let h = st(&home);
        std::os::unix::fs::symlink(&home, &out).unwrap();
        let c = ctx(&p);
        let cmd = Bubblewrap.build(&c).unwrap();
        // The read-only home, rebuilt and made read-only.
        assert!(has_seq(&cmd.args, &["--tmpfs", &h]), "{:?}", cmd.args);
        assert!(has_seq(&cmd.args, &["--remount-ro", &h]), "{:?}", cmd.args);
        assert!(
            !has_seq(&cmd.args, &["--bind-try", &h, &h]),
            "the read-only home was bound writable: {:?}",
            cmd.args
        );
        assert!(!Views::of(&c).writable(&home.join("notes.txt")));
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains(&st(&out)) && n.contains("may have made that link")),
            "{:?}",
            cmd.notes
        );
        assert!(
            cmd.notes.iter().any(|n| n.contains(&st(&out))
                && n.contains("leaves out the writable folder")
                && !n.contains("not shown otherwise")),
            "{:?}",
            cmd.notes
        );
        // Into a writable user folder: the folder shows it writable anyway.
        fs::remove_file(&out).unwrap();
        std::os::unix::fs::symlink(home.join("Documents/sub"), &out).unwrap();
        let cmd = Bubblewrap.build(&ctx(&p)).unwrap();
        assert!(
            !cmd.notes
                .iter()
                .any(|n| n.contains("may have made that link")),
            "{:?}",
            cmd.notes
        );
    }

    /// A user folder bound on its own never follows a link the app could
    /// have planted, nor one to where programs outside the sandbox listen:
    /// with `~/Sync` writable and Documents set to `~/Sync/Documents`, not
    /// made yet, the app made it a link to `/tmp/tmux-…`, and the next
    /// start bound the host's sockets over its own `/tmp`. Left out in a
    /// private home and as a writable folder in a read-only home; the start
    /// says why (for a writable folder as one left out writable, since a
    /// read-only home may still show the place), naming the danger and no
    /// way out, also where the link is one the app could have planted, and
    /// the views agree. A
    /// user folder you made a link in the home is still shown where it
    /// leads.
    #[test]
    fn a_user_folder_never_follows_a_planted_link() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let outside = base.join("outside");
        for d in [home.join("Sync"), outside.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        let sockets = tempfile::Builder::new()
            .prefix("tmux-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = sockets.path().to_path_buf();
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let docs = home.join("Sync/Documents");
        std::os::unix::fs::symlink(&sock, &docs).unwrap();
        let ctx = |p: &PermissionSet| {
            let mut c = ctx_for(p, &home);
            c.host.xdg_dirs.insert("documents".into(), docs.clone());
            c
        };
        let mut private = PermissionSet::strict_gui();
        private.filesystem.documents = Access::Ro;
        private.filesystem.custom_write = vec![st(&home.join("Sync"))];
        let mut read_only_home = private.clone();
        read_only_home.filesystem.home = true;
        read_only_home.filesystem.home_access = Access::Ro;
        read_only_home.filesystem.documents = Access::Rw;
        let mut private_rw = private.clone();
        private_rw.filesystem.documents = Access::Rw;
        for (p, says) in [
            (&private, "SAM leaves out the user folder"),
            (&read_only_home, "leaves out the writable user folder"),
            (&private_rw, "leaves out the writable user folder"),
        ] {
            let c = ctx(p);
            let cmd = Bubblewrap.build(&c).unwrap();
            assert!(
                !cmd.args.iter().any(|a| a.starts_with(&st(&sock))),
                "{:?}",
                cmd.args
            );
            // The note names the danger and gives no way out: the one for
            // a planted link says to set the folder to where it leads.
            assert!(
                cmd.notes.iter().any(|n| names(n, &docs)
                    && names(n, &sock)
                    && n.contains("where programs outside the sandbox listen")),
                "{:?}",
                cmd.notes
            );
            assert!(
                !cmd.notes.iter().any(|n| names(n, &docs)
                    && (n.contains("may have made that link") || n.contains("user-dirs.dirs"))),
                "{:?}",
                cmd.notes
            );
            assert!(
                cmd.notes
                    .iter()
                    .any(|n| names(n, &docs) && n.contains(says)),
                "{says}: {:?}",
                cmd.notes
            );
            assert!(!Views::of(&c).visible(&sock.join("default")));
            // The rule for links in a folder the app can change refuses it
            // as well, and so does the one for planted links; the reason
            // the start gives is the listening programs ([`user_dir`]).
            assert_eq!(
                sam_core::places::user_folder_link_the_app_can_change(
                    &c.permissions,
                    &c.host,
                    &docs
                ),
                Some(docs.clone())
            );
            assert!(matches!(
                user_dir(&c, "documents"),
                Err(NotShown::LeftOut(_, sam_core::places::LeftOut::HostServices(l))) if l == sock
            ));
        }
        // Not plantable by this app, but still the sockets.
        let mut only_docs = PermissionSet::strict_gui();
        only_docs.filesystem.documents = Access::Ro;
        let cmd = Bubblewrap.build(&ctx(&only_docs)).unwrap();
        assert!(
            !cmd.args.iter().any(|a| a.starts_with(&st(&sock))),
            "{:?}",
            cmd.args
        );
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains("where programs outside the sandbox listen")),
            "{:?}",
            cmd.notes
        );
        // The control: a link you made in the home, which the app cannot
        // change, to a folder outside it.
        fs::remove_file(&docs).unwrap();
        let mine = home.join("Documents");
        std::os::unix::fs::symlink(&outside, &mine).unwrap();
        let mut c = ctx_for(&only_docs, &home);
        c.host.xdg_dirs.insert("documents".into(), mine);
        let o = st(&outside);
        assert!(
            has_seq(&args_of(&c), &["--ro-bind-try", &o, &o]),
            "{:?}",
            args_of(&c)
        );
    }

    /// A scratch folder outside `/tmp` and `/var/tmp`, beside the test
    /// program: there a link's target is an ordinary folder, while
    /// anything in `/tmp` counts as a place where programs outside the
    /// sandbox listen ([`sam_core::places::leads_to_host_services`]).
    fn scratch() -> tempfile::TempDir {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("sandbox-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = fs::canonicalize(t.path()).unwrap();
        assert!(
            !real.starts_with("/tmp") && !real.starts_with("/var/tmp"),
            "the test program lies in a temp folder: {}",
            real.display()
        );
        t
    }

    /// A folder this start shows writable besides the permissions holds
    /// links the app may have made, as the start's plan counts it: a folder
    /// opened with the app while opened files are writable, and a writable
    /// bind of SAM's. In a private home, an extra read-only folder named
    /// by a link in such a folder to a folder the app is not shown is left
    /// out, and the start says why; opened read-only, or bound read-only
    /// by SAM, the folder holds no link of the app's.
    #[test]
    fn a_folder_this_start_shows_writable_holds_links_the_app_may_have_made() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let secret = base.join("secret");
        for d in [home.join("work"), secret.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        let planted = home.join("work/fonts");
        std::os::unix::fs::symlink(&secret, &planted).unwrap();
        let st = |p: &Path| p.to_string_lossy().into_owned();
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_read = vec![st(&planted)];
        let left_out = |p: &PermissionSet, opened: bool, bind: Option<bool>| {
            let mut c = ctx_for(p, &home);
            c.owd = home.clone();
            c.args = if opened {
                vec![st(&home.join("work"))]
            } else {
                Vec::new()
            };
            c.extra_binds = bind
                .map(|rw| vec![(home.join("work"), PathBuf::from("/run/x"), rw)])
                .unwrap_or_default();
            let cmd = Bubblewrap.build(&c).unwrap();
            let s = st(&secret);
            let bound = has_seq(&cmd.args, &["--ro-bind-try", &s, &s]);
            let said = cmd
                .notes
                .iter()
                .any(|n| n.contains(&st(&planted)) && n.contains("may have made that link"));
            assert_eq!(bound, !said, "{:?} {:?}", cmd.args, cmd.notes);
            said
        };
        assert!(!left_out(&p, false, None), "nothing the app can change");
        p.filesystem.opened_files = Access::Ro;
        assert!(!left_out(&p, true, None), "opened read-only");
        p.filesystem.opened_files = Access::Rw;
        assert!(left_out(&p, true, None), "opened writable");
        p.filesystem.opened_files = Access::Ro;
        assert!(!left_out(&p, false, Some(false)), "bound read-only by SAM");
        assert!(left_out(&p, false, Some(true)), "bound writable by SAM");
    }

    /// SAM's runtime folders hold the sockets of SAM's helpers for every
    /// running app (the D-Bus proxy, the sound relay): wherever they are,
    /// a link to them is not followed, whoever made it. In a private home,
    /// `~/.fonts` a link to the folder of another app's starts is left out
    /// with the note that programs outside the sandbox listen there.
    #[test]
    fn a_link_to_sams_runtime_folders_is_never_followed() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        let runtime = base.join("sam-run");
        for d in [
            home.clone(),
            runtime.join("other-app/l1"),
            runtime.join("app/l1"),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let fonts = home.join(".fonts");
        std::os::unix::fs::symlink(runtime.join("other-app"), &fonts).unwrap();
        let mut c = ctx_for(&PermissionSet::strict_gui(), &home);
        c.runtime_dir = runtime.join("app/l1");
        let cmd = Bubblewrap.build(&c).unwrap();
        let f = fonts.to_string_lossy().into_owned();
        assert!(
            !has_seq(&cmd.args, &["--ro-bind-try", &f, &f]),
            "{:?}",
            cmd.args
        );
        assert!(
            cmd.notes.iter().any(|n| n.contains("~/.fonts")
                && n.contains("where programs outside the sandbox listen")),
            "{:?}",
            cmd.notes
        );
    }

    /// SAM's runtime folders are this start's folder and the two above it,
    /// never a folder at the top of the computer: with the runtime base
    /// there (`XDG_RUNTIME_DIR=/` gives `/sam`, `SAM_RUNTIME_DIR=/srv`),
    /// counting `/usr` as one left out every extra folder that leads
    /// anywhere in it (`/usr/share`) as a place where programs outside the
    /// sandbox listen. Nor a folder that holds the home: the home is no
    /// such place.
    #[test]
    fn a_runtime_base_at_the_top_of_the_computer_never_counts_as_sams_runtime_folder() {
        let t = scratch();
        let base = fs::canonicalize(t.path()).unwrap();
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        let link = base.join("share-link");
        std::os::unix::fs::symlink("/usr/share", &link).unwrap();
        let link = link.to_string_lossy().into_owned();
        let mut c = ctx_for(&PermissionSet::strict_gui(), &home);
        c.runtime_dir = PathBuf::from("/usr/sam-app/l1");
        c.permissions.filesystem.custom_read = vec![link.clone()];
        assert_eq!(
            this_start(&c).sam_runtime,
            vec![
                PathBuf::from("/usr/sam-app/l1"),
                PathBuf::from("/usr/sam-app")
            ]
        );
        assert_eq!(read_grant_left_out(&c, &link), None);
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(
            !cmd.notes
                .iter()
                .any(|n| n.contains("where programs outside the sandbox listen")),
            "{:?}",
            cmd.notes
        );
        // The folders above this start's that hold the home are none either.
        let mut c = ctx_for(&PermissionSet::strict_gui(), "/srv/sam-run/app/h");
        c.runtime_dir = PathBuf::from("/srv/sam-run/app/l1");
        assert_eq!(
            this_start(&c).sam_runtime,
            vec![PathBuf::from("/srv/sam-run/app/l1")]
        );
    }
}

/// The record of the places SAM's helper checks before the app runs
/// ([`Args::bind_held`], [`checked_places`]).
#[cfg(test)]
mod checked_place_tests {
    use super::*;
    use sam_core::place_check::Expect;
    use sam_core::sandbox::{sample_context, CheckedPlace};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;

    /// The count a start of `c` takes ([`super::places_to_check`]), from a
    /// plan of its own that holds nothing yet, as before the preparation.
    fn places_to_check(c: &LaunchContext) -> usize {
        super::places_to_check(c, &StartPlan::decide(c, plan::Mode::Look))
    }

    /// Whether a start of `c` binds a place SAM's helper checks: the
    /// launcher's answer, from the count before the preparation.
    fn binds_checked_places(c: &LaunchContext) -> bool {
        places_to_check(c) > 0
    }

    /// [`Bubblewrap::build_with`] for `c` alone, from a plan of its own.
    fn build_counting(c: &LaunchContext) -> Result<(SandboxCommand, usize)> {
        Bubblewrap.build_with(c, &StartPlan::decide(c, plan::Mode::Look), true)
    }

    /// A scratch folder outside `/tmp`, beside the test program: anything
    /// in `/tmp` counts as a place where programs outside the sandbox
    /// listen, which a grant there would answer for instead.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("places-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let real = fs::canonicalize(t.path()).unwrap();
        assert!(!real.starts_with("/tmp"), "{}", real.display());
        (t, real)
    }

    /// A start in a private home at `home`, with no user folders. The home
    /// SAM keeps for the app is not made: a folder beside `home` that does
    /// not exist on any computer, so it is bound as before and not checked.
    /// No AppImage file either: a test that wants one opens it.
    fn start_in(home: &Path) -> LaunchContext {
        let mut c = sample_context();
        c.host.home = home.to_path_buf();
        c.host.xdg_dirs.clear();
        c.owd = home.to_path_buf();
        c.private_home = home.with_file_name("own-home-not-made");
        c.appimage = None;
        c
    }

    /// What SAM's helper must find at `p`: the mount of exactly the file
    /// or folder there now.
    fn as_found(p: &Path) -> CheckedPlace {
        let m = fs::symlink_metadata(p).unwrap();
        let fd = sam_core::place_check::open_no_link(p).unwrap();
        CheckedPlace {
            at: p.to_path_buf(),
            expect: Expect::MountOf {
                dev: m.dev(),
                ino: m.ino(),
            },
            filesystem: sam_core::place_check::filesystem_type(&fd).unwrap(),
            folder: m.is_dir(),
        }
    }

    /// Whether this process's descriptor `fd` is closed on exec.
    fn closed_on_exec(fd: i32) -> bool {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .map(|f| u64::from_str_radix(f.trim(), 8).unwrap())
            .unwrap();
        flags & 0o2000000 != 0
    }

    fn st(p: &Path) -> String {
        p.to_str().unwrap().to_string()
    }

    fn has_seq(v: &[String], seq: &[&str]) -> bool {
        v.windows(seq.len())
            .any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
    }

    /// Every extra writable folder SAM binds (writable, and read-only for a
    /// start place) and every file and folder opened with the app is
    /// recorded for SAM's helper with what SAM found when it bound it:
    /// device and inode of exactly that file or folder, its filesystem and
    /// whether it is a folder, in the order Bubblewrap mounts them. Each
    /// is bound as before, and SAM holds one handle per record, closed on
    /// exec, so no program SAM starts gets one. Whether a start binds such
    /// a place, and how many, is known before the command is built, for
    /// SAM's helper and for the number of files SAM may hold open.
    #[test]
    fn each_judged_bind_is_recorded_with_what_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in ["work", ".config/autostart", "proj"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("notes.txt"), "n").unwrap();
        let mut c = start_in(&home);
        assert!(!binds_checked_places(&c), "nothing to check yet");
        assert!(Bubblewrap.build(&c).unwrap().checked_places.is_empty());
        c.permissions.filesystem.custom_write = vec![st(&home.join("work"))];
        assert!(binds_checked_places(&c), "an extra writable folder");
        // A start place granted writable is bound read-only, and checked.
        c.permissions.filesystem.custom_write = vec![st(&home.join(".config/autostart"))];
        assert!(
            binds_checked_places(&c),
            "an extra writable folder shown read-only"
        );
        assert_eq!(Bubblewrap.build(&c).unwrap().checked_places.len(), 1);
        c.permissions.filesystem.custom_write = vec![];
        c.permissions.filesystem.opened_files = Access::Ro;
        c.args = vec![st(&home.join("notes.txt"))];
        assert!(binds_checked_places(&c), "a file opened with the app");
        c.permissions.filesystem.custom_write =
            vec![st(&home.join("work")), st(&home.join(".config/autostart"))];
        c.args = vec![st(&home.join("notes.txt")), st(&home.join("proj"))];
        assert_eq!(places_to_check(&c), 4, "one handle per place");
        let cmd = Bubblewrap.build(&c).unwrap();
        let a = &cmd.args;
        let (work, autostart, notes, proj) = (
            home.join("work"),
            home.join(".config/autostart"),
            home.join("notes.txt"),
            home.join("proj"),
        );
        for (op, p) in [
            ("--bind-try", &work),
            ("--ro-bind-try", &autostart),
            ("--ro-bind-try", &notes),
            ("--ro-bind-try", &proj),
        ] {
            assert!(has_seq(a, &[op, &st(p), &st(p)]), "{op} {p:?}: {a:?}");
        }
        // In the order Bubblewrap mounts them: by depth, then as given.
        assert_eq!(
            cmd.checked_places,
            vec![
                as_found(&work),
                as_found(&notes),
                as_found(&proj),
                as_found(&autostart),
            ]
        );
        assert!(cmd.checked_places[0].folder && !cmd.checked_places[1].folder);
        assert_ne!(cmd.checked_places[0].filesystem, 0);
        let held = cmd.held.numbers();
        assert_eq!(held.len(), cmd.checked_places.len());
        for (fd, place) in held.iter().zip(&cmd.checked_places) {
            assert!(closed_on_exec(*fd), "{}", place.at.display());
            assert_eq!(
                fs::read_link(format!("/proc/self/fd/{fd}")).unwrap(),
                place.at,
                "the handle is the place's own"
            );
        }
        // A copy of the command shares the handles; they close with the
        // last copy.
        let copy = cmd.clone();
        drop(cmd);
        for fd in &held {
            assert!(Path::new(&format!("/proc/self/fd/{fd}")).exists());
        }
        drop(copy);
    }

    /// A handle of a test file, for records made by hand.
    fn handle(root: &Path) -> OwnedFd {
        sam_core::place_check::open_no_link(root).unwrap()
    }

    fn held_at(root: &Path, at: &str) -> Mount {
        Mount {
            at: PathBuf::from(at),
            onto_itself: true,
            shows: Shows::Computer,
            held: Some(Held {
                place: CheckedPlace {
                    at: PathBuf::from(at),
                    expect: Expect::MountOf { dev: 1, ino: 2 },
                    filesystem: 0,
                    folder: true,
                },
                handle: Some(handle(root)),
            }),
            cover: None,
        }
    }

    fn mount_at(at: &str, onto_itself: bool) -> Mount {
        Mount {
            at: PathBuf::from(at),
            onto_itself,
            shows: Shows::Computer,
            held: None,
            cover: None,
        }
    }

    fn recorded(mounts: Vec<Mount>) -> Vec<String> {
        let (places, handles) = checked_places(mounts);
        assert_eq!(places.len(), handles.len());
        places.iter().map(|p| st(&p.at)).collect()
    }

    /// A judged place is checked only where the app reaches it through its
    /// own mount, once: a later mount at a folder above it hides it, a
    /// later mount at its place replaces it (of two judged binds at one
    /// place the last one counts), and only a later bind of the same place
    /// onto itself (a pin, a lock) leaves it as it is. A mount below it or
    /// beside it changes nothing. In a real start: a folder that is both an
    /// extra writable folder and opened with the app is checked once, and
    /// the person's own Bubblewrap arguments count like SAM's.
    #[test]
    fn a_place_covered_by_a_later_mount_is_checked_only_once() {
        let (_t, root) = scratch();
        let r = &root;
        assert_eq!(
            recorded(vec![held_at(r, "/h/work"), held_at(r, "/h/work")]),
            vec!["/h/work"]
        );
        let (places, _) = checked_places(vec![
            held_at(r, "/h/work"),
            Mount {
                held: Some(Held {
                    place: CheckedPlace {
                        at: "/h/work".into(),
                        expect: Expect::MountOf { dev: 7, ino: 8 },
                        filesystem: 0,
                        folder: true,
                    },
                    handle: Some(handle(r)),
                }),
                ..mount_at("/h/work", true)
            },
        ]);
        assert_eq!(
            places[0].expect,
            Expect::MountOf { dev: 7, ino: 8 },
            "the last"
        );
        for (later, kept) in [
            (mount_at("/h", false), false),
            (mount_at("/h", true), false),
            (mount_at("/h/work", true), true),
            (mount_at("/h/work", false), false),
            (mount_at("/h/work/deeper", false), true),
            (mount_at("/h/workshop", false), true),
            (mount_at("/other", true), true),
        ] {
            let what = format!("{} {}", later.at.display(), later.onto_itself);
            let got = recorded(vec![held_at(r, "/h/work"), later]);
            assert_eq!(!got.is_empty(), kept, "{what}");
        }
        // Earlier mounts never cover it.
        assert_eq!(
            recorded(vec![mount_at("/h", false), held_at(r, "/h/work")]),
            vec!["/h/work"]
        );

        let home = root.join("home");
        fs::create_dir_all(home.join("work/sub")).unwrap();
        let work = st(&home.join("work"));
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_write = vec![work.clone()];
        c.permissions.filesystem.opened_files = Access::Rw;
        c.args = vec![work.clone()];
        let cmd = Bubblewrap.build(&c).unwrap();
        assert_eq!(
            cmd.checked_places,
            vec![as_found(&home.join("work"))],
            "{:?}",
            cmd.args
        );
        assert_eq!(cmd.held.len(), 1);
        let raw = |words: &[&str]| -> Vec<CheckedPlace> {
            let mut c = c.clone();
            c.permissions.advanced.extra_bwrap_args = words.iter().map(|w| w.to_string()).collect();
            Bubblewrap.build(&c).unwrap().checked_places
        };
        let above = st(&home);
        assert!(
            raw(&["--tmpfs", &above]).is_empty(),
            "covered by the person's own"
        );
        assert!(raw(&["--ro-bind", "/usr", &work]).is_empty(), "replaced");
        assert_eq!(
            raw(&["--bind", &work, &work]).len(),
            1,
            "the same place again"
        );
        let deeper = st(&home.join("work/sub"));
        assert_eq!(raw(&["--tmpfs", &deeper, "--dir", &above]).len(), 1);
    }

    /// SAM binds a judged place only as it judged it: reached through a
    /// link now (at the place or on its way), it is not bound, and the
    /// start stops naming it; one that is not there, or a link that leads
    /// nowhere, is not bound (nothing to check), with a note. A real one
    /// is bound and recorded.
    #[test]
    fn a_bind_whose_way_holds_a_link_at_emission_stops_the_build() {
        let (_t, root) = scratch();
        let real = root.join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        std::os::unix::fs::symlink(&real, root.join("lnk")).unwrap();
        std::os::unix::fs::symlink(root.join("gone"), root.join("dangling")).unwrap();
        for (p, want) in [
            (root.join("lnk"), HeldBind::Refused),
            (root.join("lnk/sub"), HeldBind::Refused),
            (root.join("dangling"), HeldBind::Missing),
            (root.join("missing"), HeldBind::Missing),
            (root.join("missing/deeper"), HeldBind::Missing),
            (real.join("sub"), HeldBind::Bound),
        ] {
            let mut a = Args::default();
            assert_eq!(
                a.bind_held("--bind-try", &p, &p, &root),
                want,
                "{}",
                p.display()
            );
            match want {
                HeldBind::Bound => {
                    assert_eq!(a.v, vec!["--bind-try".to_string(), st(&p), st(&p)]);
                    assert_eq!(a.mounts.len(), 1);
                    assert!(a.changed.is_empty());
                }
                HeldBind::Refused => {
                    assert!(a.v.is_empty() && a.mounts.is_empty(), "{:?}", a.v);
                    let (at, e) = &a.changed[0];
                    assert_eq!(at, &p);
                    assert_eq!(e.raw_os_error(), Some(ELOOP));
                    let why = changed_place_refusal(at, e);
                    let named = sam_core::util::tildify(&p);
                    assert!(why.contains(&named) && why.contains("a link"), "{why}");
                    // A kernel without openat2 (before Linux 5.6) is named
                    // as such, not as an error number.
                    let old = changed_place_refusal(at, &std::io::Error::from_raw_os_error(38));
                    assert!(old.contains("Linux 5.8") && old.contains(&named), "{old}");
                    // A link on the way ends the start as a place that
                    // changed, which the launcher keeps as a stopped try
                    // (owner decision A); an older kernel stays a failure.
                    let stop = changed_place_error(at, e);
                    let changed = sam_core::error::changed_place_of(&stop);
                    assert_eq!(changed.map(|c| &c.place), Some(&p));
                    assert_eq!(changed.map(|c| c.message.clone()), Some(why.clone()));
                    let enosys = changed_place_error(at, &std::io::Error::from_raw_os_error(38));
                    assert!(sam_core::error::changed_place_of(&enosys).is_none());
                }
                _ => assert!(a.v.is_empty() && a.mounts.is_empty() && a.changed.is_empty()),
            }
        }

        // In a start, the stop reaches the whole build and names the
        // place. SAM leaves out every write grant reached through a link
        // when it decides, so a link there now appears only between that
        // decision and the bind; a place that cannot be opened there (a
        // folder on its way without search access) takes the same way.
        let home = root.join("home");
        let locked = root.join("locked");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(locked.join("proj")).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_write = vec![st(&locked.join("proj"))];
        assert_eq!(Bubblewrap.build(&c).unwrap().checked_places.len(), 1);
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let refused = Bubblewrap.build(&c).map(|cmd| cmd.args);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        let refused = refused.unwrap_err();
        // No access on the way is no changed place: a failed start.
        assert!(sam_core::error::changed_place_of(&refused).is_none());
        let e = format!("{refused:#}");
        assert!(
            e.contains("locked/proj") && e.contains("SAM did not start the app"),
            "{e}"
        );
        let gone = st(&home.join("not-yet"));
        c.permissions.filesystem.custom_write = vec![gone.clone()];
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(!cmd.args.contains(&gone), "{:?}", cmd.args);
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains(&gone) && n.contains("did not exist")),
            "{:?}",
            cmd.notes
        );
        assert!(cmd.checked_places.is_empty());
    }

    /// Every mount Bubblewrap makes is noted where the record of the
    /// checked places comes from, in its order: SAM's own options and the
    /// person's raw ones alike, so no later mount that covers a place goes
    /// unseen. Compared with the command read the way Bubblewrap reads it.
    #[test]
    fn every_mount_of_the_command_is_noted_in_its_order() {
        let (_t, root) = scratch();
        let home = root.join("home");
        for d in ["work", "Documents", ".config/autostart", ".ssh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".bashrc"), "").unwrap();
        fs::write(home.join("notes.txt"), "").unwrap();
        let mut c = start_in(&home);
        c.host.xdg_dirs = [("documents".to_string(), home.join("Documents"))]
            .into_iter()
            .collect();
        for (whole, access) in [(false, Access::Rw), (true, Access::Ro), (true, Access::Rw)] {
            c.permissions.filesystem.home = whole;
            c.permissions.filesystem.home_access = access;
            c.permissions.filesystem.documents = Access::Rw;
            c.permissions.filesystem.custom_write = vec![st(&home.join("work"))];
            c.permissions.filesystem.opened_files = Access::Rw;
            c.args = vec![st(&home.join("notes.txt"))];
            c.permissions.devices.gpu = true;
            c.permissions.advanced.extra_bwrap_args = ["--tmpfs", "/srv", "--dir", "/x"]
                .iter()
                .map(|w| w.to_string())
                .collect();
            let cmd = Bubblewrap.build(&c).unwrap();
            let noted = NOTED.with(|n| n.borrow().clone());
            let mut read = Vec::new();
            let mut i = 0;
            let a = &cmd.args;
            while let Some(option) = a.get(i) {
                if option == "--" {
                    break;
                }
                let n = sam_core::sandbox::bwrap_values(option).unwrap_or(0);
                let values = &a[i + 1..(i + 1 + n).min(a.len())];
                if let Some((at, _)) = mount_of(option, values) {
                    read.push(at);
                }
                i += 1 + n;
            }
            assert_eq!(noted, read, "home {whole} {access:?}");
            assert!(read.contains(&PathBuf::from("/srv")));
        }
    }

    /// Asserts that the command for `c` binds `src` at `at` with `op`, as
    /// before, and records for SAM's helper at `at` exactly the file or
    /// folder at `real` now; returns the records.
    fn assert_recorded(
        c: &LaunchContext,
        op: &str,
        src: &Path,
        at: &Path,
        real: &Path,
    ) -> Vec<CheckedPlace> {
        let cmd = Bubblewrap.build(c).unwrap();
        assert!(
            has_seq(&cmd.args, &[op, &st(src), &st(at)]),
            "{op} {} {}: {:?}",
            src.display(),
            at.display(),
            cmd.args
        );
        let want = CheckedPlace {
            at: at.to_path_buf(),
            ..as_found(real)
        };
        assert!(
            cmd.checked_places.contains(&want),
            "{} as {}: {:?}",
            at.display(),
            real.display(),
            cmd.checked_places
        );
        // A handle of each, but of a cover in a folder Bubblewrap makes (the
        // rebuilt read-only home's own empty folder), which holds nothing
        // of the computer.
        let holding = cmd
            .checked_places
            .iter()
            .filter(|p| !matches!(p.expect, Expect::CoveredIn { parent: None, .. }))
            .count();
        assert_eq!(cmd.held.len(), holding);
        cmd.checked_places
    }

    /// A start with the whole home `home` at `access`.
    fn whole_home(home: &Path, access: Access) -> LaunchContext {
        let mut c = start_in(home);
        c.permissions.filesystem.home = true;
        c.permissions.filesystem.home_access = access;
        c
    }

    /// The whole home writable is bound as before and recorded for SAM's
    /// helper with what SAM found at it. The whole home read-only is
    /// rebuilt: each entry at its top (a folder, a file) is bound read-only
    /// by itself and recorded with what SAM found there, and the home's own
    /// place, an empty folder of the sandbox's own, is recorded as a cover
    /// is, with no object of the computer.
    #[test]
    fn the_whole_home_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join("Projects")).unwrap();
        fs::write(home.join("notes.txt"), "notes").unwrap();
        let c = whole_home(&home, Access::Ro);
        let cmd = Bubblewrap.build(&c).unwrap();
        for entry in ["Projects", "notes.txt"] {
            let at = home.join(entry);
            assert!(has_seq(&cmd.args, &["--ro-bind-try", &st(&at), &st(&at)]));
            let want = CheckedPlace {
                at: at.clone(),
                ..as_found(&at)
            };
            assert!(
                cmd.checked_places.contains(&want),
                "{}: {:?}",
                at.display(),
                cmd.checked_places
            );
        }
        assert_eq!(cmd.held.len(), 2, "each entry held");
        assert!(has_seq(&cmd.args, &["--tmpfs", &st(&home)]));
        let top: Vec<&CheckedPlace> = cmd.checked_places.iter().filter(|p| p.at == home).collect();
        assert_eq!(top, vec![&covered_in(&home, None, Cover::Tmpfs)]);
        assert_recorded(
            &whole_home(&home, Access::Rw),
            "--bind",
            &home,
            &home,
            &home,
        );
    }

    /// The app's own home kept between starts, a folder of SAM's, is
    /// recorded where the sandbox shows it (at the home), with what SAM
    /// found at SAM's folder: never at SAM's folder, which the sandbox does
    /// not show by that name.
    #[test]
    fn the_apps_own_home_is_recorded_where_the_sandbox_shows_it() {
        let (_t, root) = scratch();
        let (home, own) = (root.join("home"), root.join("sam/homes/app"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&own).unwrap();
        let mut c = start_in(&home);
        c.permissions.advanced.persistent_home = true;
        c.private_home = own.clone();
        let places = assert_recorded(&c, "--bind", &own, &home, &own);
        assert!(!places.iter().any(|p| p.at == own), "{places:?}");
    }

    /// A user folder bound at a place of its own is recorded with what SAM
    /// found there, in a private home and beside a writable whole home.
    #[test]
    fn a_user_folder_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let (home, docs) = (root.join("home"), root.join("data/Documents"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&docs).unwrap();
        for mut c in [start_in(&home), whole_home(&home, Access::Rw)] {
            c.host.xdg_dirs = [("documents".to_string(), docs.clone())]
                .into_iter()
                .collect();
            c.permissions.filesystem.documents = Access::Ro;
            assert_recorded(&c, "--ro-bind-try", &docs, &docs, &docs);
        }
    }

    /// A font place SAM shows on its own is recorded with what SAM found
    /// there.
    #[test]
    fn a_font_place_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let fonts = home.join(".fonts");
        fs::create_dir_all(&fonts).unwrap();
        assert_recorded(&start_in(&home), "--ro-bind-try", &fonts, &fonts, &fonts);
    }

    /// An extra read-only folder is recorded with what SAM found there; one
    /// that is not there is not bound, with a note.
    #[test]
    fn an_extra_read_only_folder_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let (home, reference) = (root.join("home"), root.join("ref"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&reference).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_read = vec![st(&reference)];
        assert_recorded(&c, "--ro-bind-try", &reference, &reference, &reference);
        let gone = st(&root.join("gone"));
        c.permissions.filesystem.custom_read = vec![gone.clone()];
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(!cmd.args.contains(&gone), "{:?}", cmd.args);
        assert!(
            cmd.notes
                .iter()
                .any(|n| n.contains(&gone) && n.contains("did not exist")),
            "{:?}",
            cmd.notes
        );
    }

    /// A pin (a folder above a start place, bound onto itself so it cannot
    /// be renamed away) is recorded with what SAM found there.
    #[test]
    fn a_pin_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        let config = home.join(".config");
        assert_recorded(
            &whole_home(&home, Access::Rw),
            "--bind",
            &config,
            &config,
            &config,
        );
    }

    /// A lock (a start place bound read-only onto itself) is recorded with
    /// what SAM found there.
    #[test]
    fn a_lock_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let bashrc = home.join(".bashrc");
        fs::write(&bashrc, "").unwrap();
        assert_recorded(
            &whole_home(&home, Access::Rw),
            "--ro-bind-try",
            &bashrc,
            &bashrc,
            &bashrc,
        );
    }

    /// A lock whose place another program saves over between SAM's open
    /// and its look at what it opened (a new file renamed over it, so the
    /// opened one has no name left and another file is at its name) is a
    /// place that changed: the build stops, naming it, and offers to try
    /// again. Left out instead, the start file stayed writable through the
    /// writable home.
    #[test]
    fn a_lock_saved_over_right_after_sams_open_stops_the_build() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let bashrc = home.join(".bashrc");
        fs::write(&bashrc, "").unwrap();
        let c = whole_home(&home, Access::Rw);
        // The control: locked as SAM found it.
        let b = st(&bashrc);
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(
            has_seq(&cmd.args, &["--ro-bind-try", &b, &b]),
            "{:?}",
            cmd.args
        );
        let (at, new) = (bashrc.clone(), home.join(".bashrc.new"));
        AFTER_OPEN.with(|step| {
            *step.borrow_mut() = Some(Box::new(move |p: &Path| {
                if p == at {
                    fs::write(&new, "saved over").unwrap();
                    fs::rename(&new, &at).unwrap();
                }
            }))
        });
        let built = Bubblewrap.build(&c);
        AFTER_OPEN.with(|step| *step.borrow_mut() = None);
        let e = built.unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, bashrc);
        assert!(stop.message.contains("Try again"), "{}", stop.message);
    }

    /// The lock on one of SAM's own programs that the sandbox shows
    /// writable is recorded with what SAM found there.
    #[test]
    fn a_lock_on_sams_program_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join("Applications")).unwrap();
        let program = home.join("Applications/SAM.AppImage");
        fs::write(&program, "").unwrap();
        let mut c = whole_home(&home, Access::Rw);
        c.sam_programs = vec![program.clone()];
        assert_recorded(&c, "--ro-bind-try", &program, &program, &program);
    }

    /// A font place kept as a link (`~/.config/fontconfig` to
    /// `~/dotfiles/fontconfig`) into an extra writable folder, under a
    /// read-only home, is kept read-only where the link leads, and that
    /// lock is recorded with what SAM found there.
    #[test]
    fn a_lock_on_a_font_place_behind_a_link_is_recorded_as_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let target = home.join("dotfiles/fontconfig");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        std::os::unix::fs::symlink("../dotfiles/fontconfig", home.join(".config/fontconfig"))
            .unwrap();
        let mut c = whole_home(&home, Access::Ro);
        c.permissions.filesystem.custom_write = vec![st(&home.join("dotfiles"))];
        assert_recorded(&c, "--ro-bind-try", &target, &target, &target);
    }

    /// The AppImage file, read-only at its place of SAM's (`$APPIMAGE`), is
    /// recorded there as the very file the launcher opened and checked,
    /// never at the place where it is kept. Its path is not walked again:
    /// another file put at that place after the launcher opened it is not
    /// what the record expects, so SAM's helper would end the start.
    #[test]
    fn the_appimage_file_is_recorded_where_the_app_finds_it() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let img = root.join("Tool.AppImage");
        fs::write(&img, "AppImage").unwrap();
        let mut c = start_in(&home);
        c.appimage = Some(sam_core::sandbox::AppImageFile::open(&img).unwrap());
        let inside = PathBuf::from("/run/sam/Tool.AppImage");
        let places = assert_recorded(&c, "--ro-bind-try", &img, &inside, &img);
        assert!(!places.iter().any(|p| p.at == img), "{places:?}");
        // Another file at the place after the launcher's check.
        let checked = as_found(&img);
        fs::rename(&img, root.join("checked.away")).unwrap();
        fs::write(&img, "another").unwrap();
        let cmd = Bubblewrap.build(&c).unwrap();
        let record = cmd.checked_places.iter().find(|p| p.at == inside).unwrap();
        assert_eq!(
            record.expect, checked.expect,
            "the checked file, not the new one"
        );
        assert_ne!(record.expect, as_found(&img).expect);
    }

    /// An AppImage file whose folder is a link (moved to another disk, a
    /// link left in its place) is bound as before through that link: the
    /// launcher follows it once, and the build binds the file it leads to
    /// and records that very file at `$APPIMAGE`, so the start goes on.
    #[test]
    fn the_appimage_file_behind_a_link_is_recorded_where_the_link_leads() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let disk = root.join("disk");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&disk).unwrap();
        let real = disk.join("Tool.AppImage");
        fs::write(&real, "AppImage").unwrap();
        std::os::unix::fs::symlink(&disk, root.join("apps")).unwrap();
        let mut c = start_in(&home);
        let opened =
            sam_core::sandbox::AppImageFile::open(&root.join("apps/Tool.AppImage")).unwrap();
        c.appimage = Some(opened);
        let inside = PathBuf::from("/run/sam/Tool.AppImage");
        assert_recorded(&c, "--ro-bind-try", &real, &inside, &real);
    }

    /// A bind of SAM's own shows a folder of SAM's at another place in the
    /// sandbox: it is recorded where the sandbox shows it, with what SAM
    /// found at its folder. Where SAM cannot tell that the sandbox reaches
    /// that place without a link (below `/dev`), it is bound as before and
    /// not recorded, so the check never stops such a start for nothing.
    #[test]
    fn sams_own_bind_is_recorded_where_the_sandbox_shows_it() {
        let (_t, root) = scratch();
        let (home, diag) = (root.join("home"), root.join("diag"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&diag).unwrap();
        let mut c = start_in(&home);
        let inside = PathBuf::from("/run/sam-diag");
        c.extra_binds = vec![(diag.clone(), inside.clone(), true)];
        let places = assert_recorded(&c, "--bind", &diag, &inside, &diag);
        assert!(!places.iter().any(|p| p.at == diag), "{places:?}");
        let odd = PathBuf::from("/dev/sam-diag");
        c.extra_binds = vec![(diag.clone(), odd.clone(), true)];
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(has_seq(&cmd.args, &["--bind", &st(&diag), &st(&odd)]));
        assert!(
            !cmd.checked_places.iter().any(|p| p.at == odd),
            "{:?}",
            cmd.checked_places
        );
    }

    /// An extra socket is recorded at the name it is listed by, where the
    /// sandbox shows it, with what SAM found where it really is: listed by
    /// its own name, and by a link's name in a folder the app cannot change.
    #[test]
    fn an_extra_socket_is_recorded_at_the_name_it_is_listed_by() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(root.join("run")).unwrap();
        let socket = root.join("run/app.sock");
        // Made through the folder's handle (`/proc/self/fd/N/app.sock`): the
        // folder beside the test program may lie deeper than a socket's path
        // allows (107 bytes).
        let run = fs::File::open(root.join("run")).unwrap();
        let short = format!(
            "/proc/self/fd/{}/app.sock",
            std::os::fd::AsRawFd::as_raw_fd(&run)
        );
        let _listening = std::os::unix::net::UnixListener::bind(&short).unwrap();
        drop(run);
        assert!(
            fs::symlink_metadata(&socket).is_ok(),
            "{}",
            socket.display()
        );
        let named = root.join("run/named.sock");
        std::os::unix::fs::symlink("app.sock", &named).unwrap();
        let mut c = start_in(&home);
        c.permissions.sockets.custom = vec![st(&socket)];
        assert_recorded(&c, "--bind-try", &socket, &socket, &socket);
        c.permissions.sockets.custom = vec![st(&named)];
        let places = assert_recorded(&c, "--bind-try", &socket, &named, &socket);
        assert!(!places.iter().any(|p| p.at == socket), "{places:?}");
    }

    /// A place covered by a later mount is left out only where the later
    /// mount hides it: in a start, the whole home keeps its record beside
    /// the pins and locks inside it, and a pin keeps its own beside the
    /// lock below it. One of SAM's programs opened with the app, writable,
    /// is bound twice at its place, granted and then locked, and recorded
    /// once.
    #[test]
    fn the_home_keeps_its_record_beside_the_pins_and_locks_inside_it() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let (config, autostart) = (home.join(".config"), home.join(".config/autostart"));
        fs::create_dir_all(&autostart).unwrap();
        let c = whole_home(&home, Access::Rw);
        let cmd = Bubblewrap.build(&c).unwrap();
        let position = |places: &[CheckedPlace], p: &Path| {
            let at: Vec<usize> = (0..places.len()).filter(|&i| places[i].at == p).collect();
            assert_eq!(at.len(), 1, "{} once: {places:?}", p.display());
            at[0]
        };
        let places = &cmd.checked_places;
        let (h, pin, lock) = (
            position(places, &home),
            position(places, &config),
            position(places, &autostart),
        );
        assert!(h < pin && pin < lock, "in the order mounted: {places:?}");
        fs::create_dir_all(root.join("bin")).unwrap();
        let program = root.join("bin/SAM.AppImage");
        fs::write(&program, "").unwrap();
        let mut c = start_in(&home);
        c.sam_programs = vec![program.clone()];
        c.permissions.filesystem.opened_files = Access::Rw;
        c.args = vec![st(&program)];
        let cmd = Bubblewrap.build(&c).unwrap();
        let p = st(&program);
        for op in ["--bind-try", "--ro-bind-try"] {
            assert!(has_seq(&cmd.args, &[op, &p, &p]), "{op}: {:?}", cmd.args);
        }
        position(&cmd.checked_places, &program);
    }

    /// A place the sandbox cannot do without (the home, a pin, SAM's own
    /// binds) that is not there when SAM binds it stops the start, naming
    /// it, as a plain failure: where Bubblewrap ended such a start, SAM
    /// now says it itself, and never leaves the bind out. One that may be
    /// left out (`-try`) is not bound. The app's own home kept between
    /// starts, a folder of SAM's that the launcher makes right before, is
    /// bound as before when it is not there, and Bubblewrap ends the start.
    #[test]
    fn a_place_the_sandbox_cannot_do_without_stops_the_build_when_it_is_not_there() {
        let (_t, root) = scratch();
        let gone = root.join("gone");
        let mut a = Args::default();
        assert_eq!(
            a.bind_held("--bind", &gone, &gone, &root),
            HeldBind::Refused
        );
        assert!(a.v.is_empty() && a.mounts.is_empty(), "{:?}", a.v);
        let (at, e) = &a.changed[0];
        let why = changed_place_refusal(at, e);
        assert!(
            why.contains("gone") && why.contains("is not there"),
            "{why}"
        );
        let mut a = Args::default();
        assert_eq!(
            a.bind_held("--bind-try", &gone, &gone, &root),
            HeldBind::Missing
        );
        assert!(a.v.is_empty() && a.changed.is_empty());

        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        for (what, c) in [
            ("the home", whole_home(&gone, Access::Rw)),
            ("SAM's own bind", {
                let mut c = start_in(&home);
                c.extra_binds = vec![(gone.clone(), "/run/sam-diag".into(), true)];
                c
            }),
        ] {
            let e = Bubblewrap.build(&c).map(|c| c.args).unwrap_err();
            assert!(sam_core::error::changed_place_of(&e).is_none(), "{what}");
            let e = format!("{e:#}");
            assert!(
                e.contains("gone") && e.contains("is not there"),
                "{what}: {e}"
            );
        }
        let mut c = start_in(&home);
        c.permissions.advanced.persistent_home = true;
        c.private_home = gone.clone();
        let cmd = Bubblewrap.build(&c).unwrap();
        assert!(has_seq(&cmd.args, &["--bind", &st(&gone), &st(&home)]));
        assert!(!cmd.checked_places.iter().any(|p| p.at == home));
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`, as
    /// Fedora Atomic's `/home` is to `/var/home`), every place SAM binds
    /// under the home's name is bound by that name as before and recorded
    /// there with what is at the home's real place: the home, a pin, and the
    /// lock on a start file kept as a link into the home's own `dots`
    /// folder. A link below the home's real place still stops the start.
    #[test]
    fn a_home_kept_behind_a_link_is_recorded_where_its_link_leads() {
        let (_t, root) = scratch();
        let (home, real) = (root.join("home"), root.join("data/u"));
        fs::create_dir_all(real.join(".config/autostart")).unwrap();
        fs::create_dir_all(real.join("dots")).unwrap();
        fs::write(real.join("dots/bashrc"), "").unwrap();
        std::os::unix::fs::symlink("dots/bashrc", real.join(".bashrc")).unwrap();
        std::os::unix::fs::symlink(&real, &home).unwrap();
        let c = whole_home(&home, Access::Rw);
        assert_recorded(&c, "--bind", &home, &home, &real);
        let config = home.join(".config");
        assert_recorded(&c, "--bind", &config, &config, &real.join(".config"));
        let bashrc = home.join("dots/bashrc");
        let places = assert_recorded(
            &c,
            "--ro-bind-try",
            &bashrc,
            &bashrc,
            &real.join("dots/bashrc"),
        );
        assert!(
            !places.iter().any(|p| p.at.starts_with(&real)),
            "{places:?}"
        );
        std::os::unix::fs::symlink(".config", real.join("lnk")).unwrap();
        let below = home.join("lnk/autostart");
        let mut a = Args::default();
        assert_eq!(
            a.bind_held("--ro-bind-try", &below, &below, &home),
            HeldBind::Refused
        );
        assert_eq!(a.changed[0].1.raw_os_error(), Some(ELOOP));
    }

    /// SAM records a place whose source differs from it only where it can
    /// tell that the sandbox reaches it without a link: in a folder
    /// Bubblewrap makes, in an empty folder where SAM put no link, below a
    /// bind of the computer's same place where the computer has no link
    /// there, and in the app's own home kept between starts (whose links
    /// SAM's look stops first). Not through SAM's own links, a link the
    /// computer has in a folder bound onto itself, or below `/dev` or a
    /// bind of another place.
    #[test]
    fn the_sandbox_reaches_a_place_without_a_link_only_where_sam_can_tell() {
        let (_t, root) = scratch();
        let shown = root.join("shown");
        fs::create_dir_all(shown.join("real")).unwrap();
        std::os::unix::fs::symlink("real", shown.join("lnk")).unwrap();
        let (home, other) = (root.join("home"), root.join("other"));
        // The mounts and links as SAM notes them while it emits them.
        let mut a = Args::default();
        a.op1("--tmpfs", "/run/user/1000");
        a.op2("--symlink", "usr/bin", "/bin");
        a.op1("--dev", "/dev");
        a.op2("--bind", &shown, &shown);
        a.op2("--bind", root.join("own"), &home);
        a.op2("--ro-bind", root.join("elsewhere"), &other);
        for (p, want) in [
            (PathBuf::from("/run/user/1000/app.sock"), true),
            (PathBuf::from("/var/run/docker.sock"), true),
            (PathBuf::from("/run/sam-diag"), true),
            (shown.join("real/app.sock"), true),
            (home.join("x/app.sock"), true),
            (PathBuf::from("/bin/app.sock"), false),
            (shown.join("lnk/app.sock"), false),
            (shown.join("lnk"), false),
            (PathBuf::from("/dev/sam-diag"), false),
            (other.join("app.sock"), false),
        ] {
            assert_eq!(reached_without_link(&a, &home, &p), want, "{}", p.display());
        }
    }

    /// The count of the places to check, asked before the command is built
    /// (for SAM's helper and the number of files SAM may hold open), comes
    /// from `build`'s own decisions: it is the number of judged places the
    /// build opens, each record (also the home, pins and locks) and any
    /// bind a later one at its place covers, which SAM holds open until the
    /// command is built. Counting holds no handle: it records the same
    /// places and keeps none of them open.
    #[test]
    fn the_count_before_the_build_is_the_builds_own() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        fs::write(home.join(".bashrc"), "").unwrap();
        let c = whole_home(&home, Access::Rw);
        let built = Bubblewrap.build(&c).unwrap();
        assert_eq!(places_to_check(&c), built.checked_places.len());
        assert!(
            built.checked_places.len() >= 4,
            "the home, a pin and two locks: {:?}",
            built.checked_places
        );
        assert!(binds_checked_places(&c));
        let (counted, opened) = build_counting(&c).unwrap();
        assert_eq!(counted.checked_places, built.checked_places);
        assert_eq!(opened, built.checked_places.len());
        assert!(counted.held.is_empty() && !built.held.is_empty());
        // One of SAM's programs opened with the app, writable: granted and
        // then locked at its place, so opened twice and recorded once.
        fs::create_dir_all(root.join("bin")).unwrap();
        let program = root.join("bin/SAM.AppImage");
        fs::write(&program, "").unwrap();
        let mut c = start_in(&home);
        c.sam_programs = vec![program.clone()];
        c.permissions.filesystem.opened_files = Access::Rw;
        c.args = vec![st(&program)];
        let built = Bubblewrap.build(&c).unwrap();
        assert_eq!(built.checked_places.len(), 1, "{:?}", built.checked_places);
        assert_eq!(places_to_check(&c), 2);
    }

    /// On a fresh home without `~/.config` and with an extra writable
    /// `~/.config`, the place this start binds comes into being only while
    /// SAM prepares the home (it makes `~/.config/autostart`). The count
    /// asked before the preparation counts it all the same, so SAM's helper
    /// comes, and once it is there the build records it.
    #[test]
    fn a_place_the_preparation_makes_is_counted_before_it_is_there() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut c = start_in(&home);
        c.permissions.filesystem.custom_write = vec![st(&home.join(".config"))];
        assert!(binds_checked_places(&c), "counted before it is there");
        // What the preparation makes, then the build's own records.
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        let built = Bubblewrap.build(&c).unwrap();
        assert!(!built.checked_places.is_empty());
        assert!(places_to_check(&c) >= built.checked_places.len());
    }

    /// Device and inode of what is at `p` on the computer, links followed.
    fn id(p: &Path) -> (u64, u64) {
        let m = fs::metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    /// What SAM's helper must find at `at`: the cover `cover`, in the
    /// folder at `parent` on the computer as it is now (`None`: a folder
    /// Bubblewrap makes in the sandbox).
    fn covered_in(at: &Path, parent: Option<&Path>, cover: Cover) -> CheckedPlace {
        CheckedPlace {
            at: at.to_path_buf(),
            expect: Expect::CoveredIn {
                parent: parent.map(id),
                cover,
            },
            filesystem: 0,
            folder: cover == Cover::Tmpfs,
        }
    }

    /// The words SAM always gave Bubblewrap for the cover `cover` at `at`.
    fn cover_words(cover: Cover, at: &Path) -> Vec<String> {
        match cover {
            Cover::Tmpfs => vec!["--tmpfs".into(), st(at)],
            Cover::DevNull => vec!["--ro-bind".into(), "/dev/null".into(), st(at)],
        }
    }

    /// How often `seq` stands in `v`.
    fn count_seq(v: &[String], seq: &[String]) -> usize {
        v.windows(seq.len()).filter(|w| *w == seq).count()
    }

    /// Whether SAM holds a handle of the folder `p` for the command.
    fn holds(cmd: &SandboxCommand, p: &Path) -> bool {
        let real = fs::canonicalize(p).unwrap();
        cmd.held
            .numbers()
            .iter()
            .any(|fd| fs::read_link(format!("/proc/self/fd/{fd}")).is_ok_and(|t| t == real))
    }

    /// Builds `c` and asserts that the cover `cover` at `at` is put there
    /// with exactly the words SAM always gave, once, and recorded once for
    /// SAM's helper in the folder at `parent` (`None`: a folder Bubblewrap
    /// makes), with SAM holding that very folder until its helper checked
    /// it; the count before the build counts it.
    fn assert_covered(
        c: &LaunchContext,
        at: &Path,
        parent: Option<&Path>,
        cover: Cover,
    ) -> SandboxCommand {
        let cmd = Bubblewrap.build(c).unwrap();
        let words = cover_words(cover, at);
        assert!(
            count_seq(&cmd.args, &words) >= 1,
            "{words:?}: {:?}",
            cmd.args
        );
        let want = covered_in(at, parent, cover);
        let at_place: Vec<&CheckedPlace> =
            cmd.checked_places.iter().filter(|p| p.at == at).collect();
        assert_eq!(at_place, vec![&want], "{:?}", cmd.checked_places);
        if let Some(p) = parent {
            assert!(holds(&cmd, p), "SAM holds {}", p.display());
        }
        let (counted, opened) = build_counting(c).unwrap();
        assert!(
            counted.checked_places.iter().any(|p| p.at == at
                && matches!(p.expect, Expect::CoveredIn { cover: k, .. } if k == cover)),
            "{:?}",
            counted.checked_places
        );
        assert!(counted.held.is_empty());
        assert!(opened >= cmd.checked_places.len(), "{opened}");
        cmd
    }

    /// Builds `c`, a start with the whole home read-only, and asserts that
    /// its rebuilt home leaves the hidden place `at` out: the top of the
    /// home is an empty folder of the sandbox's own, nothing is mounted at
    /// `at` (no bind, no cover), and nothing is recorded there for SAM's
    /// helper.
    fn assert_left_out(c: &LaunchContext, at: &Path) -> SandboxCommand {
        let cmd = Bubblewrap.build(c).unwrap();
        assert!(has_seq(&cmd.args, &["--tmpfs", &st(&c.host.home)]));
        assert!(
            !cmd.args.iter().any(|x| *x == st(at)),
            "{} left out: {:?}",
            at.display(),
            cmd.args
        );
        assert!(
            !cmd.checked_places.iter().any(|p| p.at == at),
            "{:?}",
            cmd.checked_places
        );
        cmd
    }

    /// A key folder SAM hides with an empty folder (`~/.ssh` with the whole
    /// home writable) is recorded for SAM's helper: the empty folder at its
    /// place, in the home SAM judged, whose handle SAM holds. The whole
    /// home read-only, rebuilt, leaves it out instead.
    #[test]
    fn a_key_folder_is_covered_in_the_folder_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let c = whole_home(&home, Access::Rw);
        assert_covered(&c, &home.join(".ssh"), Some(&home), Cover::Tmpfs);
        assert_left_out(&whole_home(&home, Access::Ro), &home.join(".ssh"));
    }

    /// A credential file SAM hides with `/dev/null` (`~/.netrc` with the
    /// whole home writable, `~/.config/hub` with the whole home read-only,
    /// whose `~/.config` keeps its covers) is recorded for SAM's helper:
    /// `/dev/null` at its place, in the folder SAM judged. The whole home
    /// read-only, rebuilt, leaves `~/.netrc` at its top out.
    #[test]
    fn a_credential_file_is_covered_in_the_folder_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::write(home.join(".netrc"), "machine x password SECRET\n").unwrap();
        fs::write(home.join(".config/hub"), "oauth_token: SECRET\n").unwrap();
        let c = whole_home(&home, Access::Rw);
        assert_covered(&c, &home.join(".netrc"), Some(&home), Cover::DevNull);
        let c = whole_home(&home, Access::Ro);
        assert_covered(
            &c,
            &home.join(".config/hub"),
            Some(&home.join(".config")),
            Cover::DevNull,
        );
        assert_left_out(&c, &home.join(".netrc"));
    }

    /// A key folder and a credential file kept as links (`~/.gnupg` to
    /// `Sync/gnupg`, `~/.netrc` to `Sync/netrc`) are hidden where the links
    /// lead, and recorded there, in the folder the links lead into as the
    /// hiding's decision found it: below the whole home writable (where
    /// SAM pins `~/Sync`), and below an extra read-only `~/Sync` in a
    /// private home, in the folder SAM holds for that bind. The whole home
    /// read-only rebuilds `~/Sync`, the folder that holds them, and leaves
    /// both out, and the links with them.
    #[test]
    fn a_credential_behind_a_link_is_covered_where_the_link_leads() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let sync = home.join("Sync");
        fs::create_dir_all(sync.join("gnupg")).unwrap();
        fs::write(sync.join("netrc"), "machine x password SECRET\n").unwrap();
        std::os::unix::fs::symlink("Sync/gnupg", home.join(".gnupg")).unwrap();
        std::os::unix::fs::symlink("Sync/netrc", home.join(".netrc")).unwrap();
        let mut grant = start_in(&home);
        grant.permissions.filesystem.custom_read = vec![st(&sync)];
        for c in [whole_home(&home, Access::Rw), grant] {
            assert_covered(&c, &sync.join("gnupg"), Some(&sync), Cover::Tmpfs);
            assert_covered(&c, &sync.join("netrc"), Some(&sync), Cover::DevNull);
        }
        let c = whole_home(&home, Access::Ro);
        for at in ["Sync/gnupg", "Sync/netrc", ".gnupg", ".netrc"] {
            let cmd = assert_left_out(&c, &home.join(at));
            assert!(
                has_seq(&cmd.args, &["--tmpfs", &st(&sync)]),
                "{:?}",
                cmd.args
            );
            assert!(has_seq(&cmd.args, &["--remount-ro", &st(&sync)]));
        }
    }

    /// SAM's own folder by its name in the home (`~/.config/sam`) is hidden
    /// with an empty folder twice, with the home's protections and again
    /// with the sockets, with the same words as before. Both are noted and
    /// counted (SAM holds the folder holding each until the record drops
    /// the first), and SAM's helper checks the place once, in the folder SAM
    /// judged.
    #[test]
    fn sams_own_folder_hidden_twice_is_covered_once_in_the_folder_sam_judged() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let sam = home.join(".config/sam");
        fs::create_dir_all(&sam).unwrap();
        let c = whole_home(&home, Access::Ro);
        let cmd = assert_covered(&c, &sam, Some(&home.join(".config")), Cover::Tmpfs);
        assert_eq!(
            count_seq(&cmd.args, &cover_words(Cover::Tmpfs, &sam)),
            2,
            "{:?}",
            cmd.args
        );
        // The read-only home rebuilt: its top's empty folder, the entry
        // `~/.config` at its top, and the folder holding SAM's own, twice.
        let (_, opened) = build_counting(&c).unwrap();
        assert_eq!(
            opened,
            cmd.checked_places.len() + 1,
            "{:?}",
            cmd.checked_places
        );
        assert_eq!(cmd.checked_places.len(), 3, "{:?}", cmd.checked_places);
        assert_eq!(cmd.held.len(), 2);
    }

    /// A cover whose folder the sandbox shows from the app's own home kept
    /// between starts (bound at the home from SAM's own folders): a
    /// credential file of the computer's home kept as a link into
    /// `~/dotfiles`, with only `~/.config/git` granted, is hidden where the
    /// link leads, and in the sandbox `~/dotfiles` is the app's own. Where
    /// that folder is not there yet, SAM makes it itself in the app's own
    /// home (as Bubblewrap would), below the folder it holds, and records
    /// it, with SAM holding it, so a running copy of the app that swaps it
    /// for another folder ends the start; the start goes on (it stopped
    /// when SAM took a folder not there for a change). Where it is there,
    /// it is recorded the same way. A link the app left on the way is never
    /// followed and nothing is made through it: the build stops, naming
    /// that link in the home SAM keeps for the app as the app's own, with
    /// the words SAM's look at the places Bubblewrap makes there uses.
    /// While SAM only counts the places, it makes nothing.
    #[test]
    fn a_cover_in_the_apps_own_home_is_recorded_in_the_folder_sam_makes_there() {
        let (_t, root) = scratch();
        let (home, own) = (root.join("home"), root.join("sam/homes/app"));
        fs::create_dir_all(home.join(".config/git")).unwrap();
        fs::create_dir_all(home.join("dotfiles")).unwrap();
        fs::create_dir_all(&own).unwrap();
        fs::write(home.join("dotfiles/git-credentials"), "SECRET\n").unwrap();
        std::os::unix::fs::symlink(
            "../../dotfiles/git-credentials",
            home.join(".config/git/credentials"),
        )
        .unwrap();
        let mut c = start_in(&home);
        c.permissions.advanced.persistent_home = true;
        c.private_home = own.clone();
        c.permissions.filesystem.custom_read = vec![st(&home.join(".config/git"))];
        let at = home.join("dotfiles/git-credentials");
        let _ = build_counting(&c).unwrap();
        assert!(!own.join("dotfiles").exists(), "counting makes nothing");
        let cmd = assert_covered(&c, &at, Some(&own.join("dotfiles")), Cover::DevNull);
        assert!(own.join("dotfiles").is_dir(), "made in the app's own home");
        assert!(has_seq(&cmd.args, &["--bind", &st(&own), &st(&home)]));
        // Again, now that it is there.
        assert_covered(&c, &at, Some(&own.join("dotfiles")), Cover::DevNull);
        // A link the app left on the way.
        fs::remove_dir(own.join("dotfiles")).unwrap();
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../../../elsewhere", own.join("dotfiles")).unwrap();
        let e = Bubblewrap.build(&c).unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a stop at the app's own link: {e:#}"));
        assert_eq!(
            stop.own_link.as_deref(),
            Some(own.join("dotfiles").as_path())
        );
        assert_eq!(stop.place, own.join("dotfiles"));
        assert_eq!(
            stop.message,
            sam_core::sandbox::link_in_own_home(&c.app_name, &own.join("dotfiles"))
        );
        assert_eq!(fs::read_dir(root.join("elsewhere")).unwrap().count(), 0);
    }

    /// A link on the way to a cover's folder in the app's own home that is
    /// gone again while SAM looks for it (the app took it away right after
    /// it refused SAM's open) is no link of the app's that every start
    /// meets: the build stops as at a place that changed, naming the
    /// cover's folder where it lies in the app's own home, and offers to
    /// try again, which helps.
    #[test]
    fn a_link_gone_again_on_the_way_to_a_covers_folder_is_a_place_that_changed() {
        let (_t, root) = scratch();
        let (home, own) = (root.join("home"), root.join("sam/homes/app"));
        fs::create_dir_all(home.join(".config/git")).unwrap();
        fs::create_dir_all(home.join("dotfiles")).unwrap();
        fs::create_dir_all(&own).unwrap();
        fs::write(home.join("dotfiles/git-credentials"), "SECRET\n").unwrap();
        std::os::unix::fs::symlink(
            "../../dotfiles/git-credentials",
            home.join(".config/git/credentials"),
        )
        .unwrap();
        let mut c = start_in(&home);
        c.permissions.advanced.persistent_home = true;
        c.private_home = own.clone();
        c.permissions.filesystem.custom_read = vec![st(&home.join(".config/git"))];
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../../../elsewhere", own.join("dotfiles")).unwrap();
        let link = own.join("dotfiles");
        AFTER_ELOOP.with(|step| {
            *step.borrow_mut() = Some(Box::new(move || {
                fs::remove_file(&link).unwrap();
            }))
        });
        let built = Bubblewrap.build(&c);
        AFTER_ELOOP.with(|step| *step.borrow_mut() = None);
        let e = built.unwrap_err();
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert!(!own.join("dotfiles").exists(), "the link was taken away");
        assert_eq!(stop.place, own.join("dotfiles"));
        assert!(stop.own_link.is_none(), "not named as the app's own link");
        assert!(stop.message.contains("Try again"), "{}", stop.message);
        assert!(!stop.message.contains("a link lies"), "{}", stop.message);
        assert_eq!(fs::read_dir(root.join("elsewhere")).unwrap().count(), 0);
    }

    /// Below a bind of SAM's own at another path in the sandbox, a folder
    /// holding a cover that is not there yet is made by SAM itself below
    /// the folder it holds for that bind, following no link, and recorded
    /// with SAM holding it; a link on the way there stops the build, naming
    /// the folder, and nothing is made through it.
    #[test]
    fn a_cover_below_sams_bind_at_another_path_is_recorded_in_the_folder_sam_makes() {
        let (_t, root) = scratch();
        let (shared, view) = (root.join("shared"), root.join("view"));
        fs::create_dir_all(&shared).unwrap();
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        let at = view.join("inner/sam");
        let noted = || {
            let mut a = Args::default();
            assert_eq!(
                a.bind_held("--bind", &shared, &view, &shared),
                HeldBind::Bound
            );
            a.cover(Cover::Tmpfs, &at);
            settle_covers(&mut a, &root.join("home"), &root.join("own"));
            a
        };
        let a = noted();
        assert!(a.changed.is_empty(), "{:?}", a.changed);
        assert!(shared.join("inner").is_dir());
        assert_eq!(
            a.mounts[1].held.as_ref().map(|h| &h.place),
            Some(&covered_in(&at, Some(&shared.join("inner")), Cover::Tmpfs))
        );
        assert!(a.mounts[1]
            .held
            .as_ref()
            .is_some_and(|h| h.handle.is_some()));
        fs::remove_dir(shared.join("inner")).unwrap();
        std::os::unix::fs::symlink("../elsewhere", shared.join("inner")).unwrap();
        let a = noted();
        let Some((place, e)) = a.changed.first() else {
            panic!("the build did not stop at a link below SAM's own bind");
        };
        assert_eq!(
            (place, e.raw_os_error()),
            (&view.join("inner"), Some(ELOOP))
        );
        assert!(a.mounts[1].held.is_none());
        assert_eq!(fs::read_dir(root.join("elsewhere")).unwrap().count(), 0);
    }

    /// A theme file's private part (`~/.config/gtk-3.0/bookmarks`) that SAM
    /// hides with `/dev/null` in a private home with the host's themes is
    /// recorded in the theme folder SAM binds above it: the cover is made
    /// apart from that bind and merged with it by depth, and still found in
    /// the folder SAM holds for it.
    #[test]
    fn a_theme_files_private_part_is_covered_in_its_theme_folder() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let gtk = home.join(".config/gtk-3.0");
        fs::create_dir_all(&gtk).unwrap();
        fs::write(gtk.join("bookmarks"), "file:///secret-project\n").unwrap();
        let mut c = start_in(&home);
        c.permissions.advanced.host_themes = true;
        assert_covered(&c, &gtk.join("bookmarks"), Some(&gtk), Cover::DevNull);
    }

    /// SAM's own folder that a bind of SAM's shows under another path in
    /// the sandbox is hidden there too (the second hiding, with the
    /// sockets), and recorded in the folder SAM holds for that bind: the
    /// folder holding the cover in the sandbox is the bind's own place.
    #[test]
    fn sams_own_folder_shown_under_another_path_is_covered_in_the_bind_that_shows_it() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let (shared, view) = (root.join("shared"), root.join("view"));
        fs::create_dir_all(shared.join("sam")).unwrap();
        let mut c = start_in(&home);
        c.sam_dirs = vec![shared.join("sam")];
        c.extra_binds = vec![(shared.clone(), view.clone(), false)];
        let cmd = assert_covered(&c, &view.join("sam"), Some(&shared), Cover::Tmpfs);
        assert!(has_seq(&cmd.args, &["--ro-bind", &st(&shared), &st(&view)]));
    }

    /// A cover in a folder that Bubblewrap makes in the sandbox (SAM's own
    /// folder outside the home, shown only because one of SAM's binds lies
    /// inside it) names no folder: nothing outside the sandbox can change
    /// that folder, so SAM's helper checks the cover's kind, its mount and
    /// the way to it without a link. A cover where SAM cannot tell what the
    /// sandbox shows (below a bind of SAM's it does not check, here one at
    /// `/dev`) is put there as before and not recorded: checked, it would
    /// end every such start.
    #[test]
    fn a_cover_in_a_folder_bubblewrap_makes_names_no_folder_and_one_sam_cannot_tell_stays_unchecked(
    ) {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        let (data, elsewhere) = (root.join("data"), root.join("elsewhere"));
        fs::create_dir_all(data.join("sam")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        let mut c = start_in(&home);
        c.sam_dirs = vec![data.join("sam")];
        c.extra_binds = vec![(elsewhere.clone(), data.join("sam/inner"), false)];
        assert_covered(&c, &data.join("sam"), None, Cover::Tmpfs);
        // Below a bind of SAM's at `/dev`, which SAM does not check.
        let shared = root.join("shared");
        fs::create_dir_all(shared.join("sam")).unwrap();
        c.sam_dirs = vec![shared.join("sam")];
        c.extra_binds = vec![(shared.clone(), PathBuf::from("/dev/sam-diag"), false)];
        let cmd = Bubblewrap.build(&c).unwrap();
        let at = Path::new("/dev/sam-diag/sam");
        assert!(
            has_seq(&cmd.args, &["--tmpfs", "/dev/sam-diag/sam"]),
            "{:?}",
            cmd.args
        );
        assert!(
            !cmd.checked_places.iter().any(|p| p.at == at),
            "{:?}",
            cmd.checked_places
        );
    }

    /// With the home kept behind a link (`/home/u` a link to `/data/u`, as
    /// Fedora Atomic's `/home` is to `/var/home`), a cover under the home's
    /// name is recorded in the home's real folders: `~/.ssh` in the home
    /// itself, SAM's own folder in its real `.config`, and a credential file
    /// kept as a link into the home's own `dots` in the real `dots`. Where
    /// the hiding also lands at the link's resolved place, a folder of the
    /// sandbox's own that Bubblewrap makes (the home's real path, which no
    /// grant shows), that cover names no folder. With the whole home
    /// read-only, rebuilt, `~/.ssh` and the file in `~/dots` are left out,
    /// and SAM's own folder keeps its cover in the real `.config`.
    #[test]
    fn a_cover_in_a_home_kept_behind_a_link_is_recorded_in_the_homes_real_folders() {
        let (_t, root) = scratch();
        let (home, real) = (root.join("home"), root.join("data/u"));
        fs::create_dir_all(real.join(".ssh")).unwrap();
        fs::create_dir_all(real.join(".config/sam")).unwrap();
        fs::create_dir_all(real.join("dots")).unwrap();
        fs::write(real.join("dots/netrc"), "machine x password SECRET\n").unwrap();
        std::os::unix::fs::symlink("dots/netrc", real.join(".netrc")).unwrap();
        std::os::unix::fs::symlink(&real, &home).unwrap();
        for access in [Access::Rw, Access::Ro] {
            let c = whole_home(&home, access);
            assert_covered(
                &c,
                &home.join(".config/sam"),
                Some(&real.join(".config")),
                Cover::Tmpfs,
            );
            assert_covered(&c, &real.join("dots/netrc"), None, Cover::DevNull);
            if access == Access::Ro {
                // Rebuilt: the top and `~/dots`, which holds the file the
                // link leads to, are empty folders of the sandbox's own.
                assert_left_out(&c, &home.join(".ssh"));
                assert_left_out(&c, &home.join("dots/netrc"));
                continue;
            }
            assert_covered(&c, &home.join(".ssh"), Some(&real), Cover::Tmpfs);
            assert_covered(
                &c,
                &home.join("dots/netrc"),
                Some(&real.join("dots")),
                Cover::DevNull,
            );
        }
    }

    /// A cover is checked only where no later mount covers it, once: a
    /// later mount at a folder above it (the folder holding it among them)
    /// hides it, any later mount at its place replaces it (also a bind
    /// onto itself, which would show the hidden place again), and of two
    /// covers at one place the last counts. Binds below it, before or after
    /// it, leave its record as it is, and it drops their records where it
    /// covers them. In a real start: the person's own Bubblewrap arguments
    /// count like SAM's.
    #[test]
    fn a_cover_is_checked_only_where_no_later_mount_covers_it() {
        let (_t, root) = scratch();
        let r = &root;
        let cover_at = |at: &str| Mount {
            cover: Some(Cover::Tmpfs),
            shows: Shows::Empty,
            held: Some(Held {
                place: covered_in(Path::new(at), None, Cover::Tmpfs),
                handle: None,
            }),
            ..mount_at(at, false)
        };
        for (later, kept) in [
            (mount_at("/h", false), false),
            (mount_at("/h/.config", true), false),
            (mount_at("/h/.config/sam", true), false),
            (mount_at("/h/.config/sam", false), false),
            (held_at(r, "/h/.config/sam"), false),
            (mount_at("/h/.config/sam/inner", true), true),
            (held_at(r, "/h/.config/sam/inner"), true),
            (mount_at("/h/.config/samba", true), true),
        ] {
            let what = format!("{} {}", later.at.display(), later.onto_itself);
            let (places, _) = checked_places(vec![cover_at("/h/.config/sam"), later]);
            let has = places.iter().any(|p| {
                p.at == Path::new("/h/.config/sam") && matches!(p.expect, Expect::CoveredIn { .. })
            });
            assert_eq!(has, kept, "{what}");
        }
        // A bind below it made before it: its record goes, the cover's
        // stays; the home's record above it stays too.
        let (places, _) = checked_places(vec![
            held_at(r, "/h"),
            held_at(r, "/h/.config/sam/inner"),
            cover_at("/h/.config/sam"),
        ]);
        let at: Vec<String> = places.iter().map(|p| st(&p.at)).collect();
        assert_eq!(at, vec!["/h", "/h/.config/sam"]);
        // Two covers at one place: the last one counts.
        let mut second = cover_at("/h/.config/sam");
        if let Some(h) = second.held.as_mut() {
            h.place.expect = Expect::CoveredIn {
                parent: Some((7, 8)),
                cover: Cover::Tmpfs,
            };
        }
        let (places, _) = checked_places(vec![cover_at("/h/.config/sam"), second]);
        assert_eq!(places.len(), 1);
        assert!(matches!(
            places[0].expect,
            Expect::CoveredIn {
                parent: Some((7, 8)),
                ..
            }
        ));

        let home = root.join("home");
        let ssh = home.join(".ssh");
        fs::create_dir_all(ssh.join("inner")).unwrap();
        // The whole home writable: the read-only one leaves `~/.ssh` out.
        let c = whole_home(&home, Access::Rw);
        let raw = |words: &[&str]| -> Vec<CheckedPlace> {
            let mut c = c.clone();
            c.permissions.advanced.extra_bwrap_args = words.iter().map(|w| w.to_string()).collect();
            Bubblewrap.build(&c).unwrap().checked_places
        };
        let covers = |places: &[CheckedPlace]| places.iter().filter(|p| p.at == ssh).count();
        assert_eq!(covers(&raw(&[])), 1);
        assert_eq!(covers(&raw(&["--tmpfs", &st(&home)])), 0, "above");
        assert_eq!(
            covers(&raw(&["--ro-bind", &st(&ssh), &st(&ssh)])),
            0,
            "shown again"
        );
        let inner = st(&ssh.join("inner"));
        assert_eq!(covers(&raw(&["--tmpfs", &inner])), 1, "below");
    }

    /// A cover whose folder is no longer the one SAM's decision found when
    /// SAM records it (a link on the way there now, or the folder gone) is
    /// not recorded, and the build stops, naming that folder, as for any
    /// place that changed while the start was prepared: the cover would
    /// land elsewhere, and the place it hides would stay visible. A folder
    /// that is gone is named as the folder where SAM chose to hide a
    /// place. A folder still as it was is recorded, with SAM holding it.
    #[test]
    fn a_cover_whose_folder_changed_since_sams_look_stops_the_build() {
        let (_t, root) = scratch();
        let home = root.join("home");
        let (sync, decoy) = (home.join("Sync"), home.join("decoy"));
        fs::create_dir_all(sync.join("gnupg")).unwrap();
        fs::create_dir_all(decoy.join("gnupg")).unwrap();
        let noted = |a: &mut Args| {
            assert_eq!(
                a.bind_held("--ro-bind", &home, &home, &home),
                HeldBind::Bound
            );
            a.cover(Cover::Tmpfs, &sync.join("gnupg"));
        };
        let mut a = Args::default();
        noted(&mut a);
        settle_covers(&mut a, &home, &root.join("own"));
        assert!(a.changed.is_empty());
        assert_eq!(
            a.mounts[1].held.as_ref().map(|h| &h.place),
            Some(&covered_in(&sync.join("gnupg"), Some(&sync), Cover::Tmpfs))
        );
        for (swap, code) in [("link", ELOOP), ("gone", ENOENT)] {
            let mut a = Args::default();
            noted(&mut a);
            fs::rename(&sync, home.join("Sync.away")).unwrap();
            if swap == "link" {
                std::os::unix::fs::symlink("decoy", &sync).unwrap();
            }
            settle_covers(&mut a, &home, &root.join("own"));
            let (at, why) = match (a.changed.first(), a.covers_gone.first()) {
                (Some((at, e)), _) => {
                    assert_eq!(e.raw_os_error(), Some(code), "{swap}");
                    (at.clone(), changed_place_error(at, e).to_string())
                }
                (None, Some(at)) => {
                    assert_eq!(code, ENOENT, "{swap}");
                    (at.clone(), cover_folder_gone(at).to_string())
                }
                (None, None) => panic!("{swap}: the build did not stop at the changed folder"),
            };
            assert_eq!(at, sync, "{swap}");
            assert!(a.mounts[1].held.is_none(), "{swap}: not recorded");
            // The words for Bubblewrap stay as they were; the start stops.
            assert!(has_seq(&a.v, &["--tmpfs", &st(&sync.join("gnupg"))]));
            assert!(why.contains(&st(&sync)) || why.contains("Sync"), "{why}");
            assert!(why.contains("Try again"), "{why}");
            if swap == "gone" {
                assert!(why.contains("chose to hide a place in it"), "{why}");
            }
            if swap == "link" {
                fs::remove_file(&sync).unwrap();
            }
            fs::rename(home.join("Sync.away"), &sync).unwrap();
        }
    }

    /// The count of the places to check, taken before the build, counts
    /// every cover SAM's helper checks: a start with the whole home
    /// read-only whose home holds a credential folder and a credential file
    /// in the folders that keep their covers (`~/.local/share`,
    /// `~/.config`) and SAM's own folder counts each, and counts as many
    /// more places as the build records covers and as SAM's own folder is
    /// hidden twice; a key folder and a credential file at the top of the
    /// home, which the rebuilt home leaves out, add none.
    #[test]
    fn the_count_before_the_build_counts_every_cover() {
        let (_t, root) = scratch();
        let home = root.join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(home.join(".local/share")).unwrap();
        let c = whole_home(&home, Access::Ro);
        let before = places_to_check(&c);
        assert_eq!(before, Bubblewrap.build(&c).unwrap().checked_places.len());
        fs::create_dir_all(home.join(".local/share/keyrings")).unwrap();
        fs::create_dir_all(home.join(".config/sam")).unwrap();
        fs::write(home.join(".config/hub"), "").unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".netrc"), "").unwrap();
        let built = Bubblewrap.build(&c).unwrap();
        // Not the top's own empty folder, there before too.
        let covers = built
            .checked_places
            .iter()
            .filter(|p| p.at != home && matches!(p.expect, Expect::CoveredIn { .. }))
            .count();
        assert_eq!(covers, 3, "{:?}", built.checked_places);
        assert_eq!(places_to_check(&c), before + covers + 1);
        // Each held but the top's empty folder, which holds nothing of the
        // computer.
        assert_eq!(built.held.len(), built.checked_places.len() - 1);
    }
}
