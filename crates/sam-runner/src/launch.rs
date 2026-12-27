//! Launching: environment checks, command
//! generation, launch logging and crash capture.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use sam_core::permissions::DbusMode;
use sam_core::util::{format_ts, now, shell_join};
use sam_core::warnings::{evaluate, WarningContext};
use sam_core::{
    AppEntry, Config, HostInfo, LaunchContext, LaunchRecord, Paths, SandboxCommand, Warning,
};
use sam_intake::fingerprint::{self, SourceStatus};
use sam_storage::{LogKind, Logs, Registry};
use serde::Serialize;

use crate::bwrap::SandboxInfo;
use crate::dbus_proxy::DbusProxy;
use crate::kernel;
use crate::pty::{self, Pty, TerminalMode};
use sam_core::errln;

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub args: Vec<String>,
    pub owd: Option<PathBuf>,
    /// Wrap the entry point with a tracer (diagnostic mode).
    pub tracer: Option<Vec<String>>,
    pub extra_binds: Vec<(PathBuf, PathBuf, bool)>,
    /// Kill the app after this many seconds (diagnostic runs).
    pub timeout_secs: Option<u64>,
    /// Don't echo the app's output to our stdout/stderr.
    pub quiet: bool,
    /// Echo the app's standard output on SAM's standard error, so SAM's
    /// own standard output holds only its JSON reply (`--json run`; audit
    /// G-F18).
    pub app_output_to_stderr: bool,
    /// Sandbox check: the helper runs these checks instead of the app.
    pub probe: Option<crate::probe::ProbePlan>,
    /// This is SAM's one automatic restart after the app was refused a
    /// bus name it may now own; never restart again.
    pub name_retry: bool,
    /// Called at once, while the app runs, when this start lacks a
    /// protection layer its settings ask for (app id, app name, the missing
    /// layers): a start from the menu has no terminal for the warning, and
    /// the app may run for hours (review K-4).
    pub on_missing_layers: Option<MissingLayersHook>,
    /// "Start anyway, this time": a protection the settings ask for that
    /// this start cannot set up (SAM's helper missing, the Wayland security
    /// context refused) is reported instead of stopping the start (B2 R75,
    /// R77). Never saved; each start decides again.
    pub start_anyway: bool,
    /// Only the command is shown (`sam-jail command`, the app page): a
    /// missing protection is not a refusal there, the command shows it.
    pub preview: bool,
}

/// See [`LaunchOptions::on_missing_layers`].
pub type MissingLayersHook = fn(&str, &str, &[String]);

/// Everything needed to start a sandbox, plus the explanation for the user.
/// Left in a launch's runtime folder by `Sam::stop` before it signals the app.
pub const STOP_MARKER: &str = "stop-requested";
/// In a launch's runtime folder: the process id of the program the launcher
/// started (Bubblewrap, or pasta with "This computer only"). `Sam::stop`
/// asks only the processes below it to quit (`ops::ask_to_quit`).
pub const SANDBOX_PID: &str = "sandbox-pid";
/// In SAM's data folder: what an app left in places that make the computer
/// run something, moved aside (one folder per app and start).
const MOVED_ASIDE: &str = "moved-aside";

pub struct Prepared {
    pub sandbox: SandboxInfo,
    pub command: SandboxCommand,
    pub context: LaunchContext,
    /// What this start shows the app of the computer's files, decided once
    /// before the start's preparation; it holds no place any more once the
    /// command is built.
    pub plan: sam_sandbox::plan::StartPlan,
    pub warnings: Vec<Warning>,
    pub landlock: bool,
    pub seccomp: bool,
    /// The app may make namespaces of its own (Advanced setting).
    pub allow_userns: bool,
    /// The kernel layers the settings ask for, applied or not (without SAM's
    /// helper they cannot be): what a start is checked against.
    pub wanted_landlock: bool,
    pub wanted_seccomp: bool,
    /// The start relies on Landlock's fence around abstract sockets: the
    /// app shares the host's network namespace, where the X server's and
    /// other abstract sockets of the desktop live, and the kernel has the
    /// fence (Linux 6.12, Landlock ABI 6). Checked like a layer (review K-1).
    pub wanted_fence: bool,
    /// The start binds places SAM's helper checks before the app runs
    /// (`SandboxCommand::checked_places`): the place check is a layer of
    /// its own, missing when the helper did not report it.
    pub wanted_places: bool,
    /// How the app's terminal is handled (see `pty`).
    pub terminal: TerminalMode,
    proxy: Option<DbusProxy>,
    /// SAM's sound relay for this start, if the app has sound.
    sound: Option<crate::sound_relay::SoundRelay>,
    /// The helpers started so far (D-Bus filter, sound relay), for the
    /// keeper that ends them when the launcher is gone (`keeper`).
    helpers: crate::keeper::Helpers,
    /// Whether the app's Wayland socket carries a security context.
    pub wayland_context: bool,
    /// The compositor offers security contexts, but making one failed: the
    /// app got the normal socket. Reported as a missing layer.
    pub wayland_context_failed: bool,
    /// The writable home's protected places before the start (full home
    /// read/write); looked at again when the app has ended.
    pub home_watch: Option<sam_sandbox::HomeWatch>,
    /// The same, kept on disk while the launch runs (`home_shared`).
    home_record: Option<crate::home_shared::Registration>,
    /// Where what the app leaves in those places is moved.
    home_aside: PathBuf,
    /// What another running app had left in those places, moved aside
    /// before this start.
    moved_at_start: Vec<sam_sandbox::MovedAside>,
    wayland: Option<crate::wayland_ctx::WaylandContext>,
    /// Room service for this start, if the app has it.
    rooms: Option<crate::room_service::RoomService>,
    /// SAM's own limit of open files, raised for the handles of the places
    /// this start checks ([`FileLimit`]).
    pub(crate) file_limit: Option<FileLimit>,
    /// The lock of the top of the app's own home, held shared until the
    /// launch ends ([`crate::app_lock::OwnHomeLock`]): a start with the
    /// app's own home kept between starts.
    own_home_lock: Option<crate::app_lock::OwnHomeLock>,
    /// The lock on this start's plan, held until the launch ends: while it
    /// is held, other starts of the app compare their plan with this one
    /// ([`crate::same_plan`]). None for a preview.
    _plan_lock: Option<fs::File>,
    _runtime: RuntimeDir,
}

/// Removes a per-launch runtime directory when the launch is over.
/// The name of a launch's runtime folder: `l<process>-<n>`, `n` counting
/// the launches of this process. Short on purpose: the folder holds the
/// app's sockets (Wayland, bus, sound), whose whole path may have at most
/// 107 characters, below the runtime folder and an app id of up to 46
/// (the 240-app run of 2026-11-20: longer names cost apps with long ids
/// their sound, their bus and the Wayland security context).
fn launch_dir_name() -> String {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("l{}-{n}", std::process::id())
}

/// The process that made a launch's runtime folder, from its name.
pub(crate) fn launch_dir_pid(name: &str) -> Option<u32> {
    name.strip_prefix('l')?.split_once('-')?.0.parse().ok()
}

struct RuntimeDir(PathBuf);
impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
        // The app's runtime folder and SAM's, once no other launch uses them.
        if let Some(app_dir) = self.0.parent() {
            if fs::remove_dir(app_dir).is_ok() {
                if let Some(sam_dir) = app_dir.parent() {
                    let _ = fs::remove_dir(sam_dir);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandPreview {
    pub backend: &'static str,
    pub reason: String,
    pub command: String,
    pub argv: Vec<String>,
    pub notes: Vec<String>,
    pub warnings: Vec<Warning>,
    pub landlock: bool,
    pub seccomp: bool,
    pub dbus_proxy: Option<Vec<String>>,
    /// The app's own variables when SAM's helper sets them for the app,
    /// once its layers are in place: they are then not in `argv` (review
    /// SB-5), and a preview without them would hide what the app gets.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub app_variables: Vec<(String, String)>,
}

impl Prepared {
    pub fn preview(&self) -> CommandPreview {
        let mut argv = vec![self.command.program.to_string_lossy().into_owned()];
        argv.extend(self.command.args.iter().cloned());
        CommandPreview {
            backend: self.sandbox.kind,
            reason: self.sandbox.reason.clone(),
            command: self.command.display(),
            argv,
            notes: self.command.notes.clone(),
            warnings: self.warnings.clone(),
            landlock: self.landlock,
            seccomp: self.seccomp,
            dbus_proxy: self.proxy.as_ref().map(|p| p.args.clone()),
            app_variables: self.command.exec_env.clone(),
        }
    }
}

/// The protection layers SAM's helper applies for this start: Landlock
/// where the app's switch (or the global default) wants it and the kernel
/// has it; the syscall filter where the baseline is on in both the
/// configuration and the app, or the app's own strict switch is on. The
/// strict switch decides by itself (audit D-M13: it did nothing unless a
/// Whether the app gets Room service, and whether SAM's helper goes into
/// its sandbox: for Landlock, the syscall filter, a probe, Room service
/// (its stand-in), or the places the start binds that it checks before the
/// app runs (`places`), each on its own. A probe start has no rooms. The
/// place check comes also for an app whose kernel layers are all off: it
/// keeps the start places locked, which the person did not turn off.
fn helper_wanted(
    landlock: bool,
    seccomp: bool,
    room_service: bool,
    probe: bool,
    places: bool,
) -> Wanted {
    let rooms = room_service && !probe;
    let layers = landlock || seccomp || probe;
    Wanted {
        rooms,
        layers,
        places,
        helper: layers || rooms || places,
    }
}

/// What a start wants SAM's helper for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wanted {
    /// Room service (never on a probe start).
    rooms: bool,
    /// Landlock, the syscall filter or a probe.
    layers: bool,
    /// The check of the places the start binds.
    places: bool,
    /// The helper in the sandbox at all.
    helper: bool,
}

/// The warnings when SAM's helper is missing: each names only what is
/// really lost (the kernel layers the app wanted, Room service, the check
/// of the places the start binds).
fn helper_missing_warnings(want_layers: bool, want_rooms: bool, want_places: bool) -> Vec<Warning> {
    let mut out = Vec::new();
    if want_places {
        out.push(Warning::warn(
            "place-check-unavailable",
            "Place check unavailable",
            "sam-jail-run was not found next to sam-jail; SAM cannot check that each place it binds from the home and each granted folder and opened file is the one it chose before the app starts.",
        ));
    }
    if want_layers {
        out.push(Warning::warn(
            "helper-missing",
            "Kernel restrictions unavailable",
            "sam-jail-run was not found next to sam-jail; Landlock and seccomp are not applied.",
        ));
    }
    if want_rooms {
        out.push(Warning::warn(
            "room-service-failed",
            "Room service unavailable",
            sam_core::i18n::trf(
                "{error}; programs in this app that build a sandbox of their own fail this time",
                &[(
                    "error",
                    &"sam-jail-run was not found next to sam-jail".to_string(),
                )],
            ),
        ));
    }
    out
}

/// The code of the error that stops a start lacking a protection its
/// settings ask for: callers offer "Start anyway, this time"
/// ([`LaunchOptions::start_anyway`]).
pub const PROTECTION_MISSING: &str = "protection-missing";

/// The code of the error that ends a start whose place check found a place
/// that is not the one SAM chose: not a failed start of the app, nothing to
/// repair; callers offer only a new start, which checks again. The app's
/// record keeps its last start that ran and holds this try beside it
/// ([`AppEntry::stopped_try`]), with the place and what SAM moved aside
/// during it.
pub const PLACE_CHANGED: &str = "place-changed";

/// What a start could not set up before the app starts: the kernel
/// layers its settings ask for, because SAM's helper was not found, and
/// the Wayland security context the desktop offers but refused (its
/// error). A desktop without security contexts is not in it: there is
/// nothing SAM could have applied.
struct MissingAtStart<'a> {
    landlock: bool,
    seccomp: bool,
    /// The check of the places the start binds, which SAM's helper makes.
    places: bool,
    wayland: Option<&'a str>,
}

/// Stops the start when it lacks a protection its settings ask for (B2
/// R75, R77; owner, 2026-11-25: "refuse, with override"), unless the person
/// chose "Start anyway" for this start, or it is the sandbox check, which
/// reports each layer itself. Before, such a start went on with a warning
/// only: without its syscall filter and Landlock, or with the
/// compositor's own socket and every privileged Wayland function.
fn protection_check(missing: &MissingAtStart, opts: &LaunchOptions) -> Result<()> {
    if opts.start_anyway || opts.preview || opts.probe.is_some() {
        return Ok(());
    }
    let mut what = Vec::new();
    if missing.landlock {
        what.push(sam_core::i18n::tr("Landlock write protection"));
    }
    if missing.seccomp {
        what.push(sam_core::i18n::tr("the syscall filter"));
    }
    if missing.places {
        what.push(sam_core::i18n::tr(
            "the check that each place SAM binds from the home and each granted folder and opened file is the one SAM chose",
        ));
    }
    let mut why = Vec::new();
    if missing.landlock || missing.seccomp || missing.places {
        why.push(sam_core::i18n::tr(
            "SAM's helper sam-jail-run was not found next to sam-jail",
        ));
    }
    if let Some(e) = missing.wayland {
        what.push(sam_core::i18n::tr("the Wayland security context"));
        why.push(sam_core::i18n::trf(
            "the desktop did not set up the Wayland security context: {error}",
            &[("error", &e)],
        ));
    }
    if what.is_empty() {
        return Ok(());
    }
    Err(sam_core::error::CodedError::new(
        PROTECTION_MISSING,
        sam_core::i18n::trf(
            "SAM did not start the app: it would run without {layers}, which its settings ask for ({why}). Start it anyway only if you trust it without that protection; this applies to that one start.",
            &[("layers", &what.join(", ")), ("why", &why.join("; "))],
        ),
    )
    .into())
}

/// second, global setting was on).
fn wanted_layers(
    perms: &sam_core::permissions::PermissionSet,
    cfg: &Config,
    host: &sam_core::host::HostInfo,
) -> (bool, bool) {
    let landlock = perms
        .advanced
        .landlock
        .unwrap_or(cfg.security.experimental_landlock)
        && host.landlock_abi.is_some();
    let seccomp = (cfg.security.baseline_seccomp && perms.advanced.seccomp_baseline)
        || perms.advanced.seccomp_strict;
    (landlock, seccomp)
}

/// The syscall filter for a start of `app`: its switches, and whether the
/// program it starts is 32-bit, whose 32-bit calls the filter then takes
/// instead of ending the app (review K-3).
fn seccomp_spec(app: &AppEntry) -> kernel::SeccompSpec {
    let perms = &app.profile.permissions;
    kernel::SeccompSpec {
        strict: perms.advanced.seccomp_strict,
        allow_userns: perms.advanced.allow_userns,
        bluetooth: perms.devices.bluetooth,
        i386: app
            .detection
            .as_ref()
            .is_some_and(sam_core::DependencyReport::starts_32_bit_program),
        // An app keeps memfd_create, memfd_secret and shmget; only SAM's
        // unpack sandboxes refuse them.
        unpacking: false,
    }
}

/// A start of `app` with `perms` gets the syscall filter with its 32-bit
/// part, whose socket limit has a gap: a 32-bit socket made through the
/// old `socketcall` call can be of a family the filter would refuse
/// ([`kernel::SeccompSpec::socketcall_unlimited`]). The app page and the
/// sandbox check say so. `perms` are the settings being looked at, which
/// on the app page may differ from the stored ones.
pub(crate) fn socket_limit_incomplete(
    app: &AppEntry,
    perms: &sam_core::permissions::PermissionSet,
    cfg: &Config,
    host: &sam_core::host::HostInfo,
) -> bool {
    wanted_layers(perms, cfg, host).1 && seccomp_spec(app).socketcall_unlimited()
}

/// Environment checks before launching. Returns blocking errors
/// and non-blocking warnings.
pub fn preflight(app: &AppEntry) -> (Vec<String>, Vec<Warning>) {
    let (errors, mut warns) = preflight_record(app);
    if !app.source_path.exists() {
        warns.push(source_missing());
    } else if let Some(x) = &app.extraction {
        if let Ok(SourceStatus::Changed { .. }) =
            fingerprint::check(&app.source_path, &x.source, false)
        {
            // "May not be": when the closing save of an "Unpack Again"
            // failed (another SAM process kept the record lock too long, a
            // full disk), the unpacked copy already holds this file while
            // the record still names the file unpacked before.
            warns.push(Warning::warn(
                "source-stale",
                "AppImage changed",
                "The AppImage changed since SAM last recorded unpacking it, so the unpacked copy SAM starts may not be this file. Unpack it again so that SAM starts this file and its record describes it.",
            ));
        }
    }
    (errors, warns)
}

/// The warning for an AppImage file that is no longer there.
fn source_missing() -> Warning {
    Warning::warn(
        "source-missing",
        "AppImage missing",
        "The selected AppImage no longer exists. SAM runs the last unpacked copy; APPIMAGE is not set.",
    )
}

/// The AppImage file a start shows the app at `$APPIMAGE`: the file at the
/// AppImage's place, opened once and following the links on its way as
/// Bubblewrap did before (a folder moved to another disk with a link left
/// in its place), and only when that very file is the AppImage SAM
/// unpacked, by the fingerprint SAM recorded when it unpacked it, read
/// through the same handle (its device, inode, size and time, and where
/// they differ its checksum). A key or any other file put at that place,
/// through a link or not, by whatever program, is not shown, and the start
/// says why and how to take the new file; `$APPIMAGE` is then not set. The
/// build binds and records this very file from the handle, so one put
/// there after this check ends the start. Every start has a recorded
/// fingerprint: SAM starts only an app it unpacked. Nothing but a regular
/// file is ever opened for reading there ([`sam_core::util::open_regular_only`]):
/// a device, a named pipe, a socket or a folder is not the AppImage, and
/// makes nothing wait. A file SAM cannot open or read is not shown either,
/// with that reason.
fn appimage_to_show(
    app: &AppEntry,
    x: &sam_core::model::ExtractionInfo,
    warns: &mut Vec<Warning>,
) -> Option<sam_core::sandbox::AppImageFile> {
    let name = app.source_path.file_name()?;
    let opened = match sam_core::util::open_regular_only(&app.source_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warns.push(source_missing());
            return None;
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            warns.push(appimage_not_shown());
            return None;
        }
        Err(e) => {
            warns.push(appimage_unreadable(&app.source_path, &e));
            return None;
        }
    };
    match fingerprint::check_file(&opened, &x.source) {
        Ok(SourceStatus::Unchanged | SourceStatus::Touched(_)) => {
            match sam_core::sandbox::AppImageFile::new(name, opened.into()) {
                Ok(shown) => Some(shown),
                Err(e) => {
                    warns.push(appimage_unreadable(&app.source_path, &e));
                    None
                }
            }
        }
        Ok(_) => {
            warns.push(appimage_not_shown());
            None
        }
        Err(e) => {
            warns.push(appimage_unreadable(&app.source_path, &format!("{e:#}")));
            None
        }
    }
}

/// The warning for an AppImage file SAM could not open or read
/// ([`appimage_to_show`]): not shown, for that reason.
fn appimage_unreadable(path: &Path, error: &dyn std::fmt::Display) -> Warning {
    Warning::warn(
        "source-unreadable",
        "AppImage not readable",
        sam_core::i18n::trf(
            "SAM could not open or read {path} to compare it with the AppImage SAM unpacked ({error}), so the app does not see it (APPIMAGE is not set) and SAM starts the unpacked copy.",
            &[("path", &sam_core::util::tildify(path)), ("error", error)],
        ),
    )
}

/// The warning for a file at the AppImage's place that is not the
/// AppImage SAM unpacked ([`appimage_to_show`]).
fn appimage_not_shown() -> Warning {
    Warning::warn(
        "source-stale",
        "AppImage changed",
        "The file at the AppImage's place is not the AppImage SAM unpacked, so the app does not see it (APPIMAGE is not set) and SAM starts the unpacked copy. If you replaced the AppImage yourself, Unpack Again (sam-jail reextract) makes SAM take the new file.",
    )
}

/// The stop for raw Bubblewrap arguments in `perms`, the settings of `app`
/// ([`sam_core::permissions::raw_arguments_stop`]), naming the app as SAM's
/// other stops name it. The app's page shows the same words.
pub(crate) fn raw_arguments_stop_of(
    app: &AppEntry,
    perms: &sam_core::permissions::PermissionSet,
) -> Option<sam_core::error::CodedError> {
    sam_core::permissions::raw_arguments_stop(
        perms,
        &sam_core::util::display_safe(app.display_name(), 80),
        &app.id,
    )
}

/// Ends a start, a sandbox check or `sam-jail command` of an app whose
/// settings still hold raw Bubblewrap arguments, with the code
/// `raw-arguments-removed`, before the app runs and before its sandbox is
/// set up: SAM no longer supports them, and never starts an app with them.
/// (A start may unpack the app again first, in a sandbox of SAM's own that
/// no setting of the app reaches.)
pub fn refuse_raw_arguments(app: &AppEntry) -> Result<()> {
    match raw_arguments_stop_of(app, &app.profile.permissions) {
        Some(stop) => Err(stop.into()),
        None => Ok(()),
    }
}

/// [`preflight`] without looking at the AppImage file itself, which a
/// start reads once ([`appimage_to_show`]).
fn preflight_record(app: &AppEntry) -> (Vec<String>, Vec<Warning>) {
    let mut errors = Vec::new();
    let warns: Vec<Warning> = Vec::new();
    if app.changed_outside {
        errors.push(sam_core::i18n::trf(
            "The settings of {app} were changed outside SAM (by a script, another program or a damaged file). SAM does not start the app until you have looked at them with `sam-jail info {id}` and confirmed them with `sam-jail review {id}`.",
            &[("app", &sam_core::util::display_safe(app.display_name(), 80)), ("id", &app.id)],
        ));
    }
    // Settings nobody has looked at yet (added on the command line without
    // --accept): what the app says about itself chose them (its name and
    // description decide category and network), so the app does not start
    // until a person has confirmed them (audit U-M11).
    if !app.reviewed {
        errors.push(sam_core::i18n::trf(
            "The settings of {app} have not been confirmed yet: SAM chose them partly from what the app says about itself. SAM does not start the app until you have looked at them with `sam-jail info {id}` and confirmed them with `sam-jail review {id}`.",
            &[("app", &sam_core::util::display_safe(app.display_name(), 80)), ("id", &app.id)],
        ));
    }
    if app.content_changed_outside {
        errors.push(sam_core::i18n::trf(
            "The AppImage file of {app} was replaced by something other than a SAM update since it was last unpacked, and it still has the old settings. SAM does not start it until you have looked at it with `sam-jail info {id}` and confirmed it with `sam-jail review {id}`.",
            &[("app", &sam_core::util::display_safe(app.display_name(), 80)), ("id", &app.id)],
        ));
    }
    match &app.extraction {
        None => errors.push(sam_core::i18n::tr(
            "The AppImage has not been unpacked. Use Unpack Again (sam-jail reextract).",
        )),
        Some(x) => {
            if !x.appdir.join(&x.entry).exists() {
                errors.push(sam_core::i18n::trf(
                    "The unpacked app is missing or incomplete ({folder}). Unpack the AppImage again.",
                    &[("folder", &x.appdir.display())],
                ));
            }
        }
    }
    (errors, warns)
}

/// The folder that holds every app's runtime folders, where SAM's helpers
/// (the D-Bus proxy, the sound relay) listen: the app page and the sandbox
/// check count a user folder or bind that leads there as one that leads to
/// where programs outside the sandbox listen, as the sandbox does for its
/// start ([`sam_core::places::ThisStart`]).
pub fn sam_runtime_folders(paths: &Paths) -> Vec<PathBuf> {
    paths
        .runtime_dir("app")
        .parent()
        .map(Path::to_path_buf)
        .into_iter()
        .collect()
}

// A test's step in [`prepare`] right after SAM built the command, before
// Room service opens its sources: where a second program would swap one.
#[cfg(test)]
thread_local! {
    static AFTER_BUILD: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs a test's step set in `AFTER_BUILD`; outside the tests, nothing.
/// A function of its own, so that the step's test-only lines never sit in
/// the middle of [`prepare`].
fn after_build() {
    #[cfg(test)]
    AFTER_BUILD.with(|step| {
        if let Some(step) = step.borrow().as_ref() {
            step();
        }
    });
}

// A test's step in [`prepare`] right after the start's plan holds its
// places, before the preparation of the home: where a second program
// would swap a granted folder after SAM's decision.
#[cfg(test)]
thread_local! {
    static AFTER_PLAN: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs a test's step set in `AFTER_PLAN`; outside the tests, nothing.
fn after_plan() {
    #[cfg(test)]
    AFTER_PLAN.with(|step| {
        if let Some(step) = step.borrow().as_ref() {
            step();
        }
    });
}

pub fn prepare(
    app: &AppEntry,
    opts: &LaunchOptions,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> Result<Prepared> {
    // Raw Bubblewrap arguments: no start, sandbox check or command with
    // them, before anything is made or started (decision 17).
    refuse_raw_arguments(app)?;
    let (errors, mut warnings) = preflight_record(app);
    if let Some(e) = errors.first() {
        bail!("{e}");
    }
    let x = app
        .extraction
        .as_ref()
        .context(sam_core::i18n::tr("the AppImage has not been unpacked"))?;
    // The AppImage file, read once for this start.
    let appimage = appimage_to_show(app, x, &mut warnings);
    let sandbox = crate::bwrap::check(host)?;
    let perms = &app.profile.permissions;

    let own_dirs = paths.sam_dirs(&cfg.extraction.location);
    let sam_runtime = sam_runtime_folders(paths);
    let ctx_w = WarningContext {
        app_needs_network: Some(crate::ops::app_needs_network(app)),
        host: Some(host),
        warn_x11: cfg.security.warn_x11,
        warn_full_home: cfg.security.warn_full_home,
        terminal_program: app.metadata.terminal,
        sam_dirs: &own_dirs,
        sam_runtime: &sam_runtime,
        folder_places: Some(&app.folder_places),
        // The start's plan is decided further down; its notes name the
        // user folders it does not show.
        plan: None,
    };
    warnings.extend(evaluate(perms, &ctx_w));
    // A terminal of its own for a user's start from a terminal, and for a
    // terminal program's test start (see `pty`).
    let interactive = opts.timeout_secs.is_none() && opts.probe.is_none();
    let terminal = TerminalMode::choose(
        app.metadata.terminal,
        pty::is_tty(0),
        pty::is_tty(1),
        interactive,
    );

    // One runtime directory per launch (two instances of an app never share
    // proxy sockets or spec files); removed when `Prepared` is dropped.
    let runtime_dir = paths.runtime_dir(&app.id).join(launch_dir_name());
    // A folder of a finished process that had the same number.
    let _ = fs::remove_dir_all(&runtime_dir);
    fs::create_dir_all(&runtime_dir)?;
    let runtime_guard = RuntimeDir(runtime_dir.clone());
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700));
    }
    let owd = opts
        .owd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| host.home.clone());
    // Set only where the app finds its AppImage file.
    let appimage_env = appimage
        .as_ref()
        .map(|a| a.inside.to_string_lossy().into_owned());
    let mut app_env: Vec<(String, String)> = vec![
        ("APPDIR".into(), "@APPDIR@".into()),
        (
            "ARGV0".into(),
            app.source_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        (
            "XDG_DATA_DIRS".into(),
            "@APPDIR@/usr/share:/usr/local/share:/usr/share".into(),
        ),
        ("XDG_CONFIG_DIRS".into(), "@APPDIR@/etc/xdg:/etc/xdg".into()),
        ("SAM_APP_ID".into(), app.id.clone()),
        // AppImages started from inside the sandbox (launchers, self-restarts)
        // cannot use FUSE there; let their runtime extract to /tmp instead.
        ("APPIMAGE_EXTRACT_AND_RUN".into(), "1".into()),
    ];
    if let Some(v) = appimage_env {
        app_env.push(("APPIMAGE".into(), v));
    }

    let mut ctx = LaunchContext {
        app_id: app.id.clone(),
        app_name: app.display_name().to_string(),
        appdir: x.appdir.clone(),
        sandbox_appdir: PathBuf::from("/opt/app"),
        entry: x.entry.clone(),
        appimage,
        owd,
        args: app
            .profile
            .args
            .iter()
            .cloned()
            .chain(opts.args.iter().cloned())
            .collect(),
        permissions: perms.clone(),
        host: host.clone(),
        private_home: paths.app_home(&app.id),
        runtime_dir: runtime_dir.clone(),
        app_env,
        dbus_proxy_socket: None,
        sound_socket: None,
        wayland_socket: None,
        helper: None,
        own_terminal: terminal != TerminalMode::None,
        tracer: opts.tracer.clone(),
        extra_binds: opts.extra_binds.clone(),
        appdir_overlay: None,
        sam_dirs: own_dirs,
        sam_programs: sam_core::util::own_programs(),
        // Where `own_programs` looks for SAM's programs beside this one: a
        // name missing there is made and locked before a start that shows
        // the folder writable (`prepare_home_protection_alongside`).
        sam_program_folder: std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf)),
        room_socket: None,
        // Looked at right before the plan is decided, below.
        only_start: false,
        // Where each extra folder led when the person granted it: the plan
        // compares the place it binds with it (decision 7 of 2026-11-23),
        // for a start, the sandbox check and a preview alike.
        folder_places: app.folder_places.clone(),
    };
    // The folders that hold apps' data are for this user only, also when
    // an older SAM made them readable for everyone (review F4).
    for d in [
        paths.homes_dir(),
        paths.overlays_dir(),
        paths.data_dir.join(MOVED_ASIDE),
    ] {
        if d.is_dir() {
            let _ = sam_core::util::private_dirs(&paths.data_dir, &d);
        }
    }
    if perms.advanced.writable_appdir && !sam_core::host::bwrap_supports_overlay() {
        warnings.push(Warning::warn(
            "writable-appdir-unavailable",
            "Writable app folder unavailable",
            "The writable app folder needs overlays, which the installed Bubblewrap does not offer (they came with Bubblewrap 0.11), so the app folder stays read-only. Update Bubblewrap to use this setting.",
        ));
    } else if perms.advanced.writable_appdir
        && !sam_core::host::overlay_works_in(&paths.overlays_dir())
    {
        warnings.push(Warning::warn(
            "writable-appdir-unavailable",
            "Writable app folder unavailable",
            format!(
                "The writable app folder keeps the app's changes in {}, but that folder is on a filesystem that cannot hold them (for example a network drive, an encrypted folder or a container's filesystem). The app starts with a read-only app folder instead. Moving SAM's data folder to a local disk makes this setting work.",
                sam_core::util::tildify(&paths.overlays_dir())
            ),
        ));
    } else if perms.advanced.writable_appdir {
        let base = paths.overlays_dir().join(&app.id);
        // Its own layers inside stay as made: the upper one is the app
        // folder's top as the app sees it.
        sam_core::util::private_dirs(&paths.data_dir, &base)?;
        fs::create_dir_all(base.join("upper"))?;
        fs::create_dir_all(base.join("work"))?;
        ctx.appdir_overlay = Some(base);
    }

    if perms.advanced.persistent_home {
        sam_core::util::private_dirs(&paths.data_dir, &ctx.private_home).with_context(|| {
            sam_core::i18n::trf(
                "creating the private home {folder}",
                &[("folder", &ctx.private_home.display())],
            )
        })?;
    }

    // What this start shows the app of the computer's files, decided once
    // (`sam_sandbox::plan`): the count of the places SAM's helper checks,
    // the preparation of the home, the home watch and the command read
    // this one plan. A preview (`sam-jail command`, the app page) only
    // looks: it makes, moves, settles and registers nothing in the home.
    let mode = if opts.preview {
        sam_sandbox::plan::Mode::Look
    } else {
        sam_sandbox::plan::Mode::Hold
    };
    // "Your files" changes what the app's own home holds at the top (an
    // empty leftover of another kind, a link of SAM's with another target)
    // only where no other start of the app runs or is being prepared, looked
    // at right before the decision: in a start running beside it such a name
    // may be a mount point, and removing it takes that start's mount away
    // (checked in the test container: the running start then found nothing
    // at the name). Each start with the app's own home kept holds the lock
    // of its top shared until it ends, and changes it only while it holds
    // that lock alone, taken without waiting; the look at the start folders
    // also counts a start of an older SAM, which holds no such lock.
    let own_home_lock = if mode == sam_sandbox::plan::Mode::Hold
        && ctx.permissions.advanced.persistent_home
        && !ctx.permissions.filesystem.home
    {
        match crate::app_lock::for_own_home(paths, &app.id, crate::app_lock::OWN_HOME_WAIT)? {
            Some(l) => Some(l),
            None => bail!(
                "{}",
                sam_core::i18n::trf(
                    "SAM did not start {app}: another start of it is changing the folder SAM keeps for it. Try again.",
                    &[("app", &sam_core::util::display_safe(app.display_name(), 80))],
                )
            ),
        }
    } else {
        None
    };
    let alone = match &own_home_lock {
        Some(l) => l.alone()?,
        None => false,
    };
    ctx.only_start = mode == sam_sandbox::plan::Mode::Hold
        && alone
        && !another_start_of(paths, &app.id, &runtime_dir);
    let mut plan = sam_sandbox::plan::StartPlan::decide(&ctx, mode);
    // Before the first count, so the count and the plan agree on what is
    // there; then the lock is shared again, so another start can begin.
    let cleared = clear_own_home(&ctx, &plan);
    if let Some(l) = &own_home_lock {
        l.share()?;
    }
    cleared?;
    // The places SAM's helper checks, counted before the plan holds any:
    // room for that many open files first, or a plain refusal.
    let too_many = |count: usize, limit: libc::rlim_t| {
        anyhow::anyhow!(
            "{}",
            sam_core::i18n::trf(
                "SAM did not start {app}: it would hold {count} files and folders open to check them, more than this computer lets one program open ({limit}). Open fewer files with the app at once.",
                &[
                    ("app", &sam_core::util::display_safe(app.display_name(), 80)),
                    ("count", &count.to_string()),
                    ("limit", &limit.to_string()),
                ]
            )
        )
    };
    let places_before = sam_sandbox::places_to_check(&ctx, &plan);
    // What Landlock lets the app write besides the home and the extra
    // sockets, from this start's own plan: no second plan, no second look
    // at the top of the home, no second answer for a user folder or an
    // extra writable folder, so Landlock never lets the app write where
    // the sandbox shows nothing writable.
    let landlock_user_folders = sam_sandbox::writable_user_folders(&ctx, &plan);
    let landlock_extra_folders = sam_sandbox::writable_extra_folders(&plan);
    let landlock_writable = launch_writable_paths(&ctx, &plan);
    let mut file_limit =
        FileLimit::for_handles(places_before).map_err(|limit| too_many(places_before, limit))?;

    let mut proxy = None;
    let mut sound = None;
    let mut helpers = crate::keeper::Helpers::default();
    let mut wayland = None;
    let mut wayland_context_failed = false;
    // The Wayland security context's error, if making one failed (B2 R77;
    // see `protection_check`).
    let mut wayland_error: Option<String> = None;
    let home_watch;
    let mut home_record = None;
    let mut moved_at_start = Vec::new();
    let home_aside = paths
        .data_dir
        .join(MOVED_ASIDE)
        .join(&app.id)
        .join(now().to_string());
    let mut landlock = false;
    let mut seccomp = false;
    // SAM's helper's file, written once the sandbox is built (it holds the
    // app's own variables from the build).
    let mut helper_spec: Option<kernel::SandboxSpec> = None;
    let wanted_landlock: bool;
    let wanted_seccomp: bool;
    // Room service needs SAM's helper in the sandbox (its stand-in for
    // Bubblewrap), even where the app itself gets no layer from it.
    let (want_landlock, want_seccomp) = wanted_layers(perms, cfg, host);
    // Whether this start binds places as SAM judges them, which SAM's
    // helper checks inside the finished sandbox before the app runs: nearly
    // every start (the AppImage file, the home, the app's own home, the
    // fonts), so the helper comes for nearly every start (owner decision C1).
    let places_expected = places_before > 0;
    let wanted = helper_wanted(
        want_landlock,
        want_seccomp,
        perms.advanced.room_service,
        opts.probe.is_some(),
        places_expected,
    );
    let helper_found = if wanted.helper {
        crate::find_helper()
    } else {
        None
    };
    // The Wayland security context first too, so that a start that cannot
    // have it stops before anything else is set up for it.
    if perms.display.wayland && !perms.display.wayland_privileged {
        if let Some(display) = &host.sockets.wayland {
            let instance = runtime_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // The compositor names the app's windows after this ID (KWin
            // uses it instead of the app's own); it must be the name of
            // SAM's menu entry, or the taskbar shows a generic icon.
            match crate::wayland_ctx::start(display, &runtime_dir, &Paths::launcher_id(&app.id), &instance) {
                Ok(Some(w)) => {
                    ctx.wayland_socket = Some(w.socket.clone());
                    wayland = Some(w);
                }
                Ok(None) => warnings.push(Warning::info(
                    "wayland-context-unsupported",
                    "Wayland functions not restricted",
                    "This desktop does not support Wayland security contexts, so the app can use every Wayland function it offers, including privileged ones some desktops provide (clipboard history, screen capture).",
                )),
                Err(e) => {
                    wayland_context_failed = true;
                    wayland_error = Some(format!("{e:#}"));
                    warnings.push(Warning::warn("wayland-context-failed", "Wayland security context failed", sam_core::i18n::trf("{error}; the app uses the normal Wayland socket", &[("error", &format!("{e:#}"))])));
                }
            }
        }
    }
    // A protection the settings ask for and this start could not set up
    // stops the start, unless the person chose "Start anyway" for this one
    // start (B2 R75, R77; owner, 2026-11-25). Before anything is taken over
    // or started for it: the shared home's planted files, the bus filter,
    // the sound relay (review of the fix).
    let helper_missing = wanted.helper && helper_found.is_none();
    protection_check(
        &MissingAtStart {
            landlock: helper_missing && want_landlock,
            seccomp: helper_missing && want_seccomp,
            places: helper_missing && places_expected,
            wayland: wayland_error.as_deref(),
        },
        opts,
    )?;
    {
        sam_sandbox::write_identity_files(&ctx)?;
        // Launches that can write start places take turns here: each takes
        // over what the running ones saw at their start and keeps its own
        // record on disk (`home_shared`, review 2026-11-23 F1 and F2). This
        // wait for the records of the running apps has no time limit yet.
        // A preview neither waits nor keeps a record, and settles nothing a
        // launch whose launcher is gone left behind: nothing of it runs.
        let shared = if mode == sam_sandbox::plan::Mode::Hold && plan.writes_start_places() {
            // What is moved aside comes from the person's home: for them
            // only (review F4).
            let _ =
                sam_core::util::private_dirs(&paths.data_dir, &paths.data_dir.join(MOVED_ASIDE));
            Some(crate::home_shared::Shared::open(paths)?)
        } else {
            None
        };
        // What the last look for a launch whose launcher is gone moved aside
        // or put back, before this start's own look below.
        let (others, mut settled) = shared
            .as_ref()
            .map(crate::home_shared::Shared::running_and_settled)
            .unwrap_or_default();
        // A start whose sandbox SAM's helper checks holds each place it
        // binds from here on, as its decision judged it, so the helper
        // checks the very place SAM opened here: after any wait for the
        // records of the running apps above, which has no time limit, so
        // that no granted place is held through it, and before the home is
        // prepared and the command built. Without the helper (a start
        // begun anyway) nothing checks that record: SAM looks at each place
        // when it binds it, as before, which stops at a link on its way. A
        // preview holds nothing.
        if helper_found.is_some() {
            plan.hold();
        }
        after_plan();
        // Not where a running launch saw nothing: its watch would move it
        // aside at once (review B2 R52). A name of SAM's programs it cannot
        // guard ends every caller here, the start, the sandbox check and
        // the preview, before the bus filter, the sound relay and the
        // sandbox are set up (owner decision of 2026-11-30: a link there
        // stops the start); a preview makes nothing there.
        sam_sandbox::prepare_home_protection_alongside(&ctx, &plan, &others)?;
        // After the folders above are made, so they do not count as new.
        // The plan answers once whether the start can write a start place,
        // so a start with a watch always has its shared record. A preview
        // takes no watch.
        home_watch = match mode {
            sam_sandbox::plan::Mode::Hold => {
                sam_sandbox::HomeWatch::before_alongside(&ctx, &plan, &others)
            }
            sam_sandbox::plan::Mode::Look => None,
        };
        if let (Some(s), Some(w)) = (&shared, &home_watch) {
            let name = format!(
                "{}-{}",
                runtime_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                app.id
            );
            let record = s.register(&name, w, &home_aside)?;
            // What a running app planted in a place this launch takes over
            // as empty, or in place of a link, goes before this one starts
            // (in this launch's turn).
            let (moved, changed) = record.first_look();
            moved_at_start = moved;
            settled.extend(changed);
            home_record = Some(record);
        }
        drop(shared);
        // SAM decided what the start shows before these looks put back a
        // link an app had changed or moved aside what one had planted, so
        // the decision may have followed the changed way to a place never
        // granted, or read a planted file (where the user folders are) or
        // a link in a planted folder. Whatever lies behind it, the start
        // ends as a place that changed, and the next start decides on the
        // home as it is now (owner decision B of 2026-12-02): once per
        // change, in any home SAM keeps a record of, so an app that keeps
        // changing a watched place stops each start again.
        if let Some(place) = settled.into_iter().next() {
            let message = sam_core::i18n::trf(
                "SAM did not start the app: after it had chosen what this start shows, it undid what an app had changed at {changed}: it put back a link or moved aside what the app had left there. Try again.",
                &[("changed", &sam_core::util::tildify(&place))],
            );
            return Err(with_moved(
                anyhow::Error::new(sam_core::error::ChangedPlace {
                    place,
                    message,
                    ..Default::default()
                }),
                &moved_at_start,
            ));
        }
        // An extra folder that leads somewhere else than where it led when
        // the person granted it stops the start here, before anything of
        // the app runs, as a place that changed: the try is kept with both
        // places, which the app's page shows, and the person confirms the
        // new place or puts the link back (decision 7 of 2026-11-23). The
        // plan binds and holds none of them; starting again does not help.
        // Only after SAM's own look at the home: a link an app changed in a
        // watched place on the way to such a folder (`~/.config`) is put
        // back first and stops the start once, as above, and the next start
        // compares the folder on the home as it is then.
        let moved = plan.moved_folders();
        if let Some(first) = moved.first() {
            let place = sam_core::util::expand_home(&first.folder);
            let message =
                sam_core::places::moved_folders_message(app.display_name(), &app.id, &moved);
            return Err(with_moved(
                anyhow::Error::new(sam_core::error::ChangedPlace {
                    place,
                    message,
                    moved_folders: moved,
                    ..Default::default()
                }),
                &moved_at_start,
            ));
        }
        if perms.dbus.session.mode == DbusMode::Filtered
            && host.tools.xdg_dbus_proxy.is_some()
            && host.sockets.dbus_session.is_some()
        {
            let mut bus = perms.effective_session_bus();
            // Every name the app may own, checked again at every start: a
            // name an app installed since then, another SAM app or a
            // desktop service has is left out (audit D-M6, L-F13).
            let check = crate::own_names::NameCheck::for_app(app, host, paths);
            let tray = bus.tray_own_names();
            bus.own.retain(|name| {
                if tray.contains(name) {
                    return true;
                }
                match check.refused(name) {
                    None => true,
                    Some(why) => {
                        warnings.push(Warning::warn(
                            "dbus-own-refused",
                            "D-Bus name not allowed",
                            sam_core::i18n::trf(
                                "The app may not own {name}: {why}.",
                                &[("name", name), ("why", &why)],
                            ),
                        ));
                        false
                    }
                }
            });
            match DbusProxy::start(
                host,
                &bus,
                &runtime_dir,
                &app.id,
                &|n| check.refused(n).is_none(),
                &mut helpers,
            ) {
                Ok(p) => {
                    ctx.dbus_proxy_socket = Some(p.socket.clone());
                    for (name, why) in &p.refused {
                        warnings.push(Warning::warn(
                            "dbus-own-refused",
                            "D-Bus name not allowed",
                            sam_core::i18n::trf(
                                "The app may not own {name}: {why}.",
                                &[("name", &name), ("why", &why)],
                            ),
                        ));
                    }
                    proxy = Some(p);
                }
                Err(e) => warnings.push(Warning::warn(
                    "dbus-proxy-failed",
                    "D-Bus proxy failed",
                    sam_core::i18n::trf(
                        "{error}; the session bus is off for this start",
                        &[("error", &format!("{e:#}"))],
                    ),
                )),
            }
        }
        if perms.audio.enabled {
            match crate::sound_relay::SoundRelay::start_for_launch(host, &runtime_dir, &mut helpers)
            {
                Ok(r) => {
                    ctx.sound_socket = Some(r.socket.clone());
                    sound = Some(r);
                }
                Err(e) => warnings.push(sound_without_relay(&perms.audio, host, &format!("{e:#}"))),
            }
        }
        // Landlock and seccomp are applied by SAM's helper inside the sandbox
        // (found above, before the protection check).
        wanted_landlock = want_landlock;
        wanted_seccomp = want_seccomp;
        if wanted.helper {
            match helper_found {
                Some(helper) => {
                    let spec = kernel::SandboxSpec {
                        landlock: want_landlock.then(|| {
                            kernel::landlock_spec(
                                perms,
                                host,
                                &format!("/run/user/{}", host.uid),
                                &landlock_user_folders,
                                &landlock_extra_folders,
                                &landlock_writable,
                            )
                        }),
                        seccomp: want_seccomp.then(|| seccomp_spec(app)),
                        // The sandbox check, with its file checks taken
                        // from this start's plan and what it rebuilds
                        // expected as the start shows it.
                        probe: opts.probe.clone().map(|p| {
                            crate::verify::at_the_start(p, &plan, perms, cfg, paths, host)
                        }),
                        env: Vec::new(),
                        places: Vec::new(),
                    };
                    helper_spec = Some(spec);
                    ctx.helper = Some(sam_core::sandbox::SandboxHelper {
                        binary: helper,
                        spec: runtime_dir.join("sandbox.json"),
                    });
                    landlock = want_landlock;
                    seccomp = want_seccomp;
                }
                None => warnings.extend(helper_missing_warnings(
                    wanted.layers,
                    wanted.rooms,
                    wanted.places,
                )),
            }
        }
    }

    // Room service: its socket exists before the sandbox is built (the
    // sandbox shows it), its rules come from the sandbox once built. It
    // needs SAM's helper in the app's sandbox (the stand-in for bwrap).
    let mut rooms = None;
    if let (true, true, Some(bwrap)) = (
        helper_wanted(
            false,
            false,
            perms.advanced.room_service,
            opts.probe.is_some(),
            false,
        )
        .rooms,
        ctx.helper.is_some(),
        host.tools.bwrap.as_ref().map(|t| t.path.clone()),
    ) {
        if !crate::room_service::bwrap_builds_rooms(&bwrap) {
            // No room could be built: programs keep the computer's own
            // Bubblewrap, as before Room service.
            warnings.push(Warning::warn(
                "room-service-failed",
                "Room service unavailable",
                "This Bubblewrap cannot show places by handle (--ro-bind-fd, Bubblewrap 0.10 or newer); programs in this app that build a sandbox of their own use it as before Room service.",
            ));
        } else {
            match crate::room_service::RoomService::open(&runtime_dir)
            .and_then(|r| write_room_standin(&runtime_dir, &bwrap).map(|()| r))
        {
            Ok(r) => {
                ctx.room_socket = Some(r.socket.clone());
                rooms = Some((r, bwrap));
            }
            Err(e) => warnings.push(Warning::warn(
                "room-service-failed",
                "Room service unavailable",
                sam_core::i18n::trf(
                    "{error}; programs in this app that build a sandbox of their own fail this time",
                    &[("error", &format!("{e:#}"))],
                ),
            )),
        }
        }
    }
    // SAM holds one open handle per checked place while the sandbox is
    // built: room for them, or a plain refusal. Counted again now, after
    // the home was prepared: the start places made there are locked, and
    // so checked, too.
    let places_to_check = sam_sandbox::places_to_check(&ctx, &plan);
    file_limit
        .room_for(places_to_check)
        .map_err(|limit| too_many(places_to_check, limit))?;
    // A place SAM finds changed here ends the start with what its first
    // look moved aside before, which the try keeps (owner decision A).
    let built = sam_sandbox::Bubblewrap.build_from(&ctx, &plan);
    // The launcher's own handles go now, the plan's and the one of the
    // AppImage file: the command's copy of each place it binds is held no
    // longer than the other places SAM checks, so a drive that holds one
    // can be unmounted while the app runs.
    plan.release();
    if let Some(img) = ctx.appimage.as_mut() {
        img.release();
    }
    file_limit.settle();
    let mut command = built.map_err(|e| with_moved(e, &moved_at_start))?;
    after_build();
    refuse_unexpected_unchecked_places(&command, &ctx, places_expected, opts)
        .map_err(|e| with_moved(e, &moved_at_start))?;
    // Bubblewrap never walks a link the app planted in a tree it can write
    // (owner decision of 2026-11-30, part B): for every start, the sandbox
    // check and the preview alike, once the command is built and before
    // Bubblewrap runs, Room service serves the start or "This computer
    // only" wraps the command. The D-Bus filter and the sound relay already
    // run by now; a stop here ends them with the rest of the start.
    refuse_planted_links(&command, &ctx).map_err(|e| with_moved(e, &moved_at_start))?;
    // Both only for a start that runs: a preview runs nothing.
    let plan_lock = if mode == sam_sandbox::plan::Mode::Hold {
        // A place Bubblewrap cannot make in a folder shown read-only (a
        // socket's fixed name in a runtime folder or `/tmp` granted
        // read-only) would fail the start in Bubblewrap's own words, and a
        // link at such a socket's place, or on the way to it, would lead
        // Bubblewrap where the link points.
        if let Some(stop) = crate::read_only_places::stop_in_read_only(
            &command.args,
            &crate::read_only_places::shared_folders(ctx.host.uid),
        ) {
            return Err(crate::read_only_places::refusal(&ctx.app_name, &stop));
        }
        // A start runs beside the app's other running starts only with the
        // same plan (`same_plan`): otherwise a running copy could plant a
        // link on the way to a place this start's Bubblewrap makes and that
        // copy holds no mount at. Stops at once, never waits. The plan's
        // lock is held until the start has ended.
        Some(share_plan_with_running(&command, &ctx, &plan, paths)?)
    } else {
        None
    };
    if let (Some(mut spec), Some(helper)) = (helper_spec, &ctx.helper) {
        spec.env = command.exec_env.clone();
        // Checked first inside the sandbox, before every layer and the app.
        spec.places = command.checked_places.clone();
        fs::write(&helper.spec, serde_json::to_vec_pretty(&spec)?)?;
    }
    let rooms = rooms.map(|(mut service, bwrap)| {
        let watched: Vec<PathBuf> = command
            .watched_devices
            .iter()
            .map(|d| d.path.clone())
            .collect();
        // With what SAM judged at the places it checks for the app: a room
        // never shows a source that differs from it.
        let plan = crate::room_rules::FloorPlan::from_bwrap_args(&command.args).map(|p| {
            p.without_devices(&watched)
                .with_checked_places(&command.checked_places)
        });
        let room_ctx = room_context(
            &ctx,
            &command.args,
            plan.clone().unwrap_or_default(),
            bwrap,
            kernel::landlock_spec(
                perms,
                host,
                &format!("/run/user/{}", host.uid),
                &landlock_user_folders,
                &landlock_extra_folders,
                &landlock_writable,
            ),
        );
        match plan {
            Ok(_) => {
                service.serve(room_ctx);
                // A place of the app could not be opened: no room this start.
                if let Some(e) = service.refusing() {
                    warnings.push(Warning::warn(
                        "room-service-failed",
                        "Room service unavailable",
                        sam_core::i18n::trf(
                            "{error}; programs in this app that build a sandbox of their own fail this time",
                            &[("error", &e)],
                        ),
                    ));
                }
            }
            Err(e) => {
                warnings.push(Warning::warn(
                    "room-service-failed",
                    "Room service unavailable",
                    sam_core::i18n::trf(
                        "{error}; programs in this app that build a sandbox of their own fail this time",
                        &[("error", &e)],
                    ),
                ));
                // The sandbox shows the socket: it stays, and refuses.
                service.serve_refusing(room_ctx, e);
            }
        }
        service
    });
    if perms.network.mode == sam_core::permissions::NetworkMode::Localhost {
        if let Err(e) = crate::netns::wrap_localhost(
            &mut command,
            &perms.network.valid_host_ports(),
            &perms.network.valid_app_ports(),
        ) {
            // Without pasta, fall back to no network at all.
            command.args.insert(0, "--unshare-net".into());
            warnings.push(Warning::warn(
                "localhost-unavailable",
                "\"This computer only\" unavailable",
                sam_core::i18n::trf("{error}. Until then the app starts with no network at all, never with internet access.", &[("error", &format!("{e:#}"))]),
            ));
        }
    }
    let wayland_context = wayland.is_some();
    let wanted_places = !command.checked_places.is_empty();
    Ok(Prepared {
        sandbox,
        command,
        context: ctx,
        plan,
        warnings,
        landlock,
        seccomp,
        allow_userns: perms.advanced.allow_userns,
        wanted_landlock,
        wanted_seccomp,
        wanted_fence: wanted_landlock
            && perms.network.mode == sam_core::permissions::NetworkMode::Full
            && host.landlock_abi.is_some_and(|v| v >= 6),
        wanted_places,
        file_limit: Some(file_limit),
        terminal,
        proxy,
        sound,
        helpers,
        wayland_context,
        wayland_context_failed,
        home_watch,
        home_record,
        home_aside,
        moved_at_start,
        wayland,
        rooms,
        own_home_lock,
        _plan_lock: plan_lock,
        _runtime: runtime_guard,
    })
}

/// Room service's stand-in for Bubblewrap, first on the app's PATH: a link
/// named `bwrap` to SAM's helper (its place inside the sandbox), which
/// serves as the stand-in when started under that name, and beside it the
/// computer's Bubblewrap version line, which the stand-in answers to
/// `--version`. No script: a shell in between could leave its script's
/// file open in the helper, and the room would get it (see
/// room_service::STANDIN_TARGET). In `bin` (with the link openers) and in
/// `bin-rooms` (for apps without the session bus, which get no link
/// openers).
fn write_room_standin(runtime_dir: &Path, bwrap: &Path) -> Result<()> {
    use crate::room_service::{plain_version, STANDIN_NAME, STANDIN_TARGET, STANDIN_VERSION_FILE};
    #[expect(clippy::disallowed_methods, reason = "way out: bwrap --version")]
    let mut cmd = Command::new(bwrap);
    let version = cmd
        .arg("--version")
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    // Only plain characters go into the file.
    let version = plain_version(&version);
    for dir in ["bin", "bin-rooms"] {
        let d = runtime_dir.join(dir);
        fs::create_dir_all(&d)?;
        // Every start has a new, empty runtime folder (see prepare), so
        // no stand-in is in the way. The link leads nowhere outside the
        // sandbox; inside, it leads to SAM's helper.
        std::os::unix::fs::symlink(STANDIN_TARGET, d.join(STANDIN_NAME))?;
        // The app reads it as the same user, whatever the umask.
        fs::write(d.join(STANDIN_VERSION_FILE), &version)?;
    }
    Ok(())
}

/// Paths mounted writable only for this launch, from its plan `plan`:
/// files and folders named on the command line, what "your files" shows
/// writable (each entry at the top of the home and each place outside the
/// home where a link there leads, [`sam_sandbox::writable_this_start`]),
/// and writable extra binds. The user folders and the extra writable
/// folders come from the plan on their own
/// ([`sam_sandbox::writable_user_folders`],
/// [`sam_sandbox::writable_extra_folders`]).
fn launch_writable_paths(ctx: &LaunchContext, plan: &sam_sandbox::plan::StartPlan) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = sam_sandbox::writable_this_start(plan);
    out.extend(
        ctx.extra_binds
            .iter()
            .filter(|(_, _, rw)| *rw)
            .map(|(_, dest, _)| dest.clone()),
    );
    if ctx.permissions.advanced.writable_appdir {
        out.push(ctx.sandbox_appdir.clone());
    }
    out
}

/// Did the failure come from the sandbox setup rather than the app? Also
/// whether Bubblewrap itself reported it (decisions go by that, never by
/// the summary, which is translated).
fn classify_failure(code: Option<i32>, stderr_head: &str) -> (bool, String, bool) {
    let first_bwrap = stderr_head
        .lines()
        .find(|l| l.starts_with("bwrap:"))
        .map(str::to_string);
    match code {
        Some(_) if first_bwrap.is_some() => (
            true,
            sam_core::i18n::trf(
                "sandbox setup failed: {reason}",
                &[("reason", &first_bwrap.unwrap_or_default())],
            ),
            true,
        ),
        Some(126) => (
            true,
            sam_core::i18n::tr(
                "the entry point could not be executed (permission denied or wrong format)",
            ),
            false,
        ),
        // The loader names the missing library itself: say that first.
        Some(127) if missing_library(stderr_head).is_some() => (
            true,
            sam_core::i18n::trf(
                "a library the app needs is not available inside the sandbox: {library}",
                &[("library", &missing_library(stderr_head).unwrap_or_default())],
            ),
            false,
        ),
        Some(127) => (
            true,
            sam_core::i18n::tr(
                "the entry point or one of its interpreters was not found inside the sandbox",
            ),
            false,
        ),
        _ => (false, String::new(), false),
    }
}

/// The library the loader could not find (`error while loading shared
/// libraries: libfoo.so.1: cannot open …`), if it said so.
fn missing_library(stderr_head: &str) -> Option<String> {
    let rest = stderr_head
        .lines()
        .find_map(|l| l.split_once("error while loading shared libraries: "))?
        .1;
    let name = rest.split(':').next()?.trim();
    (!name.is_empty() && name.len() < 200).then(|| sam_core::util::display_safe(name, 120))
}

const STDERR_HEAD_LIMIT: usize = 16 * 1024;

/// Starts the app in its sandbox and waits until it ends (or until
/// `opts.timeout_secs`). Writes the launch log and saves the outcome in the
/// app's entry.
/// The sandbox dies with this launcher, however the launcher ends (even
/// SIGKILL, when no clean-up code runs). Bubblewrap's --die-with-parent
/// covers the processes inside; this covers the process started here,
/// which is pasta with "This computer only": without it pasta, and with it
/// the sandbox, would outlive the launcher. Where the kernel drops this
/// signal when pasta starts, SAM's keeper ends pasta (`keeper`).
pub(crate) fn die_with_launcher(cmd: &mut Command) {
    let launcher = std::process::id();
    // SAFETY: runs between fork and exec and calls only prctl, getppid and
    // _exit, which are async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            // The launcher may have died before prctl took effect.
            if libc::getppid() as u32 != launcher {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

/// Stops a start whose command binds places that SAM's helper will not
/// check (no helper in this sandbox) and that SAM did not expect when it
/// asked about missing protections (`expected`): a file named on the
/// command line made in between, say. "Start anyway" for another missing
/// layer (Landlock) never covers such a place, which the person was not
/// told about. A start whose places were expected and whose helper is
/// missing has been refused before, or the person chose to start it anyway
/// without the check; a preview starts nothing.
fn refuse_unexpected_unchecked_places(
    command: &SandboxCommand,
    ctx: &LaunchContext,
    expected: bool,
    opts: &LaunchOptions,
) -> Result<()> {
    if command.checked_places.is_empty() || ctx.helper.is_some() || expected || opts.preview {
        return Ok(());
    }
    let place = command.checked_places[0].at.clone();
    let message = sam_core::i18n::trf(
        "SAM did not start {app}: {path}, a place it binds, changed while SAM prepared the start. Try again.",
        &[
            ("app", &sam_core::util::display_safe(&ctx.app_name, 80)),
            ("path", &sam_core::util::tildify(&place)),
        ],
    );
    Err(anyhow::Error::new(sam_core::error::ChangedPlace {
        place,
        message,
        ..Default::default()
    }))
}

/// Whether another start of the app `id` runs or is being prepared beside
/// the start whose folder is `own`: another start folder of the app
/// (`l<process>-<n>`) whose launch holds its lock, or whose process still
/// lives (a start being prepared takes its lock only when the app starts).
/// Only where none does may a start change what the app's own home holds
/// at the top ([`LaunchContext::only_start`]). A folder SAM cannot read,
/// and a process number taken again by another program, count as another
/// start: that changes nothing.
fn another_start_of(paths: &Paths, id: &str, own: &Path) -> bool {
    let entries = match fs::read_dir(paths.runtime_dir(id)) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    entries.into_iter().any(|e| {
        let Ok(e) = e else {
            return true;
        };
        let at = e.path();
        if at == own {
            return false;
        }
        let Some(pid) = launch_dir_pid(&e.file_name().to_string_lossy()) else {
            return false;
        };
        lock_held(&at.join("running.lock")) || Path::new(&format!("/proc/{pid}")).exists()
    })
}

/// The app's own home kept between starts, opened as a handle (`O_PATH`,
/// a folder): links on the way to it are followed, as for SAM's own data
/// folder, which holds them; below it, nothing SAM does here follows one.
fn open_own_home(own: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(own)
        .map(std::os::fd::OwnedFd::from)
}

/// Removes `name` directly beneath the open folder `dir`, never following
/// a link, only while it is what `want` says: an empty folder, an empty
/// file, or a link with that target. Without `want` (the leftovers after a
/// run), only an empty folder or an empty file, anything else is kept.
/// `Ok(true)`: removed; `Ok(false)`: nothing there, or kept; an error where
/// `want` is no longer what is there.
fn remove_beneath_if(
    dir: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    want: Option<&sam_sandbox::plan::OwnFound>,
) -> std::io::Result<bool> {
    use sam_sandbox::plan::OwnFound;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: an all-zero `stat` is a valid value for fstatat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open folder, `c` a NUL-terminated name, `st` ours.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(false),
            _ => Err(e),
        };
    }
    let kind = st.st_mode & libc::S_IFMT;
    let (folder, file, link) = (
        kind == libc::S_IFDIR,
        kind == libc::S_IFREG,
        kind == libc::S_IFLNK,
    );
    let link_to = |target: &Path| {
        let mut buf = vec![0u8; 4096];
        // SAFETY: `buf` holds `buf.len()` bytes; readlinkat writes at most that.
        let n = unsafe {
            libc::readlinkat(
                dir.as_raw_fd(),
                c.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        usize::try_from(n).is_ok_and(|n| &buf[..n] == target.as_os_str().as_bytes())
    };
    let flag = match want {
        Some(OwnFound::EmptyFolder) if folder => libc::AT_REMOVEDIR,
        Some(OwnFound::EmptyFile) if file && st.st_size == 0 => 0,
        Some(OwnFound::Link(t)) if link && link_to(t) => 0,
        Some(_) => return Err(std::io::Error::from_raw_os_error(libc::EEXIST)),
        None if folder => libc::AT_REMOVEDIR,
        None if file && st.st_size == 0 => 0,
        None => return Ok(false),
    };
    // SAFETY: as above; unlinkat never follows a link at the name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), flag) } != 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) => Ok(false),
            // A folder no longer empty is kept, after a run as before one
            // (where it then ends the start).
            Some(libc::ENOTEMPTY | libc::EEXIST) if want.is_none() => Ok(false),
            _ => Err(e),
        };
    }
    Ok(true)
}

/// Clears what keeps an entry of "your files", or a link SAM makes at the
/// top of the home, from being made in the app's own home kept between
/// starts ([`sam_sandbox::plan::StartPlan::own_home_to_clear`]): each name
/// below a handle of that home, never following a link, and only while it
/// is still exactly what SAM found there (an empty leftover of another
/// kind, or a link of SAM's own with another target). The plan lists one
/// only where no other start of the app runs, and only for a start; a
/// preview clears nothing. One that changed since SAM read it ends the
/// start as a place that changed: trying again reads it anew.
fn clear_own_home(ctx: &LaunchContext, plan: &sam_sandbox::plan::StartPlan) -> Result<()> {
    let clear = plan.own_home_to_clear();
    if clear.is_empty() {
        return Ok(());
    }
    // The home itself where no name is given: never with a trailing `/`.
    let changed = |name: &std::ffi::OsStr, e: std::io::Error| {
        let place = match name.is_empty() {
            true => ctx.private_home.clone(),
            false => ctx.private_home.join(name),
        };
        let message = sam_core::i18n::trf(
            "SAM did not start the app: {place}, in the folder SAM keeps for the app, changed while SAM prepared the start ({error}). Try again.",
            &[
                ("place", &sam_core::util::tildify(&place)),
                ("error", &e),
            ],
        );
        anyhow::Error::new(sam_core::error::ChangedPlace {
            place,
            message,
            ..Default::default()
        })
    };
    let dir = open_own_home(&ctx.private_home).map_err(|e| changed(std::ffi::OsStr::new(""), e))?;
    for (name, found) in clear {
        remove_beneath_if(&dir, name, Some(found)).map_err(|e| changed(name, e))?;
    }
    Ok(())
}

/// After the run, with "your files" and the app's own home kept between
/// starts, where no other start of the app runs: removes each leftover of
/// this start ([`sam_sandbox::plan::StartPlan::own_home_leftovers`]) that
/// is still an empty folder or an empty file, below a handle of that home,
/// never following a link, so the app does not see an empty one of a
/// folder or file the person removes later; and names each visible file or
/// folder at the top of that home that was not there before the start and
/// is no place of this start's mounts: the app saved it directly in its
/// home folder, where it stays (in Files This App Saved), each name safe to
/// show ([`sam_core::util::display_safe`]: the app chose it). Reads names
/// only. Without the home kept, the app's home is thrown away; with the
/// whole home, the start holds no place of "your files" in the app's own
/// home; either way the start holds no lock of it (`lock` is `None`), and
/// with another start of the app running or being prepared a name may be
/// its mount point: SAM does neither then, and says so where it made
/// leftovers. Only while this start holds the lock of that home's top
/// alone (`lock`, taken without waiting, [`crate::app_lock::OwnHomeLock`]).
fn tidy_own_home(
    ctx: &LaunchContext,
    plan: &sam_sandbox::plan::StartPlan,
    paths: &Paths,
    lock: Option<&crate::app_lock::OwnHomeLock>,
) -> (Vec<String>, Option<String>) {
    if !ctx.permissions.filesystem.files.is_granted() {
        return (Vec::new(), None);
    }
    let alone = lock.is_some_and(|l| l.alone().unwrap_or(false))
        && !another_start_of(paths, &ctx.app_id, &ctx.runtime_dir);
    if !alone {
        // Where the look at the start folders vetoes it, the lock taken
        // alone goes back at once: a start that begins now must not wait
        // for this launch to end.
        if let Some(l) = lock {
            let _ = l.share();
        }
        let note = (!plan.own_home_leftovers().is_empty()).then(|| {
            sam_core::i18n::tr(
                "SAM left the empty folders and files it made for your files in the app's home folder: another start of the app runs, and SAM changes nothing there while it does.",
            )
        });
        return (Vec::new(), note);
    }
    if let Ok(dir) = open_own_home(&ctx.private_home) {
        for name in plan.own_home_leftovers() {
            let _ = remove_beneath_if(&dir, name, None);
        }
    }
    // Shared again: the next start of the app need not wait for this
    // launch to end.
    if let Some(l) = lock {
        let _ = l.share();
    }
    let before = plan.own_home_before();
    let made = plan.places_made_at_the_top();
    let mut now: Vec<std::ffi::OsString> = fs::read_dir(&ctx.private_home)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    now.sort();
    let saved = now
        .into_iter()
        .filter(|n| !n.to_string_lossy().starts_with('.'))
        .filter(|n| !before.contains(n) && !made.contains(n))
        .map(|n| sam_core::util::display_safe(&n.to_string_lossy(), 80))
        .collect();
    (saved, None)
}

/// What Room service serves the start of `ctx` with ([`prepare`]): the
/// app's floor plan `plan`, the computer's Bubblewrap `bwrap`, the app's
/// Landlock rules `landlock`, SAM's filter for rooms, and the trees the
/// app can write ([`writable_trees`] of the start's command `args`: its
/// private home, the layer with a writable app folder, and every folder of
/// the computer the start shows writable), below which a room's Bubblewrap
/// never walks a link the app planted (owner decision of 2026-11-30, part
/// B).
fn room_context(
    ctx: &LaunchContext,
    args: &[String],
    plan: crate::room_rules::FloorPlan,
    bwrap: PathBuf,
    landlock: kernel::LandlockSpec,
) -> crate::room_service::RoomContext {
    let perms = &ctx.permissions;
    crate::room_service::RoomContext {
        plan,
        facts: crate::room_rules::AppFacts {
            full_network: perms.network.mode == sam_core::permissions::NetworkMode::Full,
        },
        bwrap,
        landlock,
        seccomp: kernel::SeccompSpec {
            strict: perms.advanced.seccomp_strict,
            allow_userns: false,
            bluetooth: perms.devices.bluetooth,
            // A room's program gets no 32-bit branch: a 32-bit call there
            // ends it, never passes unfiltered.
            i386: false,
            unpacking: false,
        },
        writable_trees: writable_trees(ctx, args)
            .into_iter()
            .map(|t| t.top().to_path_buf())
            .collect(),
    }
}

/// A tree of folders this start's app can write in which Bubblewrap makes
/// places ([`writable_trees`]), by its top.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tree {
    /// The private home SAM keeps for the app.
    OwnHome(PathBuf),
    /// The layer that takes the changes to the writable app folder, and
    /// the app folder as SAM unpacked it below that layer (the overlay
    /// shows both).
    Layer(PathBuf, PathBuf),
    /// A folder of the computer the start shows writable: no folder SAM
    /// keeps for the app, so a link there is not named as the app's own.
    Computer(PathBuf),
}

impl Tree {
    /// The tree's top, where SAM opens it.
    fn top(&self) -> &Path {
        match self {
            Tree::OwnHome(p) | Tree::Layer(p, _) | Tree::Computer(p) => p,
        }
    }
}

/// The trees of folders this start's app can write in which Bubblewrap
/// makes places: the private home SAM keeps for it, the layer that takes
/// the changes to its writable app folder (with the app folder as SAM
/// unpacked it below that layer), and every folder of the computer that
/// the start's command `args` shows writable: the whole home when it is
/// writable, extra writable folders, writable user folders, writable
/// opened folders, a runtime folder or `/tmp` granted writable, and the
/// host side of SAM's writable binds. Bubblewrap makes places below those
/// too (SAM's sockets at fixed names in a granted runtime folder, its
/// covers, locks and pins), and an app that can write such a folder can
/// leave a link there for its next start. Each folder of the computer by
/// the source its writable bind names, as
/// [`sam_core::sandbox::places_in_trees`] compares them; one at or inside
/// another tree is left out, so a place is walked from SAM's own tree, or
/// else from the outermost folder of the computer the app can write.
/// Places SAM works out itself lie on no link at that moment (the
/// computer's links followed, [`sam_sandbox::Views::seen_at`]), so this
/// stops no start whose folders hold no link the sandbox builder would
/// walk.
fn writable_trees(ctx: &LaunchContext, args: &[String]) -> Vec<Tree> {
    let mut out = vec![Tree::OwnHome(ctx.private_home.clone())];
    if ctx.permissions.advanced.writable_appdir {
        if let Some(base) = &ctx.appdir_overlay {
            out.push(Tree::Layer(base.join("upper"), ctx.appdir.clone()));
        }
    }
    // Arguments that cannot be read stop the start at the look itself
    // ([`planted_link_stop`]); here they add no tree.
    let shown: Vec<PathBuf> = sam_core::sandbox::bwrap_mounts(args)
        .unwrap_or_default()
        .into_iter()
        .filter(|m| {
            matches!(
                m.option.as_str(),
                "--bind" | "--bind-try" | "--dev-bind" | "--dev-bind-try"
            )
        })
        .filter_map(|m| m.source.map(PathBuf::from))
        .collect();
    let parts = |p: &Path| -> Vec<String> {
        sam_core::sandbox::path_parts(&p.to_string_lossy())
            .into_iter()
            .map(String::from)
            .collect()
    };
    let inside = |p: &Path, top: &Path| parts(p).starts_with(&parts(top));
    // Only a folder holds places; a file shown writable (a file opened with
    // the app) or a missing one (`--bind-try`) is no tree. Its top is
    // opened following links, as the walk opens it.
    let shown: Vec<PathBuf> = shown.into_iter().filter(|p| p.is_dir()).collect();
    for source in &shown {
        let in_sams = out
            .iter()
            .filter(|t| !matches!(t, Tree::Computer(_)))
            .any(|t| inside(source, t.top()));
        let in_another = shown
            .iter()
            .any(|other| other != source && inside(source, other) && !inside(other, source));
        let listed = out.iter().any(|t| t.top() == source);
        if !in_sams && !in_another && !listed {
            out.push(Tree::Computer(source.clone()));
        }
    }
    out
}

/// Stops the start when Bubblewrap would walk a link the app planted in a
/// tree it can write (owner decision of 2026-11-30, part B). Bubblewrap
/// before 0.12.0 follows such a link on the way to a place it makes, and
/// so makes folders or files outside the sandbox, where the link leads.
/// SAM reads the command as Bubblewrap reads it
/// ([`sam_core::sandbox::places_in_trees`]), opens each tree's top once
/// and looks at the way to every place Bubblewrap makes there without
/// following any link ([`sam_core::place_check::WritableTree`]). The
/// command never changes, and nothing is made or moved.
///
/// Every such stop ends the start as a place that is not what SAM requires
/// ([`sam_core::error::ChangedPlace`]): the launcher keeps it as a stopped
/// try beside the last start that ran, whose record, protection status and
/// findings stay as they were (owner decision A of 2026-11-30).
fn refuse_planted_links(command: &SandboxCommand, ctx: &LaunchContext) -> Result<()> {
    planted_link_stop(
        &command.args,
        &writable_trees(ctx, &command.args),
        &ctx.app_name,
    )
}

/// Writes the plan of the start of `ctx` (its command `command`, its plan
/// `plan`) and stops it when another start of the app runs with another
/// plan ([`crate::same_plan`]): the trees the app can write
/// ([`writable_trees`]) and the places Bubblewrap makes in them, without
/// the files and folders opened with this start. Returns the plan's lock,
/// held until the start has ended.
fn share_plan_with_running(
    command: &SandboxCommand,
    ctx: &LaunchContext,
    plan: &sam_sandbox::plan::StartPlan,
    paths: &Paths,
) -> Result<fs::File> {
    let tops: Vec<PathBuf> = writable_trees(ctx, &command.args)
        .into_iter()
        .map(|t| t.top().to_path_buf())
        .collect();
    let opened: Vec<PathBuf> = sam_sandbox::opened_paths_of(plan)
        .iter()
        .map(|(p, _)| p.clone())
        .collect();
    let base = paths.runtime_dir(&ctx.app_id);
    // The arguments were read by the look before: unreadable ones stopped
    // the start there.
    let text = crate::same_plan::plan_of(&command.args, &tops, &opened, &ctx.runtime_dir, &base)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    crate::same_plan::share_with_running(&base, &ctx.runtime_dir, &text, &ctx.app_name)
}

/// [`refuse_planted_links`] for the Bubblewrap arguments `args`, the trees
/// `trees` ([`writable_trees`]) and the app named `app`.
fn planted_link_stop(args: &[String], trees: &[Tree], app: &str) -> Result<()> {
    use sam_core::sandbox::TreeReadError;
    let tops: Vec<PathBuf> = trees.iter().map(|t| t.top().to_path_buf()).collect();
    let places = sam_core::sandbox::places_in_trees(args, &tops).map_err(|e| {
        let (place, message) = match &e {
            // A place of SAM's own (a user folder written with `..` in
            // `user-dirs.dirs`, say): every word of the command is SAM's.
            TreeReadError::DotParts(p) => (
                PathBuf::from(p),
                sam_core::i18n::trf(
                    "SAM did not start {app}: {place}, where SAM would make a place for this app's sandbox, has a part \".\" or \"..\", so SAM cannot tell which folder the sandbox builder would walk. Where you set that folder (for a user folder, in ~/.config/user-dirs.dirs), write it without \".\" and \"..\", then start the app again.",
                    &[
                        ("app", &sam_core::util::display_safe(app, 80)),
                        ("place", &sam_core::util::display_safe(p, 200)),
                    ],
                ),
            ),
            TreeReadError::Unreadable(_) => {
                (PathBuf::new(), sam_core::sandbox::arguments_unreadable(app, &e))
            }
        };
        anyhow::Error::new(sam_core::error::ChangedPlace {
            place,
            message,
            own_link: None,
            moved_aside: Vec::new(),
            program_name: false,
            moved_folders: Vec::new(),
        })
    })?;
    let mut opened: Vec<Option<sam_core::place_check::WritableTree>> =
        trees.iter().map(|_| None).collect();
    for p in places {
        let kind = &trees[p.tree];
        let tree = match &mut opened[p.tree] {
            Some(t) => t,
            empty => {
                let top = kind.top();
                let tree = match kind {
                    Tree::Layer(_, unpacked) => {
                        sam_core::place_check::WritableTree::open_layer(top, unpacked)
                    }
                    Tree::OwnHome(_) | Tree::Computer(_) => {
                        sam_core::place_check::WritableTree::open(top)
                    }
                };
                match tree {
                    Ok(t) => empty.insert(t),
                    Err(e) => {
                        let stop = sam_core::place_check::TreeStop::Failed(top.to_path_buf(), e);
                        return Err(planted_link_error(stop, kind, app));
                    }
                }
            }
        };
        tree.walk(&p.parts, p.link_to.as_deref())
            .map_err(|stop| planted_link_error(stop, kind, app))?;
    }
    Ok(())
}

/// The stop for a place in a tree the app can write that Bubblewrap must
/// not walk (`stop`, in the tree `tree`), for the app named `app`: the
/// exact place, and what the person can do. No text suggests removing
/// anything. A link in the private home is a link the app left in the home
/// SAM keeps for it, which every start meets until it is gone: the try
/// names it as such (`own_link`), as a stop by SAM's helper at such a link
/// does. A link, or a folder SAM cannot look into, in a folder of the
/// computer the start shows writable has a text of its own, which names
/// that folder and says nothing of who made the link: the person, another
/// app or another program may have put it there; it is not named as the
/// app's own. A link the app folder as SAM unpacked it carries, which the
/// writable app folder's overlay shows on the way, has a text of its own:
/// the app did not make it while it ran.
fn planted_link_error(
    stop: sam_core::place_check::TreeStop,
    tree: &Tree,
    app: &str,
) -> anyhow::Error {
    use sam_core::place_check::TreeStop;
    let named_app = app;
    let app = sam_core::util::display_safe(app, 80);
    let layer = matches!(tree, Tree::Layer(..));
    let own_link = match (&stop, tree) {
        (TreeStop::Link(p), Tree::OwnHome(_)) => Some(p.clone()),
        _ => None,
    };
    let computer = match tree {
        Tree::Computer(top) => Some(sam_core::util::tildify(top)),
        _ => None,
    };
    let (place, message) = match stop {
        TreeStop::Link(p) if computer.is_some() => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: {place}, in {folder}, a folder of this computer that this app may write, is a link, and SAM never lets the sandbox builder follow a link there. You, another app or another program may have made it. Look at it in your file manager: if you made it, put the folder or file itself in its place; otherwise let this app no longer write {folder}, then start it again.",
                &[
                    ("app", &app),
                    ("place", &sam_core::util::tildify(&p)),
                    ("folder", &computer.clone().unwrap_or_default()),
                ],
            );
            (p, message)
        }
        TreeStop::Unsearchable(p) if computer.is_some() => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: it cannot look into the folder {place}, in {folder}, a folder of this computer that this app may write. Give that folder back your usual rights to read, write and open it (for example in your file manager's Properties), then start the app again.",
                &[
                    ("app", &app),
                    ("place", &sam_core::util::tildify(&p)),
                    ("folder", &computer.clone().unwrap_or_default()),
                ],
            );
            (p, message)
        }
        TreeStop::Link(p) if layer => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: the changes this app made to its own app folder hold a link at {place}, and SAM never lets the sandbox builder follow it. Turn off \"Writable app folder\" for this app, then start it again.",
                &[("app", &app), ("place", &sam_core::util::tildify(&p))],
            );
            (p, message)
        }
        TreeStop::LinkBelow(p) => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: the app folder this app brings holds a link at {place}, and SAM never lets the sandbox builder follow it while the app folder is writable. Turn off \"Writable app folder\" for this app, then start it again.",
                &[("app", &app), ("place", &sam_core::util::tildify(&p))],
            );
            (p, message)
        }
        TreeStop::Link(p) => {
            // The same words as SAM's stop at a link the app left on the
            // way to a cover's folder in that home (sam-sandbox's
            // `settle_covers`).
            let message = sam_core::sandbox::link_in_own_home(named_app, &p);
            (p, message)
        }
        TreeStop::Unsearchable(p) => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: it cannot look into the folder {place}, inside a folder of this app. Give that folder back your usual rights to read, write and open it (for example in your file manager's Properties), then start the app again.",
                &[("app", &app), ("place", &sam_core::util::tildify(&p))],
            );
            (p, message)
        }
        TreeStop::Failed(p, e) => {
            let message = sam_core::i18n::trf(
                "SAM did not start {app}: it could not check {place} ({error}). Start it again; if this stays, report it.",
                &[
                    ("app", &app),
                    ("place", &sam_core::util::tildify(&p)),
                    ("error", &e.to_string()),
                ],
            );
            (p, message)
        }
    };
    anyhow::Error::new(sam_core::error::ChangedPlace {
        place,
        message,
        own_link,
        moved_aside: Vec::new(),
        program_name: false,
        moved_folders: Vec::new(),
    })
}

/// `e` with what SAM's first look at the home moved aside (`moved`) when
/// it ends the start at a place that changed
/// ([`sam_core::error::ChangedPlace`]), so the stopped try names them; any
/// other error as it is.
fn with_moved(e: anyhow::Error, moved: &[sam_sandbox::MovedAside]) -> anyhow::Error {
    match e.downcast::<sam_core::error::ChangedPlace>() {
        Ok(mut c) => {
            c.moved_aside = moved.iter().map(describe_moved).collect();
            anyhow::Error::new(c)
        }
        Err(e) => e,
    }
}

/// How a start ends whose preparation failed (`e`), before anything ran. A
/// start stopped for a missing protection did not fail: the person decides
/// (B2 R75, R77), and it leaves no record; recorded as a failed start, it
/// would make the repair steps offer to turn protections off. A place SAM
/// found changed before the sandbox was built ends as a stop by SAM's
/// helper does (owner decision A): the try is kept beside the last start
/// that ran, with the place and what SAM moved aside, which the ending
/// names too. So does a start SAM stopped at a name of its programs it
/// could not guard in a folder the start would let the app write
/// ([`sam_sandbox::program_name_stop`]): nothing failed there and nothing
/// is to be repaired, and the try is marked as such, so that the window
/// says so. Anything else is recorded as a failed start.
fn end_unprepared_start(
    app: &mut AppEntry,
    e: anyhow::Error,
    started_at: i64,
    log_path: &Path,
    log: &mut impl Write,
    paths: &Paths,
) -> anyhow::Error {
    writeln!(log, "# preparation failed: {e:#}").ok();
    // Nothing failed: the app starts once the other copy is closed, so the
    // record of its last start stays as it was.
    if matches!(
        sam_core::error::code_of(&e),
        Some(PROTECTION_MISSING | crate::same_plan::OTHER_COPY_RUNNING)
    ) {
        return e;
    }
    if let Some(c) = sam_core::error::changed_place_of(&e) {
        for m in &c.moved_aside {
            writeln!(log, "# moved aside (it would act outside the sandbox): {m}").ok();
        }
        writeln!(log, "# place check: {}", c.message).ok();
        let stopped = sam_core::StoppedTry {
            started_at,
            launcher: std::process::id(),
            place: c.place.clone(),
            own_link: c.own_link.clone(),
            program_name: c.program_name,
            moved_aside: c.moved_aside.clone(),
            moved_folders: c.moved_folders.clone(),
            summary: c.message.clone(),
            log_file: Some(log_path.to_path_buf()),
        };
        if let Err(se) = save_stopped_try(app, stopped, paths) {
            writeln!(log, "# the app's record was not saved: {se:#}").ok();
        }
        return sam_core::error::CodedError::new(
            PLACE_CHANGED,
            place_changed_ending(&c.message, &c.moved_aside),
        )
        .into();
    }
    let rec = LaunchRecord {
        started_at,
        finished_at: now(),
        success: false,
        sandbox_failure: true,
        log_file: Some(log_path.to_path_buf()),
        summary: format!("{e:#}"),
        ..Default::default()
    };
    app.last_launch = Some(rec.clone());
    app.last_error = Some(rec.summary.clone());
    app.stopped_try = None;
    // Onto the record as it is on disk, which also keeps any mark
    // that stopped this start.
    if let Err(se) = Registry::new(paths).update(&app.id, |fresh| {
        fresh.last_launch = Some(rec.clone());
        fresh.last_error = Some(rec.summary.clone());
        fresh.stopped_try = None;
    }) {
        return se;
    }
    e
}

/// How a start ends whose sandbox check before the start
/// ([`crate::ops::Sam::check_before_start`]) met a stop of the start itself in
/// its own preparation (`e`): a place that changed, or a name of SAM's
/// programs SAM cannot guard ([`sam_core::error::ChangedPlace`]). It is
/// not a check that failed: the start ends as it ends there
/// ([`end_unprepared_start`]), with a launch log of its own begun at
/// `started_at`, its own code and text, the try kept beside the last start
/// that ran, and nothing offered to repair. Without the check, the start's
/// own preparation would have met the same stop first. Any other error is
/// returned as it is.
pub fn end_stopped_check(
    app: &mut AppEntry,
    e: anyhow::Error,
    started_at: i64,
    paths: &Paths,
) -> anyhow::Error {
    if sam_core::error::changed_place_of(&e).is_none() {
        return e;
    }
    let (log_path, mut log) = match Logs::new(paths).create(&app.id, LogKind::Launch) {
        Ok(l) => l,
        Err(le) => return le,
    };
    writeln!(
        log,
        "# SAM launch log\n# app: {} ({})\n# started: {}\n# the sandbox check before the start",
        app.display_name(),
        app.id,
        format_ts(started_at)
    )
    .ok();
    end_unprepared_start(app, e, started_at, &log_path, &mut log, paths)
}

/// The ending of a start a place that changed stopped (`message`, which
/// names the place), with what SAM moved aside during it (`moved`).
fn place_changed_ending(message: &str, moved: &[String]) -> String {
    if moved.is_empty() {
        return message.to_string();
    }
    format!(
        "{message}\n{}",
        sam_core::i18n::trf(
            "During this start, SAM moved aside what would have run outside the sandbox: {items}",
            &[("items", &moved.join("; "))]
        )
    )
}

/// SAM's own soft limit of open files, raised for the handles of the
/// places a start checks (one per place, held while the sandbox is built),
/// and put back when the handles are given back. The programs SAM starts
/// get the limit SAM had ([`FileLimit::give_back_to`]): a program that
/// waits on its files with `select()` must not see numbers above 1024.
pub(crate) struct FileLimit {
    /// The limit SAM had, when SAM raised it.
    original: Option<libc::rlimit>,
    /// The soft limit SAM set.
    raised_to: libc::rlim_t,
    /// The handles it makes room for (read by the tests only).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) handles: usize,
}

/// Open files kept free besides the handles: what a start opens on its own
/// (its log, pipes, sockets, the helpers' channels).
const FILES_KEPT_FREE: usize = 64;

impl FileLimit {
    /// Room for `handles` more open files: the soft limit is raised toward
    /// the hard one when the files open now, the handles and the room a
    /// start needs besides do not fit. `Err` with the hard limit when even
    /// that is too small.
    pub(crate) fn for_handles(handles: usize) -> Result<FileLimit, libc::rlim_t> {
        let open = fs::read_dir("/proc/self/fd").map_or(FILES_KEPT_FREE, |d| d.count());
        // SAFETY: getrlimit writes the struct given.
        let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: getrlimit writes the struct given.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return Ok(FileLimit {
                original: None,
                raised_to: 0,
                handles,
            });
        }
        let need =
            libc::rlim_t::try_from(open + handles + FILES_KEPT_FREE).unwrap_or(libc::rlim_t::MAX);
        if handles == 0 || need <= lim.rlim_cur {
            return Ok(FileLimit {
                original: None,
                raised_to: lim.rlim_cur,
                handles,
            });
        }
        if need > lim.rlim_max {
            return Err(lim.rlim_max);
        }
        let raised = libc::rlimit {
            rlim_cur: need,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: setrlimit reads the struct given.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
            return Err(lim.rlim_cur);
        }
        Ok(FileLimit {
            original: Some(lim),
            raised_to: need,
            handles,
        })
    }

    /// Room for `handles` open files now, besides those open already (the
    /// handles a start's plan holds among them): raised further where they
    /// do not fit, keeping the limit SAM had before it raised it first, so
    /// the programs SAM starts get that one ([`FileLimit::give_back_to`]).
    pub(crate) fn room_for(&mut self, handles: usize) -> Result<(), libc::rlim_t> {
        let mut next = FileLimit::for_handles(handles)?;
        if next.original.is_some() {
            self.raised_to = next.raised_to;
            self.original = self.original.or(next.original);
        }
        self.handles = handles;
        // Given back by this one, never by the step it was raised with.
        next.original = None;
        Ok(())
    }

    /// Once the command is built and the start's plan gave its handles
    /// back: SAM's soft limit goes down to the room a start keeps for what
    /// it holds now (the command's handles among them, and the files kept
    /// free besides), as it was before the plan held its places, and never
    /// below the limit SAM had. What else opens files while the app runs
    /// (Room service) then gets the room it had before.
    pub(crate) fn settle(&mut self) {
        let Some(original) = self.original else {
            return;
        };
        let open = fs::read_dir("/proc/self/fd").map_or(FILES_KEPT_FREE, |d| d.count());
        let need = libc::rlim_t::try_from(open + FILES_KEPT_FREE).unwrap_or(libc::rlim_t::MAX);
        if need >= self.raised_to {
            return;
        }
        let (lowered, back) = if need <= original.rlim_cur {
            (original, true)
        } else {
            (
                libc::rlimit {
                    rlim_cur: need,
                    rlim_max: original.rlim_max,
                },
                false,
            )
        };
        // SAFETY: setrlimit reads the struct given. A lower soft limit
        // closes nothing.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) } != 0 {
            return;
        }
        self.raised_to = lowered.rlim_cur;
        if back {
            self.original = None;
        }
    }

    /// The program `cmd` starts with the limit SAM had before it raised it.
    pub(crate) fn give_back_to(&self, cmd: &mut Command) {
        if let Some(original) = self.original {
            // SAFETY: runs between fork and exec and calls only setrlimit,
            // which is async-signal-safe, with a struct made before the
            // fork. A lower soft limit closes nothing.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &original) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
    }
}

impl Drop for FileLimit {
    /// SAM's limit as it was, unless something else changed it since.
    fn drop(&mut self) {
        let Some(original) = self.original else {
            return;
        };
        // SAFETY: getrlimit writes the struct given.
        let mut now: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: getrlimit writes the struct given; setrlimit reads one.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut now) == 0 && now.rlim_cur == self.raised_to
            {
                libc::setrlimit(libc::RLIMIT_NOFILE, &original);
            }
        }
    }
}

/// Starts the sandbox command and adds it to the launch's `helpers`, so
/// the keeper ends it when the launcher is gone.
pub(crate) fn spawn_sandbox(
    cmd: &mut Command,
    helpers: &mut crate::keeper::Helpers,
) -> std::io::Result<std::process::Child> {
    let child = cmd.spawn()?;
    helpers.add_sandbox(&child);
    Ok(child)
}

pub fn run(
    app: &mut AppEntry,
    opts: &LaunchOptions,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
) -> Result<LaunchRecord> {
    // What this start has told about missing layers: the restart below
    // tells it again only when it lacks something more, so a start from
    // the menu shows its notification once.
    let told = Arc::new(Mutex::new(Vec::new()));
    let rec = run_once(app, opts, cfg, paths, host, &told)?;
    // Refused a name it may now own and did not run: one restart, at once,
    // so the person does not have to start it again (option D). After the
    // first start has ended and given back its folder and lock.
    if !rec.success && !rec.learned_names.is_empty() && !opts.name_retry {
        if !opts.quiet {
            errln!(
                "sam-jail: {}",
                sam_core::i18n::trf(
                    "the app needed its own bus name {names}; SAM allowed it and starts the app again",
                    &[("names", &rec.learned_names.join(", "))]
                )
            );
        }
        let again = LaunchOptions {
            name_retry: true,
            ..opts.clone()
        };
        return run_once(app, &again, cfg, paths, host, &told);
    }
    Ok(rec)
}

/// One start of the app: prepare, run, judge, record. `told` holds the
/// missing layers already told for this start (by an earlier try).
fn run_once(
    app: &mut AppEntry,
    opts: &LaunchOptions,
    cfg: &Config,
    paths: &Paths,
    host: &HostInfo,
    told: &Arc<Mutex<Vec<String>>>,
) -> Result<LaunchRecord> {
    let logs = Logs::new(paths);
    let (log_path, mut log) = logs.create(
        &app.id,
        if opts.tracer.is_some() {
            LogKind::Diagnose
        } else {
            LogKind::Launch
        },
    )?;
    let started_at = now();
    writeln!(
        log,
        "# SAM launch log\n# app: {} ({})\n# started: {}",
        app.display_name(),
        app.id,
        format_ts(started_at)
    )?;

    let mut prepared = match prepare(app, opts, cfg, paths, host) {
        Ok(p) => p,
        Err(e) => {
            return Err(end_unprepared_start(
                app, e, started_at, &log_path, &mut log, paths,
            ))
        }
    };
    write_log_header(&mut log, &prepared)?;
    for w in &prepared.warnings {
        // A terminal program's start shows its own line (`terminal_banner`).
        if !opts.quiet && w.severity != sam_core::Severity::Info && w.code != "terminal-program" {
            errln!("sam-jail: warning: {}", w.message);
        }
    }

    // Start the sandbox.
    let channels = StatusChannels::new(&prepared, host)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: bwrap, an app's sandbox"
    )]
    let mut cmd = Command::new(&prepared.command.program);
    cmd.args(channels.args.as_ref().unwrap_or(&prepared.command.args));
    die_with_launcher(&mut cmd);
    if let Some(limit) = &prepared.file_limit {
        limit.give_back_to(&mut cmd);
    }
    // The app never gets the user's terminal itself (see `pty`).
    let mode = prepared.terminal;
    let pty = match mode {
        TerminalMode::None => {
            // At logout the launcher, started from the menu, gets SIGTERM
            // (audit L-F9).
            pty::end_cleanly_on_signal();
            None
        }
        TerminalMode::Relay => {
            pty::end_cleanly_on_signal();
            Some(Pty::open(Some(pty::Outer::STDIO))?)
        }
        TerminalMode::Headless => Some(Pty::open(None)?),
    };
    if let Some(p) = &pty {
        cmd.stdin(p.stdio()?).stdout(p.stdio()?).stderr(p.stdio()?);
        // SAFETY: only async-signal-safe calls (setsid, ioctl).
        unsafe { cmd.pre_exec(Pty::become_controlling_terminal) };
        if mode == TerminalMode::Relay && app.metadata.terminal && !opts.quiet {
            errln!(
                "{}",
                terminal_banner_of(app, &prepared.context, &prepared.plan)
            );
        }
    } else {
        cmd.stdin(if pty::is_tty(0) {
            Stdio::null()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    }
    cmd.current_dir(&host.home);
    // Held until this launch is over: `Sam::running` sees the app as running.
    let _running = hold_lock(&prepared.context.runtime_dir.join("running.lock"))?;
    // What the app leaves in places that make the computer run something is
    // moved aside while it runs (Linux reports each change), and once more
    // after it ends.
    let aside = prepared.home_aside.clone();
    if let Some(r) = prepared.home_record.as_mut() {
        r.arm(&log_path);
    }
    let (live_watch, watch_warning) = match prepared.home_watch.as_ref() {
        Some(w) => crate::home_live::LiveWatch::start(
            w,
            aside.clone(),
            crate::home_shared::Turns::of(paths),
        ),
        None => (None, None),
    };
    if let Some(warn) = &watch_warning {
        let _ = writeln!(log, "# warning: {warn}");
        if !opts.quiet {
            errln!(
                "sam-jail: {}",
                sam_core::i18n::trf("warning: {text}", &[("text", warn)])
            );
        }
    }
    let spawned = spawn_sandbox(&mut cmd, &mut prepared.helpers)
        .with_context(|| format!("starting {}", prepared.command.program.display()));
    // Close our copies of the write ends so the readers see EOF.
    for fd in channels.close_after_spawn.iter() {
        // SAFETY: the descriptor belongs to this launch and is closed exactly once here.
        unsafe { libc::close(*fd) };
    }
    let mut child = spawned?;
    // From here on every helper of this start ends when the launcher is
    // gone, even where the kernel dropped a helper's parent-death signal
    // (`keeper`). Dropped last, after the launch has ended its helpers in
    // its own order; an early return ends them through it too.
    let (keeper, keeper_problem) = std::mem::take(&mut prepared.helpers).keep();
    if let Some(p) = keeper_problem {
        let _ = writeln!(
            log,
            "# warning: SAM's keeper is limited here ({p}); each helper keeps the parent-death signal SAM set, where its system leaves it in place"
        );
    }
    let _ = fs::write(
        prepared.context.runtime_dir.join(SANDBOX_PID),
        child.id().to_string(),
    );
    // `cmd` holds copies of the app's terminal: without them, the relay
    // sees when the app's side is closed.
    drop(cmd);
    let child_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Bubblewrap's first status line names the sandbox, which the watch of
    // the game controllers needs to take one out (`device_watch`).
    let (status_line, sandbox_status) = std::sync::mpsc::channel();
    let bwrap_status_reader = channels
        .bwrap_status
        .map(|r| read_fd_in_thread(r, child_done.clone(), Some(status_line)));
    // Taking an unplugged controller out is enough only where Landlock
    // refuses every new open of it (also through a handle the app holds)
    // and the app makes no namespaces of its own (which would keep copies
    // of it); elsewhere SAM ends the app when one is unplugged.
    let helper_report: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let unplugged = if !prepared.landlock {
        crate::device_watch::Unplugged::EndApp(sam_core::i18n::tr(
            "Landlock is not in place, so a handle the app holds could still reach the next device",
        ))
    } else if prepared.allow_userns {
        crate::device_watch::Unplugged::EndApp(sam_core::i18n::tr(
            "the app may make namespaces of its own, which SAM cannot reach",
        ))
    } else {
        crate::device_watch::Unplugged::TakeOut {
            helper_report: helper_report.clone(),
        }
    };
    let device_watch = crate::device_watch::DeviceWatch::start(
        prepared.command.watched_devices.clone(),
        sandbox_status,
        unplugged,
        crate::device_watch::end_launched(child.id()),
    );
    // What the start lacks is told as soon as it is known: at once without
    // a report from SAM's helper, else when the helper has reported (right
    // before the app starts). A helper that never reported has not started
    // the app, which the start's failure says.
    let tell = opts
        .on_missing_layers
        .map(|f| (f, app.id.clone(), app.display_name().to_string()));
    let asked = (
        prepared.wanted_landlock,
        prepared.wanted_seccomp,
        prepared.wanted_fence,
        prepared.wayland_context_failed,
        prepared.wanted_places,
    );
    let told = told.clone();
    let tell_missing = move |report: Option<&str>| {
        if let Some((f, id, name)) = &tell {
            let missing = layers_missing(report, asked.0, asked.1, asked.2, asked.3, asked.4);
            let mut told = told.lock().unwrap_or_else(|e| e.into_inner());
            if missing.iter().any(|m| !told.contains(m)) {
                f(id, name, &missing);
                told.extend(missing);
            }
        }
    };
    // SAM's handles of the places it checks, held from SAM's look until its
    // helper has checked them inside the sandbox (its report has come, or
    // it is gone): while Bubblewrap mounts a place, its folder object stays
    // the one SAM noted, also where a filesystem makes up inode numbers.
    // With the helper but no report from it, until the start has ended.
    // Without SAM's helper in this sandbox (started anyway) nothing checks
    // the places, so none of them is held while the app runs: a folder on
    // a drive (the home, a user folder, the fonts) stays free to unmount.
    let mut held = Some((
        std::mem::take(&mut prepared.command.held),
        prepared.file_limit.take(),
    ));
    if prepared.context.helper.is_none() {
        drop(held.take());
    }
    let helper_status_reader = match channels.helper_status {
        Some(r) => {
            let reader = read_fd_in_thread(r, child_done.clone(), None);
            let held = held.take();
            Some(std::thread::spawn(move || {
                let report = reader.join().unwrap_or_default();
                drop(held);
                if let Ok(mut r) = helper_report.lock() {
                    *r = Some(report.trim().to_string());
                }
                // A start the place check ended never ran the app: it lacks
                // nothing while it runs.
                if !report.trim().is_empty() && kernel::PlaceRefusal::from_report(&report).is_none()
                {
                    tell_missing(Some(report.trim()));
                }
                report
            }))
        }
        None => {
            tell_missing(None);
            None
        }
    };

    // Collect its output while it runs. The first part of each stream:
    // stderr decides whether the sandbox failed; both are searched for known
    // problems (some apps, such as Audacity, log errors to stdout).
    let log = Arc::new(Mutex::new(log));
    let err_head = Arc::new(Mutex::new(String::new()));
    let out_head = Arc::new(Mutex::new(String::new()));
    let mut pumps = Vec::new();
    let relay = match pty {
        // On a terminal both streams are one.
        Some(p) => Some(p.start(pty::OutputSink {
            head: err_head.clone(),
            head_limit: STDERR_HEAD_LIMIT,
            log: log.clone(),
            log_limit: 256 * 1024,
        })),
        None => {
            pumps.push(pump_output(
                Box::new(
                    child
                        .stdout
                        .take()
                        .context(sam_core::i18n::tr("no stdout pipe"))?,
                ),
                false,
                log.clone(),
                out_head.clone(),
                opts.quiet,
                opts.app_output_to_stderr,
            ));
            pumps.push(pump_output(
                Box::new(
                    child
                        .stderr
                        .take()
                        .context(sam_core::i18n::tr("no stderr pipe"))?,
                ),
                true,
                log.clone(),
                err_head.clone(),
                opts.quiet,
                true,
            ));
            None
        }
    };
    let (status, timed_out) = wait_until(
        &mut child,
        opts.timeout_secs,
        &prepared.context.runtime_dir,
        mode,
    )?;
    // An end request (SIGTERM, SIGHUP, or `Sam::stop` in this program) was
    // for this launch, which has ended now.
    pty::end_request_done();
    child_done.store(true, std::sync::atomic::Ordering::SeqCst);
    let devices = device_watch.map(|w| w.finish()).unwrap_or_default();
    drop(held);
    // Every room ends with the app's start, before SAM waits for the app's
    // output: a room holds the program's output, and one left running must
    // not hold up the end of the start. What was built or refused goes into
    // the start record (never a room's environment).
    let room_lines = prepared.rooms.take().map(|r| r.stop()).unwrap_or_default();
    for t in pumps {
        let _ = t.join();
    }
    let relay_end = relay.map(pty::Relay::finish);
    let wanted = prepared
        .proxy
        .as_ref()
        .map(DbusProxy::wanted_names)
        .unwrap_or_default();
    drop(prepared.proxy);
    drop(prepared.sound);
    drop(prepared.wayland);
    drop(keeper);
    if let Ok(mut l) = log.lock() {
        for line in room_lines.iter().chain(&devices.lines) {
            let _ = writeln!(l, "{line}");
        }
    }

    // Judge the outcome.
    let err_head = err_head.lock().map(|h| h.clone()).unwrap_or_default();
    let out_head = out_head.lock().map(|h| h.clone()).unwrap_or_default();
    let bwrap_json = bwrap_status_reader.and_then(|t| t.join().ok());
    let enforcement = helper_status_reader
        .and_then(|t| t.join().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // SAM's helper ended the start at a place that is not the one SAM
    // chose (step 0): the app never ran, nothing was enforced, and the
    // person is told which place, with only a new start to try.
    let refused = enforcement
        .as_deref()
        .and_then(kernel::PlaceRefusal::from_report);
    let enforcement = if refused.is_some() { None } else { enforcement };
    let closed_by_sam = prepared.context.runtime_dir.join(STOP_MARKER).exists();
    let mut outcome = judge_outcome(
        status,
        &err_head,
        bwrap_json.as_deref(),
        closed_by_sam,
        timed_out.then_some(opts.timeout_secs.unwrap_or(0)),
    );
    if devices.ended_app {
        // Not the app's doing: SAM ended it to keep its promise.
        outcome.success = false;
        outcome.summary = sam_core::i18n::tr(
            "ended by SAM: a game controller was unplugged and SAM could not safely take it out of the sandbox",
        );
    } else if relay_end.as_ref().is_some_and(|r| r.hung_up)
        && !outcome.sandbox_failure
        && !outcome.setup_failed
    {
        // The user closed the terminal window: not a failed start.
        outcome.success = true;
        outcome.summary = sam_core::i18n::tr("ended when its terminal was closed");
    } else if app.metadata.terminal && ran_to_its_end(&outcome, status) {
        // A command-line tool that ends with an error code (wrong
        // arguments, nothing to do) has run fine in its sandbox; the code
        // stays in the record for scripts.
        outcome.success = true;
    }
    // With a private home or the whole home's own home kept between
    // starts, a link the app left there on the way to the place is named:
    // trying again cannot help then.
    let own_link = |r: &kernel::PlaceRefusal| {
        let place = prepared.command.checked_places.get(r.index)?;
        own_link_at(
            &prepared.context.permissions,
            &prepared.context.private_home,
            &prepared.context.host,
            &place.at,
        )
    };
    // The try the place check stopped, as the app's record keeps it beside
    // its last start that ran (owner decision A).
    let stopped = refused.as_ref().map(|r| {
        let own_link = own_link(r);
        sam_core::StoppedTry {
            started_at,
            launcher: std::process::id(),
            place: prepared
                .command
                .checked_places
                .get(r.index)
                .map(|p| p.at.clone())
                .unwrap_or_default(),
            summary: r.message(&prepared.command.checked_places, own_link.as_deref()),
            own_link,
            program_name: false,
            moved_aside: Vec::new(),
            moved_folders: Vec::new(),
            log_file: Some(log_path.clone()),
        }
    });
    let place_refused = stopped.as_ref().map(|t| t.summary.clone());
    if let Some(message) = &place_refused {
        // Only for the launch log's last line: the record of this try is
        // the stopped try below, never a failed start.
        outcome.success = false;
        outcome.summary = message.clone();
    }
    // What the app left in places that make the computer run something:
    // moved aside before anything can act on it. The live watch caught what
    // appeared while it ran; one last look now catches the rest.
    let mut found = std::mem::take(&mut prepared.moved_at_start);
    found.extend(live_watch.map(|l| l.finish()).unwrap_or_default());
    // In this launch's turn. A launch has a home watch exactly when it has
    // a record (`prepare` keeps a record for every watch and does not start
    // an app with a watch but without the shared records), so the record's
    // look is the look of every watched launch.
    if let Some(r) = prepared.home_record.take() {
        found.extend(r.last_look());
    }
    // "Your files": this start's leftovers removed and what the app saved
    // directly at the top of its home named, not for a try the place check
    // stopped, whose app never ran.
    let (saved_at_top, leftovers_kept) = if place_refused.is_none() {
        tidy_own_home(
            &prepared.context,
            &prepared.plan,
            paths,
            prepared.own_home_lock.as_ref(),
        )
    } else {
        (Vec::new(), None)
    };
    // At most a fixed number of names kept, the rest counted: the app
    // chooses how many it makes, and the record the page reads stays small.
    let (saved_at_top, saved_at_top_more) = sam_core::places::kept_saved_at_top(saved_at_top);
    let moved: Vec<String> = found.iter().map(describe_moved).collect();
    // Best effort: a full disk (which the app may have caused on purpose)
    // must not stop the record below, with what the start was missing and
    // what was moved aside, from being saved (regression, audit L-F5).
    if let Ok(mut l) = log.lock() {
        for m in &moved {
            writeln!(l, "# moved aside (it would act outside the sandbox): {m}").ok();
        }
        for name in &saved_at_top {
            writeln!(l, "# {}", sam_core::places::saved_at_top_note(name)).ok();
        }
        if saved_at_top_more > 0 {
            writeln!(
                l,
                "# {}",
                sam_core::places::saved_at_top_more_note(saved_at_top_more)
            )
            .ok();
        }
        if let Some(note) = &leftovers_kept {
            writeln!(l, "# {note}").ok();
        }
        if mode != TerminalMode::None {
            let what = if mode == TerminalMode::Relay {
                "connected to the user's terminal"
            } else {
                "80x24, no input (test start)"
            };
            writeln!(l, "\n# terminal: a terminal of its own, {what}").ok();
        }
        if let Some(b) = relay_end
            .as_ref()
            .map(|r| &r.blocked)
            .filter(|b| !b.is_empty())
        {
            writeln!(
                l,
                "# terminal: blocked escape codes for {}",
                b.iter().copied().collect::<Vec<_>>().join(", ")
            )
            .ok();
        }
        if let Some(m) = &place_refused {
            writeln!(l, "# place check: {m}").ok();
        } else if let Some(e) = &enforcement {
            writeln!(l, "# enforced: {e}").ok();
        } else if prepared.landlock || prepared.seccomp || prepared.wanted_places {
            writeln!(l, "# enforced: unknown (no status from SAM's helper)").ok();
        }
        writeln!(
            l,
            "# ---- end ----\n# finished: {}\n# result: {}",
            format_ts(now()),
            outcome.summary
        )
        .ok();
    }

    let (learned_names, refused_names) = learn_names(app, &wanted, host, paths);
    if let Ok(mut l) = log.lock() {
        for n in &learned_names {
            writeln!(
                l,
                "# learned bus name: {n} (nobody on this computer uses it)"
            )
            .ok();
        }
        for n in &refused_names {
            writeln!(l, "# bus name not allowed: {n}").ok();
        }
    }
    let rec = LaunchRecord {
        learned_names,
        refused_names,
        undone_repairs: vec![],
        started_at,
        finished_at: now(),
        exit_code: status.code(),
        signal: status.signal(),
        success: outcome.success,
        sandbox_failure: outcome.sandbox_failure,
        setup_failed: outcome.setup_failed,
        // Nothing was missing from an app that never ran.
        missing_layers: if place_refused.is_some() {
            Vec::new()
        } else {
            layers_missing(
                enforcement.as_deref(),
                prepared.wanted_landlock,
                prepared.wanted_seccomp,
                prepared.wanted_fence,
                prepared.wayland_context_failed,
                prepared.wanted_places,
            )
        },
        moved_aside: moved,
        enforcement,
        log_file: Some(log_path),
        // A place that changed during the start is nothing a repair step
        // fixes: a new start checks again.
        findings: if outcome.success || place_refused.is_some() {
            vec![]
        } else {
            let mut f = crate::repair::analyze(
                &format!("{err_head}\n{out_head}"),
                &app.profile.permissions,
                status.signal(),
            );
            // Suggested only where it can work (see overlay_works_in), and
            // not a step already tried that did not help.
            f.retain(|s| {
                (s.id != "writable-appdir"
                    || sam_core::host::overlay_works_in(&paths.overlays_dir()))
                    && !app.tried_repairs.contains(&s.id)
            });
            f
        },
        summary: outcome.summary,
        saved_at_top,
        saved_at_top_more,
    };
    if !rec.missing_layers.is_empty() && !opts.quiet {
        errln!(
            "sam-jail: {}",
            sam_core::i18n::trf(
                "warning: this start ran without {layers}, which its settings ask for",
                &[(
                    "layers",
                    &rec.missing_layers
                        .iter()
                        .map(|l| sam_core::model::layer_shown(l))
                        .collect::<Vec<_>>()
                        .join(", ")
                )]
            )
        );
    }
    // A start the place check ended names them in its ending below.
    if !rec.moved_aside.is_empty() && !opts.quiet && place_refused.is_none() {
        errln!(
            "sam-jail: {}",
            sam_core::i18n::trf(
                "the app left something that would run outside its sandbox; SAM moved it aside: {items}",
                &[("items", &rec.moved_aside.join("; "))]
            )
        );
    }
    // A try the place check stopped is no failed start of the app: the app
    // never ran and nothing is to be repaired (owner decision A1: only a new
    // start, which checks again), so no repair step on trial is judged, and
    // the record of the last start that ran stays as it was, with its
    // verdicts (owner decision A). The try is kept beside it, with the place
    // and what SAM moved aside during it, which the app's page shows (never
    // silently, threat-model row 51); so does the ending, for a start from
    // the menu. A record that cannot be saved does not change the ending;
    // the launch log keeps everything.
    if let (Some(message), Some(mut stopped)) = (place_refused, stopped) {
        stopped.moved_aside = rec.moved_aside.clone();
        if let Err(e) = save_stopped_try(app, stopped, paths) {
            if let Ok(mut l) = log.lock() {
                writeln!(l, "# the app's record was not saved: {e:#}").ok();
            }
        }
        let _ = logs.prune(&app.id, LogKind::Launch, cfg.diagnostics.keep_logs);
        let message = place_changed_ending(&message, &rec.moved_aside);
        return Err(sam_core::error::CodedError::new(PLACE_CHANGED, message).into());
    }
    // Repair steps on trial: this start decides. Not a diagnostic run, and
    // not a start that failed for a bus name SAM just allowed (its restart
    // decides).
    let judge = judges_trials(opts, &rec);
    let mut rec = rec;
    rec.undone_repairs = save_launch(app, &rec, paths, judge)?;
    if !rec.undone_repairs.is_empty() && !opts.quiet {
        errln!(
            "sam-jail: {}",
            sam_core::i18n::trf(
                "the repair step did not help, so SAM undid it: {steps}",
                &[("steps", &rec.undone_repairs.join(", "))]
            )
        );
    }
    let _ = logs.prune(&app.id, LogKind::Launch, cfg.diagnostics.keep_logs);
    Ok(rec)
}

/// The link the app left on the way to `at`, a place the place check
/// stopped, in the folder SAM keeps for it between starts
/// (`private_home`), if there is one: that folder is shown at the home's
/// place without the whole home, and at `/run/sam/home` as the app's own
/// home with the whole home read-only ([`kernel::link_in_private_home`]).
/// None where SAM keeps no such folder for the start (the home not kept,
/// or the whole home writable), or where `at` lies outside that folder as
/// the app sees it.
fn own_link_at(
    p: &sam_core::permissions::PermissionSet,
    private_home: &Path,
    host: &HostInfo,
    at: &Path,
) -> Option<PathBuf> {
    (p.advanced.persistent_home && (!p.filesystem.home || p.filesystem.reading_kind()))
        .then(|| {
            kernel::link_in_private_home(
                private_home,
                &sam_sandbox::reading_kind::home_inside(p, host),
                at,
            )
        })
        .flatten()
}

/// The bus names the app asked for (from the D-Bus filter's record) that
/// it may own from now on, and those it may not ("name: why"). A name it
/// may own already is not asked about again.
fn learn_names(
    app: &AppEntry,
    wanted: &[String],
    host: &HostInfo,
    paths: &Paths,
) -> (Vec<String>, Vec<String>) {
    let own = &app.profile.permissions.dbus.session.own;
    let wanted: Vec<&String> = wanted.iter().filter(|n| !own.contains(n)).collect();
    if wanted.is_empty() {
        return (vec![], vec![]);
    }
    let check = crate::own_names::NameCheck::for_app(app, host, paths);
    let deny = &app.profile.permissions.dbus.session.deny;
    let (mut learned, mut refused) = (Vec::new(), Vec::new());
    for name in wanted {
        // A name the person blocked is never learned: it would stay blocked
        // anyway, and the app would only be started again for nothing.
        if sam_core::permissions::bus_name_denied(deny, name) {
            let why = sam_core::i18n::tr("you blocked it (always blocked names)");
            refused.push(format!("{name}: {why}"));
            continue;
        }
        match check.not_learned(name) {
            None => learned.push(name.clone()),
            Some(why) => refused.push(format!("{name}: {why}")),
        }
    }
    (learned, refused)
}

/// [`terminal_banner_of`] from a plan of its own, for the tests that ask
/// for the line alone.
#[cfg(test)]
fn terminal_banner(app: &AppEntry, ctx: &LaunchContext) -> String {
    let plan = sam_sandbox::plan::StartPlan::decide(ctx, sam_sandbox::plan::Mode::Look);
    terminal_banner_of(app, ctx, &plan)
}

/// The line a terminal program's start shows first: what it can reach, as
/// the start's plan `plan` decided it (no second plan, no second look at
/// the top of the home). With the whole home it names the whole home and
/// the access the start shows it at, and no private home, which the app
/// then does not have; with the whole home read-only, it also names the
/// app's own home apart from it, by its place.
fn terminal_banner_of(
    app: &AppEntry,
    ctx: &LaunchContext,
    plan: &sam_sandbox::plan::StartPlan,
) -> String {
    let fs = &ctx.permissions.filesystem;
    let mut sees: Vec<String> = Vec::new();
    // "Your files" that shows the top of the home: not where a settings
    // folder is the home itself ([`sam_core::places::TopRules::top_left_out`]).
    let top = fs.files.is_granted() && plan.shows_the_top();
    // The whole home, at the access the start shows it at: then the app
    // has no private home, and the line never says it has one. Read-only,
    // the app has its own home apart from it, named after it.
    let whole = sam_sandbox::page_answers::whole_home_of(ctx, plan);
    // A writable whole home the sandbox locks read-only, from the answer
    // its lock and its check take: the lock covers every place mounted
    // inside the home as well.
    let locked = sam_sandbox::page_answers::home_locked_of(ctx, plan);
    // With the whole home, "your files" where the start shows it at an
    // access of its own: the folders and files at the top bound at another
    // access than the home's.
    let files_apart = whole
        .and_then(|_| sam_sandbox::page_answers::your_files_access_of(plan))
        .map(|rw| rw && !locked)
        .filter(|rw| Some(*rw) != whole);
    if let Some(writable) = whole {
        sees.push(if writable {
            sam_core::i18n::tr("your whole home folder (read and write)")
        } else {
            sam_core::i18n::tr("your whole home folder (read-only)")
        });
        if let Some(files_rw) = files_apart {
            sees.push(if files_rw {
                sam_core::i18n::tr(
                    "the folders and files you see in your home folder (read and write)",
                )
            } else {
                sam_core::i18n::tr("the folders and files you see in your home folder (read-only)")
            });
        }
        // The whole home read-only: the app's own home apart from it
        // ([`sam_sandbox::page_answers::own_home_of`]), where `HOME` leads
        // and the app saves its settings, named by its place.
        if let Some(own) = sam_sandbox::page_answers::own_home_of(plan) {
            sees.push(sam_core::i18n::trf(
                "its own home folder at {place} (read and write)",
                &[("place", &own.display().to_string())],
            ));
        }
    } else if top {
        // "Your files": without it named, the line said the app saw only
        // its private home.
        sees.push(sam_core::i18n::tr(
            "the folders and files you see in your home folder (except those that hold passwords, keys or other programs' settings)",
        ));
    }
    // The user folders the sandbox shows, as it decides them: never one it
    // refuses, such as one set inside SAM's own folders (independent
    // re-review of decision 9). With "your files", the words above name
    // those inside the home; one outside it is shown too and named. With
    // the whole home, one inside it is named with its access where that is
    // not the home's, or where "your files" is named at an access of its
    // own, so the line never says the app can change a folder it can only
    // read, or the other way round. In a home the sandbox locks read-only,
    // one inside it is read-only whatever its own setting, as the sandbox
    // check expects it.
    let writable_at = sam_sandbox::writable_user_folders(ctx, plan);
    let in_home = |d: &Path| d.starts_with(&ctx.host.home);
    let writable = |d: &Path| writable_at.iter().any(|w| w == d) && !(locked && in_home(d));
    let named_above = |d: &Path| match d.strip_prefix(&ctx.host.home) {
        Err(_) => false,
        Ok(_) if fs.home => whole == Some(writable(d)) && files_apart.is_none(),
        Ok(rel) => {
            top && rel
                .components()
                .next()
                .is_some_and(|c| !c.as_os_str().to_string_lossy().starts_with('.'))
        }
    };
    for d in sam_sandbox::shown_user_folders_of(ctx, plan) {
        if named_above(&d) {
            continue;
        }
        let folder = sam_core::util::tildify(&d);
        let named = if fs.home && in_home(&d) {
            if writable(&d) {
                sam_core::i18n::trf("{folder} (read and write)", &[("folder", &folder)])
            } else {
                sam_core::i18n::trf("{folder} (read-only)", &[("folder", &folder)])
            }
        } else {
            folder
        };
        // Two user folders set to one place (Music and Pictures at
        // `~/Media`): that place once.
        if !sees.contains(&named) {
            sees.push(named);
        }
    }
    // Only what the sandbox shows: never a grant inside SAM's own folders
    // (independent review of decision 9).
    sees.extend(sam_sandbox::shown_extra_folders_of(plan));
    sees.extend(
        sam_sandbox::opened_paths_of(plan)
            .iter()
            .map(|(p, _)| sam_core::util::tildify(p)),
    );
    let mut line = if whole.is_some() {
        // No private home to name, and none where files saved anywhere
        // else would stay: the app's own home apart from a read-only home
        // is named above, by its place.
        sam_core::i18n::trf(
            "{app} runs sandboxed, in a terminal of its own. It sees {sees}. It cannot type into this shell or use the clipboard through the terminal.",
            &[("app", &app.display_name()), ("sees", &sees.join(", "))],
        )
    } else {
        let sees = if sees.is_empty() {
            sam_core::i18n::tr("only its private home")
        } else {
            sam_core::i18n::trf(
                "{folders} and its private home",
                &[("folders", &sees.join(", "))],
            )
        };
        sam_core::i18n::trf(
            "{app} runs sandboxed, in a terminal of its own. It sees {sees} (files it saves anywhere else stay there). It cannot type into this shell or use the clipboard through the terminal.",
            &[("app", &app.display_name()), ("sees", &sees)],
        )
    };
    // A file named here that the app does not get ("No access"): said
    // plainly, so the app's "file not found" does not look like a fault.
    let withheld: Vec<String> = sam_sandbox::withheld_opened_paths_of(plan)
        .iter()
        .map(|p| sam_core::util::tildify(p))
        .collect();
    if !withheld.is_empty() {
        line.push(' ');
        line.push_str(&sam_core::i18n::trf(
            "SAM did not share {files} with it, because files you open with this app are set to No access.",
            &[("files", &withheld.join(", "))],
        ));
    }
    format!("\x1b[2msam-jail: {line}\x1b[0m")
}

/// What the launch log says before the app's output: how the sandbox is
/// built and the full command.
fn write_log_header(log: &mut fs::File, prepared: &Prepared) -> Result<()> {
    writeln!(log, "# sandbox: {}", prepared.sandbox.reason)?;
    writeln!(
        log,
        "# landlock: {}  seccomp: {}  wayland security context: {}",
        prepared.landlock, prepared.seccomp, prepared.wayland_context
    )?;
    if let Some(r) = &prepared.sound {
        writeln!(
            log,
            "# sound: through SAM's relay ({}), which cannot load modules",
            r.socket.display()
        )?;
    }
    if let Some(p) = &prepared.proxy {
        writeln!(log, "# dbus proxy: xdg-dbus-proxy {}", shell_join(&p.args))?;
    }
    for n in &prepared.command.notes {
        writeln!(log, "# note: {n}")?;
    }
    for w in &prepared.warnings {
        writeln!(log, "# warning [{}]: {}", w.code, w.message)?;
    }
    // Values the person gave the app (API keys, tokens) stay out of the log:
    // bug reports quote its end, and a short run's end is this header.
    let env = &prepared.context.permissions.environment;
    let given: Vec<&str> = env
        .set
        .keys()
        .map(String::as_str)
        .chain(env.passthrough.iter().map(String::as_str))
        .collect();
    writeln!(
        log,
        "# command: {}",
        prepared.command.display_hiding(&given)
    )?;
    if !prepared.command.exec_env.is_empty() {
        let shown: Vec<String> = prepared
            .command
            .exec_env
            .iter()
            .map(|(k, v)| {
                let v = if given.contains(&k.as_str()) {
                    "<hidden>"
                } else {
                    v.as_str()
                };
                shell_join([format!("{k}={v}")])
            })
            .collect();
        writeln!(
            log,
            "# {}",
            sam_core::i18n::trf(
                "set by SAM's helper for the app, after its layers: {variables}",
                &[("variables", &shown.join(" "))]
            )
        )?;
    }
    writeln!(log, "# ---- output ----")?;
    log.flush()?;
    Ok(())
}

/// Status channels the app cannot write to (H1/M3 in the audit): bwrap's
/// --json-status-fd announces "child-pid" once the sandbox exists, and SAM's
/// helper reports what it enforced before it execs the app.
///
/// Started directly, bwrap inherits two pipes. pasta (this computer only)
/// closes every inherited fd, so there the channels are FIFOs in the private
/// runtime dir, which a shell inside pasta's namespace opens as fds 3 and 4
/// right before it execs bwrap.
struct StatusChannels {
    /// The command's arguments with the status options added (None: unchanged).
    args: Option<Vec<String>>,
    /// Write ends to close in SAM once the child has its copies.
    close_after_spawn: Vec<i32>,
    bwrap_status: Option<i32>,
    helper_status: Option<i32>,
}

impl StatusChannels {
    fn new(prepared: &Prepared, host: &HostInfo) -> Result<Self> {
        let command = &prepared.command;
        let bwrap_path = host.tools.bwrap.as_ref().map(|b| b.path.clone());
        let direct_bwrap = bwrap_path.as_ref() == Some(&command.program);
        let pasta_bwrap = !direct_bwrap
            && command.program.file_name().is_some_and(|n| n == "pasta")
            && bwrap_path
                .as_ref()
                .is_some_and(|b| command.args.iter().any(|a| Path::new(a) == b));
        let with_helper = prepared.context.helper.is_some();
        let mut ch = StatusChannels {
            args: None,
            close_after_spawn: Vec::new(),
            bwrap_status: None,
            helper_status: None,
        };
        if direct_bwrap {
            let (r, w) = status_pipe()?;
            ch.bwrap_status = Some(r);
            ch.close_after_spawn.push(w);
            let mut helper_w = None;
            if with_helper {
                let (hr, hw) = status_pipe()?;
                ch.helper_status = Some(hr);
                ch.close_after_spawn.push(hw);
                helper_w = Some(hw);
            }
            ch.args = Some(with_status_options(&command.args, w, helper_w));
        } else if pasta_bwrap {
            let rt = &prepared.context.runtime_dir;
            let status_fifo = rt.join("bwrap-status");
            let helper_fifo = rt.join("helper-status");
            ch.bwrap_status = Some(open_fifo_reader(&status_fifo)?);
            if with_helper {
                ch.helper_status = Some(open_fifo_reader(&helper_fifo)?);
            }
            ch.args = Some(pasta_with_status(
                &command.args,
                &status_fifo,
                with_helper.then_some(helper_fifo.as_path()),
            )?);
        }
        Ok(ch)
    }
}

/// bwrap's own arguments with the status options inserted.
/// The kernel layers a start asked for but did not get, judged from what
/// SAM's helper reported from inside the sandbox. No report while layers
/// were wanted means none of them was applied (the helper did not run).
/// A partly enforced Landlock (an older kernel) counts as applied. `fence`:
/// the start relies on Landlock's abstract-socket fence (see
/// [`Prepared::wanted_fence`]), which then must be reported in place on
/// its own (review K-1: "partially enforced" hid that it was not).
pub fn missing_layers(
    enforcement: Option<&str>,
    landlock: bool,
    seccomp: bool,
    fence: bool,
    places: bool,
) -> Vec<String> {
    let report = enforcement.unwrap_or("");
    let mut missing = Vec::new();
    if landlock
        && !(report.contains("landlock: fully enforced")
            || report.contains("landlock: partially enforced"))
    {
        missing.push("Landlock".to_string());
    } else if landlock && fence && !report.contains(crate::kernel::ABSTRACT_SCOPED) {
        missing.push("Landlock socket fence".to_string());
    }
    if seccomp && !report.contains("seccomp: ") {
        missing.push("seccomp".to_string());
    }
    // The check of the places the start binds (`places`), which every
    // helper of this SAM reports ("places: N checked"); an older helper,
    // or none at all, leaves them unchecked.
    if places && !report.contains("places: ") {
        missing.push(sam_core::model::PLACE_CHECK_LAYER.to_string());
    }
    missing
}

/// [`missing_layers`], and the Wayland security context when making one
/// failed although the compositor offers them (a compositor without them is
/// not a missing layer: there is nothing SAM could have applied).
pub fn layers_missing(
    enforcement: Option<&str>,
    landlock: bool,
    seccomp: bool,
    fence: bool,
    wayland_failed: bool,
    places: bool,
) -> Vec<String> {
    let mut m = missing_layers(enforcement, landlock, seccomp, fence, places);
    if wayland_failed {
        m.push("Wayland security context".to_string());
    }
    m
}

/// The pasta command with bwrap's status pipes opened inside pasta's
/// namespace: `pasta … -- PROG ARGS…` becomes `pasta … -- /bin/sh -c '…'
/// PROG ARGS…` with the status options added to PROG's arguments. A command
/// without a program after `--` is refused, never indexed past its end.
fn pasta_with_status(
    args: &[String],
    status_fifo: &Path,
    helper_fifo: Option<&Path>,
) -> Result<Vec<String>> {
    let sep = args
        .iter()
        .position(|a| a == "--")
        .context(sam_core::i18n::tr("pasta command without '--'"))?;
    let (prog, rest) = args[sep + 1..].split_first().context(sam_core::i18n::tr(
        "pasta command without a program after '--'",
    ))?;
    let mut out: Vec<String> = args[..=sep].to_vec();
    out.extend([
        "/bin/sh".into(),
        "-c".into(),
        r#"exec 3>"$1"; if [ -n "$2" ]; then exec 4>"$2"; fi; shift 2; exec "$@""#.into(),
        "sh".into(),
        status_fifo.display().to_string(),
        helper_fifo
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        prog.clone(),
    ]);
    out.extend(with_status_options(rest, 3, helper_fifo.map(|_| 4)));
    Ok(out)
}

fn with_status_options(
    bwrap_args: &[String],
    status_fd: i32,
    helper_fd: Option<i32>,
) -> Vec<String> {
    let mut args = vec!["--json-status-fd".to_string(), status_fd.to_string()];
    args.extend(bwrap_args.iter().cloned());
    if let Some(hw) = helper_fd {
        // After --clearenv: right before bwrap's own "--" separator, found
        // the way Bubblewrap reads its options, so an option's value that
        // reads "--" is never taken for it (review F5).
        let sep = crate::room_rules::options_end(&args)
            .or_else(|| args.iter().position(|a| a == "--"))
            .unwrap_or(args.len());
        args.splice(
            sep..sep,
            [
                "--setenv".to_string(),
                "SAM_STATUS_FD".into(),
                hw.to_string(),
            ],
        );
    }
    args
}

/// The most a launch log grows (both streams together). An app that prints
/// without end would otherwise fill the disk; the rest of its output is
/// still read, so the app never blocks, but no longer written.
const LOG_LIMIT: u64 = 16 * 1024 * 1024;
/// The longest piece read at once: a "line" without an end is split, so it
/// cannot fill SAM's memory.
const LINE_LIMIT: u64 = 64 * 1024;

/// Copies one output stream of the app into the launch log (and, unless
/// quiet, to SAM's own output), keeping its first part in `head`. The log
/// stops at `LOG_LIMIT` with a note; the output is still read to its end.
///
/// SAM's own output gets the app's bytes unchanged and at once, as they
/// arrive: data in a pipe (`sam-jail run jq . < f > g`) stays exact, and a
/// prompt without a line end ("Password: ") shows. Only the log is kept
/// line by line (a line longer than `LINE_LIMIT` is split there).
fn pump_output(
    mut src: Box<dyn Read + Send>,
    is_err: bool,
    log: Arc<Mutex<fs::File>>,
    head: Arc<Mutex<String>>,
    quiet: bool,
    on_stderr: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        // Shown in a terminal, the app's output goes through the same filter
        // as on SAM's terminal relay: with its input redirected (a script,
        // `< file`) the app has no relay, but could still reach the terminal
        // with escape codes (clipboard, title reports).
        // Without the relay, the terminal's answers to requests would land
        // in the shell: the filter removes requests too.
        let mut filter = (!quiet && pty::is_tty(if on_stderr { 2 } else { 1 }))
            .then(pty::OutputFilter::for_pipe);
        let keep = |line: &[u8]| {
            // Only the text goes into the log (audit L-F3).
            let text = sam_core::terminal::plain_text(line);
            if let Ok(mut l) = log.lock() {
                let size = l.metadata().map(|m| m.len()).unwrap_or(0);
                if size < LOG_LIMIT {
                    let _ = writeln!(l, "{}{text}", if is_err { "[err] " } else { "" });
                    if l.metadata().map(|m| m.len()).unwrap_or(0) >= LOG_LIMIT {
                        let _ = writeln!(
                            l,
                            "[sam] this log reached {} MiB; the rest of the app's output is not kept",
                            LOG_LIMIT / 1024 / 1024
                        );
                    }
                }
            }
            if let Ok(mut h) = head.lock() {
                if h.len() < STDERR_HEAD_LIMIT {
                    h.push_str(&text);
                    h.push('\n');
                }
            }
        };
        let mut buf = vec![0u8; 16 * 1024];
        let mut line: Vec<u8> = Vec::new();
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let chunk = &buf[..n];
            if !quiet {
                let shown = for_terminal(filter.as_mut(), chunk);
                if on_stderr {
                    let mut o = std::io::stderr().lock();
                    let _ = o.write_all(&shown).and_then(|()| o.flush());
                } else {
                    let mut o = std::io::stdout().lock();
                    let _ = o.write_all(&shown).and_then(|()| o.flush());
                }
            }
            line.extend_from_slice(chunk);
            let mut from = 0;
            while let Some(i) = line[from..].iter().position(|b| *b == b'\n') {
                keep(&line[from..from + i]);
                from += i + 1;
            }
            line.drain(..from);
            while line.len() >= LINE_LIMIT as usize {
                let rest = line.split_off(LINE_LIMIT as usize);
                keep(&line);
                line = rest;
            }
        }
        if !line.is_empty() {
            keep(&line);
        }
        // An unfinished last sequence is dropped; modes the app left on are
        // switched off again.
        if let Some(f) = filter.as_mut() {
            let tail = f.finish();
            if on_stderr {
                let _ = std::io::stderr().lock().write_all(&tail);
            } else {
                let _ = std::io::stdout().lock().write_all(&tail);
            }
        }
    })
}

/// What SAM shows of a piece of the app's output: filtered for a
/// terminal, otherwise unchanged.
fn for_terminal(filter: Option<&mut pty::OutputFilter>, piece: &[u8]) -> Vec<u8> {
    match filter {
        Some(f) => f.filter(piece),
        None => piece.to_vec(),
    }
}

/// One line for something moved out of a start place: where it went, or
/// that it could not be removed.
pub(crate) fn describe_moved(m: &sam_sandbox::MovedAside) -> String {
    let to = sam_core::util::tildify(&m.to);
    match m.how {
        sam_sandbox::Aside::Moved => format!("~/{} → {to}", m.place),
        sam_sandbox::Aside::Renamed => sam_core::i18n::trf(
            "~/{place} → {to} (renamed in place: SAM's folder could not take it)",
            &[("place", &m.place), ("to", &to)],
        ),
        sam_sandbox::Aside::Deleted => sam_core::i18n::trf(
            "~/{place}: deleted (it could not be moved)",
            &[("place", &m.place)],
        ),
        sam_sandbox::Aside::Failed => sam_core::i18n::trf(
            "~/{place}: COULD NOT BE REMOVED; it may run outside the sandbox: remove it yourself",
            &[("place", &m.place)],
        ),
    }
}

/// How long an app asked to quit (SIGTERM) may take before its sandbox is
/// ended.
pub const QUIT_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits for the sandbox to end. After `timeout_secs` it is ended and
/// reported as timed out. Without SAM's terminal relay (`mode` None),
/// SIGTERM or SIGHUP to SAM asks the app to quit, marks the launch as
/// closed and ends the sandbox after [`QUIT_GRACE`]. With the relay, the
/// relay hangs up the app's terminal instead.
///
/// When `Sam::stop` had asked the app already (its [`STOP_MARKER`]), the
/// grace time runs from then, not again from now: `stop` signals the
/// launcher only once that time is over, and before, the launcher began a
/// new 10 seconds that `stop` cut short with SIGKILL 3 seconds later. The
/// last look at the start places, the record and the end of the log never
/// came (review 2026-11-23 F2).
fn wait_until(
    child: &mut std::process::Child,
    timeout_secs: Option<u64>,
    runtime_dir: &Path,
    mode: TerminalMode,
) -> Result<(std::process::ExitStatus, bool)> {
    let start = std::time::Instant::now();
    let deadline = timeout_secs.map(|s| start + std::time::Duration::from_secs(s));
    let mut asked: Option<std::time::Instant> = None;
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok((st, false));
        }
        if asked.is_none() && mode != TerminalMode::Headless && pty::end_requested() {
            let marker = runtime_dir.join(STOP_MARKER);
            // When `Sam::stop` asked the app to quit.
            let stop_asked = fs::metadata(&marker)
                .and_then(|m| m.modified())
                .ok()
                .map(|t| t.elapsed().unwrap_or_default())
                .and_then(|age| std::time::Instant::now().checked_sub(age));
            if mode == TerminalMode::None {
                if stop_asked.is_none() {
                    let _ = fs::write(&marker, b"");
                }
                // Asked (again) only while the app still has time to save.
                if stop_asked.is_none_or(|t| t.elapsed() < QUIT_GRACE) {
                    crate::ops::ask_to_quit(std::process::id(), child.id());
                }
                asked = Some(stop_asked.unwrap_or_else(std::time::Instant::now));
            } else {
                asked = stop_asked;
            }
        }
        if asked.is_some_and(|t| t.elapsed() > QUIT_GRACE) {
            let _ = child.kill();
            return Ok((child.wait()?, false));
        }
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            let _ = child.kill();
            return Ok((child.wait()?, true));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

struct Outcome {
    success: bool,
    sandbox_failure: bool,
    setup_failed: bool,
    summary: String,
}

/// Whether a finished launch worked, failed in the app, or failed to build
/// the sandbox. `bwrap_json` is bwrap's status channel (None when there was
/// none), `kept_running_for` the time limit when SAM ended the app.
fn judge_outcome(
    status: std::process::ExitStatus,
    err_head: &str,
    bwrap_json: Option<&str>,
    stop_marker: bool,
    kept_running_for: Option<u64>,
) -> Outcome {
    let code = status.code();
    let signal = status.signal();
    let (mut sandbox_failure, mut summary, bwrap_said) = classify_failure(code, err_head);
    // Verified setup failure: bwrap never announced the app's process.
    let setup_failed = bwrap_json.is_some_and(|j| !j.contains("\"child-pid\""));
    if bwrap_json.is_some() && bwrap_said && !setup_failed {
        // The sandbox was built; "bwrap:" lines came from the app itself.
        sandbox_failure = false;
        summary.clear();
    }
    if setup_failed {
        sandbox_failure = true;
        if !bwrap_said {
            summary =
                sam_core::i18n::tr("sandbox setup failed (Bubblewrap could not build the sandbox)");
        }
    }
    // `Sam::stop` (Close and Remove, `sam-jail stop`) asked the app to quit:
    // however it exits, that is not a failed start.
    let closed_by_sam = !setup_failed && stop_marker;
    if closed_by_sam {
        sandbox_failure = false;
        summary = sam_core::i18n::tr("closed by SAM");
    }
    // Still running when the time was up: it started fine.
    let kept_running = kept_running_for.is_some() && !setup_failed && !sandbox_failure;
    if kept_running {
        summary = sam_core::i18n::trf(
            "kept running for {seconds} s (test start, ended by SAM)",
            &[("seconds", &kept_running_for.unwrap_or(0))],
        );
    }
    let success = status.success() || closed_by_sam || kept_running;
    if summary.is_empty() {
        summary = match (code, signal) {
            (Some(0), _) => sam_core::i18n::tr("exited normally"),
            (Some(c), _) => sam_core::i18n::trf("exited with code {code}", &[("code", &c)]),
            (None, Some(11)) => sam_core::i18n::tr("ended by signal 11 (segmentation fault)"),
            (None, Some(6)) => sam_core::i18n::tr("ended by signal 6 (abort)"),
            (None, Some(s)) => sam_core::i18n::trf("ended by signal {signal}", &[("signal", &s)]),
            _ => sam_core::i18n::tr("finished"),
        };
    }
    Outcome {
        success,
        sandbox_failure,
        setup_failed,
        summary,
    }
}

/// For a terminal program: it started in the sandbox and ended by itself
/// (any exit code), rather than failing to start or crashing.
fn ran_to_its_end(o: &Outcome, status: std::process::ExitStatus) -> bool {
    !o.sandbox_failure && !o.setup_failed && status.signal().is_none()
}

/// Whether a start decides the repair steps on trial: not a diagnostic run
/// (traced, or the sandbox check), and not a start that failed for a bus
/// name SAM just allowed (its restart decides).
fn judges_trials(opts: &LaunchOptions, rec: &LaunchRecord) -> bool {
    opts.tracer.is_none() && opts.probe.is_none() && rec.learned_names.is_empty()
}

/// Saves a try the place check stopped onto the record as it is on disk,
/// in its own field: the last start that ran and its verdicts (a missing
/// protection, *Broken*, the findings, the repair steps on trial) stay as
/// they are (owner decision A).
fn save_stopped_try(
    app: &mut AppEntry,
    stopped: sam_core::StoppedTry,
    paths: &Paths,
) -> Result<()> {
    app.stopped_try = Some(stopped.clone());
    Registry::new(paths).update(&app.id, |fresh| fresh.stopped_try = Some(stopped))?;
    Ok(())
}

/// Saves the start onto the record as it is on disk and, with `judge`,
/// decides the repair steps on trial there (kept when the start worked,
/// undone when it failed). Returns the titles of the undone steps.
///
/// It writes only what this start found, never a copy of what the start
/// read: a failure in the sandbox setup becomes the app's last error, and a
/// start that ran without one while the app had an unpacked copy shows that
/// copy works, so a failed unpacking noted before is over, with its error.
/// Both are decided on the record as it is on disk, so what another process
/// saved while the app ran, such as a change check that found the AppImage
/// changed or gone, stays.
pub(crate) fn save_launch(
    app: &mut AppEntry,
    rec: &LaunchRecord,
    paths: &Paths,
    judge: bool,
) -> Result<Vec<String>> {
    app.last_launched = Some(rec.started_at);
    app.last_launch = Some(rec.clone());
    // This start is the latest one now.
    app.stopped_try = None;
    for n in &rec.learned_names {
        if !app.profile.permissions.dbus.session.own.contains(n) {
            app.profile.permissions.dbus.session.own.push(n.clone());
        }
    }
    let mut undone = Vec::new();
    let fresh = Registry::new(paths).update(&app.id, |fresh| {
        fresh.last_launched = app.last_launched;
        fresh.stopped_try = None;
        if rec.sandbox_failure {
            fresh.last_error = Some(rec.summary.clone());
        } else if fresh.unpack_failed && fresh.extraction.is_some() {
            fresh.unpack_failed = false;
            fresh.last_error = None;
        }
        for n in &rec.learned_names {
            let own = &mut fresh.profile.permissions.dbus.session.own;
            if !own.contains(n) {
                own.push(n.clone());
            }
        }
        if judge {
            undone = crate::repair::judge_trials(fresh, rec.success);
        }
        let mut last = rec.clone();
        last.undone_repairs = undone.clone();
        fresh.last_launch = Some(last);
    })?;
    // The copy in hand follows what was saved.
    if let Some(f) = fresh {
        app.profile = f.profile;
        app.applied_repairs = f.applied_repairs;
        app.repairs_applied = f.repairs_applied;
        app.tried_repairs = f.tried_repairs;
        app.last_launch = f.last_launch;
        app.last_error = f.last_error;
        app.unpack_failed = f.unpack_failed;
    } else if rec.sandbox_failure {
        app.last_error = Some(rec.summary.clone());
    }
    Ok(undone)
}

/// A pipe whose write end is inherited by child processes.
fn status_pipe() -> Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid array of two ints for pipe2 to fill.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    // SAFETY: fds[1] is the pipe end pipe2 just created; F_SETFD only changes its flags.
    unsafe { libc::fcntl(fds[1], libc::F_SETFD, 0) };
    Ok((fds[0], fds[1]))
}

/// What the start says when SAM's sound relay cannot run (`why`): the app
/// has no sound, or, when the person allowed sound without the relay, it
/// gets the sound server's own connection, with a warning every time
/// (audit S-F1; the person's decision of 2026-11-18).
fn sound_without_relay(
    p: &sam_core::permissions::AudioPerms,
    host: &HostInfo,
    why: &str,
) -> Warning {
    if p.direct && host.sockets.pulse.is_some() {
        Warning::danger(
            "sound-without-relay",
            "Sound without SAM's relay",
            sam_core::i18n::trf(
                "SAM's sound relay could not run ({why}), and sound without it is allowed for this app: it talks to your sound server directly and could make it load code outside the sandbox.",
                &[("why", &why)],
            ),
        )
    } else {
        Warning::warn(
            "sound-off",
            "No sound",
            sam_core::i18n::trf(
                "The app has no sound: SAM's sound relay could not run ({why}). Sound straight from the sound server would let the app load code outside the sandbox; to allow that anyway, turn on \"Sound without SAM's relay\" for this app.",
                &[("why", &why)],
            ),
        )
    }
}

/// How long a launch waits for its own `running.lock`.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Creates `path` and holds an exclusive lock on it while the file is open.
/// Waits at most [`LOCK_WAIT`] for it.
fn hold_lock(path: &Path) -> Result<fs::File> {
    use std::os::fd::AsRawFd;
    let f = fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
    // Each launch has its own folder, so only running-checks ([`lock_held`],
    // from every caller of `Sam::running`) take this lock, shared and for an
    // instant. A check that meets the start must not end it: the launch
    // tries again, but never waits without a limit.
    let until = std::time::Instant::now() + LOCK_WAIT;
    loop {
        // SAFETY: `f` is an open file; flock only takes its descriptor.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                if std::time::Instant::now() < until =>
            {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            std::io::ErrorKind::WouldBlock => bail!(
                "locking {}: still taken after waiting {} seconds",
                path.display(),
                LOCK_WAIT.as_secs()
            ),
            _ => bail!("locking {}: {err}", path.display()),
        }
    }
}

/// True if another process holds the lock on `path`. Only a regular file
/// counts, never one reached through a link (review B2 S6, R85).
pub fn lock_held(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(f) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    // SAFETY: `f` is an open file; flock only takes its descriptor.
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
}

/// Opens the read end of a new FIFO without waiting for a writer.
fn open_fifo_reader(path: &Path) -> Result<i32> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `c` is a NUL-terminated path.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
        bail!(
            "mkfifo {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    // SAFETY: `c` is a NUL-terminated path; the returned descriptor is checked and closed below.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        bail!(
            "open {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(fd)
}

/// Reads a status channel until its writers are gone. Works for pipes and
/// for FIFOs a writer may never open: on Linux, poll() reports a hangup on a
/// FIFO only after a writer was connected, and `done` ends the wait once the
/// sandbox process has exited.
/// Reads a status channel until the sandbox ends; `first_line` gets its
/// first line as soon as it is complete (dropped without one otherwise).
fn read_fd_in_thread(
    fd: i32,
    done: Arc<std::sync::atomic::AtomicBool>,
    mut first_line: Option<std::sync::mpsc::Sender<String>>,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is one valid pollfd.
            let n = unsafe { libc::poll(&mut pfd, 1, 200) };
            if n < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if n == 0 {
                if done.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                continue;
            }
            // SAFETY: `buf` is a valid, writable buffer of buf.len() bytes and `fd` is open.
            let r = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if r > 0 {
                out.extend_from_slice(&buf[..r as usize]);
                if let Some(end) = out.iter().position(|&b| b == b'\n') {
                    if let Some(tx) = first_line.take() {
                        let _ = tx.send(String::from_utf8_lossy(&out[..end]).into_owned());
                    }
                }
                if out.len() > 64 * 1024 {
                    break;
                }
            } else if r == 0
                || std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock
            {
                break;
            }
        }
        // SAFETY: the FIFO descriptor opened above is closed exactly once here.
        unsafe { libc::close(fd) };
        String::from_utf8_lossy(&out).into_owned()
    })
}

/// Last lines of a log file (for reports and the GUI).
/// The last `max_lines` lines of a log, as text: escape codes and hidden
/// characters an app wrote are removed, also from logs written before SAM
/// kept only the text (audit L-F3).
pub fn tail(path: &Path, max_lines: usize) -> String {
    let Ok(data) = fs::read(path) else {
        return String::new();
    };
    let text = sam_core::terminal::plain_text(&data);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(max_lines)..].join("\n")
}

#[cfg(test)]
mod log_limit_tests {
    use super::*;

    /// A log written before SAM kept only the text, or edited by hand,
    /// still shows only text (audit L-F3): `sam-jail logs` and bug reports
    /// read it through `tail`.
    #[test]
    fn an_old_log_shows_only_its_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launch.log");
        fs::write(
            &path,
            b"# SAM launch log\n[err] a\x1b]52;c;ZGF0YQ==\x07b\xe2\x80\xaec\r\nlast \xff\x1b[21t line\n",
        )
        .unwrap();
        assert_eq!(tail(&path, 10), "# SAM launch log\n[err] abc\nlast  line");
        assert_eq!(tail(&path, 1), "last  line");
    }

    /// An app that prints without end cannot fill the disk or SAM's memory:
    /// the launch log stops at its limit with a note, a line without an end
    /// is read in pieces, and the whole output is still read.
    #[test]
    fn a_launch_log_stops_growing_at_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launch.log");
        let log = Arc::new(Mutex::new(fs::File::create(&path).unwrap()));
        let head = Arc::new(Mutex::new(String::new()));
        // 24 MiB in lines, then 8 MiB without a single line break.
        let mut data = b"0123456789abcdef\n".repeat(24 * 1024 * 1024 / 17);
        data.extend(std::iter::repeat_n(b'x', 8 * 1024 * 1024));
        let total = data.len();
        let src = std::io::Cursor::new(data);
        let counted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct Counting(
            std::io::Cursor<Vec<u8>>,
            Arc<std::sync::atomic::AtomicUsize>,
        );
        impl Read for Counting {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                Ok(n)
            }
        }
        pump_output(
            Box::new(Counting(src, counted.clone())),
            false,
            log,
            head,
            true,
            false,
        )
        .join()
        .unwrap();
        let size = fs::metadata(&path).unwrap().len();
        assert!(
            (LOG_LIMIT..LOG_LIMIT + 2 * LINE_LIMIT).contains(&size),
            "the log stops near its limit: {size}"
        );
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("the rest of the app's output is not kept"));
        assert_eq!(
            counted.load(std::sync::atomic::Ordering::Relaxed),
            total,
            "the whole output is still read, so the app never blocks"
        );
    }
}

#[cfg(test)]
mod pasta_status_tests {
    use super::*;

    /// The first status line reaches the controllers' watch as soon as it
    /// is complete, while the whole channel is still read to its end;
    /// without a line the watch hears that none comes (review R56).
    #[test]
    fn the_first_status_line_is_handed_on_at_once() {
        for (text, first) in [
            (
                "{\"child-pid\": 7}\n{\"exit-code\": 0}\n",
                Some("{\"child-pid\": 7}"),
            ),
            ("", None),
        ] {
            let (r, w) = status_pipe().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader = read_fd_in_thread(r, done.clone(), Some(tx));
            // SAFETY: writes the text to the pipe's write end, then closes it once.
            unsafe {
                libc::write(w, text.as_ptr().cast(), text.len());
                libc::close(w);
            }
            let got = rx.recv_timeout(std::time::Duration::from_secs(5)).ok();
            assert_eq!(got.as_deref(), first);
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(reader.join().unwrap(), text);
        }
    }

    /// Review K-1: a start that relies on Landlock's abstract-socket fence
    /// (it shares the host's network, the kernel has the fence) counts it
    /// as missing unless the helper reported it in place, also when
    /// Landlock itself reads "fully enforced" (a helper too old to report
    /// it). One that does not rely on it is not warned about.
    #[test]
    fn a_missing_socket_fence_is_reported_when_the_start_relies_on_it() {
        let fenced = "landlock: fully enforced; abstract sockets: scoped; seccomp: baseline loaded";
        let unfenced = "landlock: partially enforced; abstract sockets: NOT scoped (needs Linux 6.12); seccomp: baseline loaded";
        let unreported = "landlock: fully enforced; seccomp: baseline loaded";
        assert!(missing_layers(Some(fenced), true, true, true, false).is_empty());
        for report in [unfenced, unreported] {
            assert_eq!(
                missing_layers(Some(report), true, true, true, false),
                vec!["Landlock socket fence"],
                "{report}"
            );
            assert!(
                missing_layers(Some(report), true, true, false, false).is_empty(),
                "not relied on: {report}"
            );
        }
    }

    #[test]
    fn a_wanted_layer_that_was_not_applied_is_reported_missing() {
        let full = "landlock: fully enforced; seccomp: baseline loaded";
        assert!(missing_layers(Some(full), true, true, false, false).is_empty());
        assert!(missing_layers(
            Some("landlock: partially enforced; seccomp: strict loaded"),
            true,
            true,
            false,
            false
        )
        .is_empty());
        assert_eq!(
            missing_layers(
                Some("landlock: NOT applied (no kernel support); seccomp: baseline loaded"),
                true,
                true,
                true,
                false
            ),
            vec!["Landlock"]
        );
        // No report at all: the helper did not run, nothing was applied.
        assert_eq!(
            missing_layers(None, true, true, false, false),
            vec!["Landlock", "seccomp"]
        );
        // Layers that were not asked for are never missing.
        assert!(missing_layers(None, false, false, false, false).is_empty());
        // A Wayland security context that could not be made is missing too.
        assert_eq!(
            layers_missing(Some(full), true, true, false, true, false),
            vec!["Wayland security context"]
        );
        assert!(layers_missing(Some(full), true, true, false, false, false).is_empty());
        // The place check is a protection of its own: missing when the
        // start binds places to check and no helper reported checking them
        // (none ran, or an older one), also with every kernel layer off.
        let checked = "landlock: fully enforced; seccomp: baseline loaded; places: 2 checked";
        assert!(missing_layers(Some(checked), true, true, false, true).is_empty());
        assert_eq!(
            missing_layers(Some(full), true, true, false, true),
            vec!["place check"]
        );
        assert_eq!(
            missing_layers(None, false, false, false, true),
            vec!["place check"]
        );
        assert!(missing_layers(Some("places: 1 checked"), false, false, false, true).is_empty());
        assert!(missing_layers(None, false, false, false, false).is_empty());
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_pasta_command_ending_in_the_separator_is_refused_not_a_panic() {
        let fifo = Path::new("/run/s");
        assert!(pasta_with_status(&v(&["pasta", "--config-net", "--"]), fifo, None).is_err());
        assert!(pasta_with_status(&v(&["pasta", "--config-net"]), fifo, None).is_err());
    }

    #[test]
    fn the_status_shell_goes_between_the_separator_and_the_program() {
        let out = pasta_with_status(
            &v(&["pasta", "--", "bwrap", "--unshare-all", "--", "app"]),
            Path::new("/run/s"),
            None,
        )
        .unwrap();
        assert_eq!(&out[..4], &v(&["pasta", "--", "/bin/sh", "-c"]));
        assert_eq!(out[6], "/run/s");
        assert_eq!(out[7], "", "no helper pipe");
        assert_eq!(out[8], "bwrap");
        assert!(out[9..].contains(&"--unshare-all".to_string()));
    }

    /// Review F5: the helper's status channel goes right before
    /// Bubblewrap's own separator, never into an option whose value reads
    /// `--` (an AppImage file called `--`, a variable set to it), and the
    /// helper's own `--` after the separator stays where it is.
    #[test]
    fn the_status_channel_goes_before_bubblewraps_own_separator() {
        let bwrap = v(&[
            "--clearenv",
            "--setenv",
            "ARGV0",
            "--",
            "--setenv",
            "TERM",
            "--",
            "--chdir",
            "/home/u",
            "--",
            "/run/sam/sam-jail-run",
            "--sandbox-exec",
            "/run/sam/sandbox.json",
            "--",
            "/opt/app/AppRun",
        ]);
        let out = with_status_options(&bwrap, 3, Some(4));
        assert_eq!(&out[..2], &v(&["--json-status-fd", "3"]));
        assert_eq!(
            &out[2..],
            &v(&[
                "--clearenv",
                "--setenv",
                "ARGV0",
                "--",
                "--setenv",
                "TERM",
                "--",
                "--chdir",
                "/home/u",
                "--setenv",
                "SAM_STATUS_FD",
                "4",
                "--",
                "/run/sam/sam-jail-run",
                "--sandbox-exec",
                "/run/sam/sandbox.json",
                "--",
                "/opt/app/AppRun",
            ])[..]
        );
        // Bubblewrap ends its options at the first word that is not one.
        assert_eq!(
            crate::room_rules::options_end(&v(&["--die-with-parent", "app", "--"])),
            Some(1)
        );
        // An option without its values is no end at all.
        assert_eq!(crate::room_rules::options_end(&v(&["--setenv", "A"])), None);
    }
}

#[cfg(test)]
mod tests {

    /// A try the place check stopped is kept beside the last start that
    /// ran, never in its place (owner decision A): an app SAM marked
    /// *Broken* stays so, and the last start keeps its sandbox failure and
    /// its findings, while the try is kept with its place and what SAM
    /// moved aside; the next start that is recorded clears the try.
    #[test]
    fn a_stopped_try_leaves_the_last_start_and_its_verdicts() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let finding = sam_core::model::Suggestion {
            id: "libs-missing".into(),
            title: "A library is missing".into(),
            explanation: String::new(),
            action: sam_core::model::FixAction::None,
            risk: sam_core::risk::RiskLevel::Low,
            from_app_output: false,
        };
        let last = LaunchRecord {
            started_at: 5,
            sandbox_failure: true,
            summary: "the sandbox could not be built".into(),
            findings: vec![finding],
            ..Default::default()
        };
        // Marked Broken by a failed unpacking that kept the unpacked copy.
        let mut app = AppEntry {
            id: "appimage-x-1".into(),
            unpack_failed: true,
            extraction: Some(Default::default()),
            last_launch: Some(last.clone()),
            ..Default::default()
        };
        Registry::new(&paths).save(&mut app).unwrap();
        let stopped = sam_core::StoppedTry {
            started_at: 20,
            launcher: 42,
            place: "/home/u/work/proj".into(),
            moved_aside: vec!["~/.bash_profile → /data/moved/.bash_profile".into()],
            summary: "SAM stopped the start before the app ran".into(),
            ..Default::default()
        };
        save_stopped_try(&mut app, stopped.clone(), &paths).unwrap();
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert_eq!(saved.state(), sam_core::AppState::Broken);
        assert_eq!(saved.last_launch, Some(last));
        assert_eq!(saved.badge(), sam_core::Badge::Broken);
        assert_eq!(saved.stopped_try, Some(stopped));
        let worked = LaunchRecord {
            started_at: 30,
            success: true,
            ..Default::default()
        };
        save_launch(&mut app, &worked, &paths, false).unwrap();
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert_eq!(saved.stopped_try, None);
        assert_eq!(app.stopped_try, None);
        assert_eq!(saved.state(), sam_core::AppState::Ready);
        assert!(
            !saved.unpack_failed,
            "the start that ran ended the failed unpacking"
        );
    }

    /// With the whole home read-only and its own home kept between starts,
    /// a try the place check stopped at a place in that home names the link
    /// the app left there (`.config` made a link to another folder): it is
    /// found in the folder SAM keeps for the app, which the app sees at
    /// `/run/sam/home`. Without a home kept, or with the whole home
    /// writable, SAM keeps no such folder and names none; without the whole
    /// home the folder is still read at the home's place.
    #[test]
    fn a_stopped_try_names_the_link_the_reading_kind_left_in_its_own_home() {
        use sam_core::permissions::{Access, PermissionSet};
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("homes/appimage-x-1");
        fs::create_dir_all(&own).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), own.join(".config")).unwrap();
        let host = HostInfo {
            home: tmp.path().join("home"),
            ..Default::default()
        };
        let mut p = PermissionSet::strict_gui();
        p.filesystem.home = true;
        p.filesystem.home_access = Access::Ro;
        p.advanced.persistent_home = true;
        let copy = Path::new("/run/sam/home/.config/user-dirs.dirs");
        assert_eq!(
            own_link_at(&p, &own, &host, copy),
            Some(own.join(".config")),
            "the link in the reading kind's own home is named"
        );
        assert_eq!(
            own_link_at(&p, &own, &host, &host.home.join(".config/user-dirs.dirs")),
            None,
            "a place in the person's home is not in the app's own home"
        );
        p.advanced.persistent_home = false;
        assert_eq!(own_link_at(&p, &own, &host, copy), None, "no home kept");
        p.advanced.persistent_home = true;
        p.filesystem.home_access = Access::Rw;
        assert_eq!(
            own_link_at(&p, &own, &host, copy),
            None,
            "the whole home writable"
        );
        p.filesystem.home = false;
        assert_eq!(
            own_link_at(&p, &own, &host, &host.home.join(".config/user-dirs.dirs")),
            Some(own.join(".config")),
            "without the whole home, the private home at the home's place"
        );
    }

    /// The change check finds the AppImage changed while the app runs and
    /// marks it *Stale*; the start that then ends never turns it *Ready*
    /// again: it saves only what it found, onto the record as it is on
    /// disk, never the state of the copy it read when it began.
    #[test]
    fn a_start_never_turns_a_stale_app_ready_again() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(&tmp.path().join("sam"));
        let img = tmp.path().join("Tool.AppImage");
        fs::write(&img, "the version SAM unpacked").unwrap();
        let unpacked = fingerprint::compute(&img).unwrap();
        let mut app = AppEntry {
            id: "appimage-tool-1".into(),
            name: "Tool".into(),
            source_path: img.clone(),
            source: unpacked.clone(),
            extraction: Some(sam_core::ExtractionInfo {
                source: unpacked,
                ..Default::default()
            }),
            reviewed: true,
            ..Default::default()
        };
        Registry::new(&paths).save(&mut app).unwrap();
        // The start reads its copy of the record when it begins.
        let mut started = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        // While the app runs, its AppImage changes and the change check
        // sees it.
        fs::write(&img, "another version, put there while the app ran").unwrap();
        let sam = crate::ops::Sam::with_paths(paths.clone()).unwrap();
        sam.refresh(Some(&app.id), true).unwrap();
        let checked = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert_eq!(checked.badge(), sam_core::Badge::Stale);
        // The start ends.
        let ran = LaunchRecord {
            started_at: 10,
            finished_at: 20,
            success: true,
            summary: "exited normally".into(),
            ..Default::default()
        };
        save_launch(&mut started, &ran, &paths, true).unwrap();
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert_eq!(
            saved.badge(),
            sam_core::Badge::Stale,
            "the start that ended turned the changed app ready again"
        );
        assert_eq!(saved.state(), sam_core::AppState::Stale);
        assert_eq!(
            saved.last_launch.map(|l| l.success),
            Some(true),
            "the start itself was saved"
        );
    }

    /// An app whose last start that ran lacked the syscall filter and left
    /// a finding, saved in SAM's records at `paths`.
    fn app_with_a_last_start(paths: &Paths) -> (AppEntry, LaunchRecord) {
        let last = LaunchRecord {
            started_at: 5,
            success: true,
            missing_layers: vec!["seccomp".into()],
            findings: vec![sam_core::model::Suggestion {
                id: "libs-missing".into(),
                title: "A library is missing".into(),
                explanation: String::new(),
                action: sam_core::model::FixAction::None,
                risk: sam_core::risk::RiskLevel::Low,
                from_app_output: false,
            }],
            ..Default::default()
        };
        let mut app = AppEntry {
            id: "appimage-x-1".into(),
            extraction: Some(Default::default()),
            reviewed: true,
            last_launch: Some(last.clone()),
            ..Default::default()
        };
        Registry::new(paths).save(&mut app).unwrap();
        (app, last)
    }

    /// Ends the start of `app` whose preparation failed with `e` (after
    /// SAM's first look moved `~/.bash_profile` aside), as `run_once` does,
    /// and checks that it ended as a stop by SAM's helper does (owner
    /// decision A): its own code, an ending that names `place` and the
    /// moved file, the last start that ran unchanged with its verdicts, and
    /// the try kept beside it with the place and the moved file.
    fn assert_kept_as_a_stopped_try(e: anyhow::Error, place: &Path) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let (mut app, last) = app_with_a_last_start(&paths);
        let moved = sam_sandbox::MovedAside {
            place: ".bash_profile".into(),
            to: tmp.path().join("moved/.bash_profile"),
            how: sam_sandbox::Aside::Moved,
        };
        let e = with_moved(e, &[moved]);
        let log_path = tmp.path().join("launch.log");
        let mut log = Vec::new();
        let end = end_unprepared_start(&mut app, e, 20, &log_path, &mut log, &paths);
        assert_eq!(sam_core::error::code_of(&end), Some(PLACE_CHANGED));
        let said = format!("{end:#}");
        let named = sam_core::util::tildify(place);
        assert!(
            said.contains(&named) && said.contains(".bash_profile"),
            "{said}"
        );
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert_eq!(saved.last_launch, Some(last));
        assert_eq!(saved.badge(), sam_core::Badge::ProtectionMissing);
        let t = saved.stopped_try.expect("the try is kept");
        assert_eq!(t.place, place);
        assert_eq!(t.started_at, 20);
        assert_eq!(t.launcher, std::process::id());
        assert!(
            t.moved_aside.iter().any(|m| m.contains(".bash_profile")),
            "{t:?}"
        );
        assert!(String::from_utf8_lossy(&log).contains("# place check: "));
    }

    /// A link that lies on the way to a place when SAM opens it to bind it
    /// (a swap between SAM's look and its own open) ends the start as a
    /// stop by SAM's helper does: the last start that ran keeps its
    /// verdicts, and the try is kept with the place and what SAM's first
    /// look moved aside (owner decision A). No access on the way stays a
    /// failed start.
    #[test]
    fn a_link_at_the_bind_keeps_the_last_start_and_records_a_stopped_try() {
        let at = PathBuf::from("/home/tester/work/proj");
        let eloop = std::io::Error::from_raw_os_error(libc::ELOOP);
        assert_kept_as_a_stopped_try(sam_sandbox::changed_place_error(&at, &eloop), &at);

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let (mut app, _) = app_with_a_last_start(&paths);
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        let e = with_moved(sam_sandbox::changed_place_error(&at, &eacces), &[]);
        let mut log = Vec::new();
        let end = end_unprepared_start(&mut app, e, 20, &tmp.path().join("l"), &mut log, &paths);
        assert_eq!(sam_core::error::code_of(&end), None);
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert!(saved.last_launch.is_some_and(|l| l.sandbox_failure));
        assert_eq!(saved.stopped_try, None);
    }

    /// A start SAM stopped at a name of its programs it could not guard (a
    /// link at `sam-jail-gui` beside them, or an empty file SAM could not
    /// make there) ends as a stop by SAM's helper does: its own code, an
    /// ending that names the place and what to do, the last start that ran
    /// unchanged with its verdicts, and the try kept beside it, marked as
    /// stopped at a program's name, so the window answers it as such: only
    /// removing the link, fixing what the error names, or taking back the
    /// app's write access helps there. Never a failed start, which would
    /// offer repair steps.
    #[test]
    fn a_program_name_sam_cannot_guard_keeps_the_last_start_and_records_a_stopped_try() {
        let at = PathBuf::from("/home/tester/.cargo/bin/sam-jail-gui");
        let enospc = std::io::Error::from_raw_os_error(libc::ENOSPC);
        for (error, says) in [
            (None, "Remove the link"),
            (Some(&enospc), "could not make an empty file"),
        ] {
            assert_kept_as_a_stopped_try(sam_sandbox::program_name_stop(&at, error), &at);
            let tmp = tempfile::tempdir().unwrap();
            let paths = Paths::rooted(tmp.path());
            let (mut app, last) = app_with_a_last_start(&paths);
            let e = with_moved(sam_sandbox::program_name_stop(&at, error), &[]);
            let mut log = Vec::new();
            let end =
                end_unprepared_start(&mut app, e, 20, &tmp.path().join("l"), &mut log, &paths);
            let said = format!("{end:#}");
            assert!(
                said.contains(says) && said.contains("take back the app's write access"),
                "{said}"
            );
            let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
            assert_eq!(saved.last_launch, Some(last));
            let t = saved.stopped_try.expect("the try is kept");
            assert!(t.program_name, "{t:?}");
            assert_eq!(t.summary, said);
        }
        // A place that changed is no program's name.
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(tmp.path());
        let (mut app, _) = app_with_a_last_start(&paths);
        let eloop = std::io::Error::from_raw_os_error(libc::ELOOP);
        let e = with_moved(sam_sandbox::changed_place_error(&at, &eloop), &[]);
        let mut log = Vec::new();
        end_unprepared_start(&mut app, e, 20, &tmp.path().join("l"), &mut log, &paths);
        let saved = Registry::new(&paths).get(&app.id).unwrap().unwrap();
        assert!(!saved.stopped_try.expect("the try is kept").program_name);
    }

    /// A place to check that SAM had not expected, without SAM's helper in
    /// the sandbox, ends the start as a stop by the helper does: named, the
    /// last start that ran keeps its verdicts, and the try is kept with the
    /// place and what SAM's first look moved aside (owner decision A).
    #[test]
    fn an_unexpected_place_keeps_the_last_start_and_records_a_stopped_try() {
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.helper = None;
        let at = PathBuf::from("/home/sam-sample/work");
        let with = SandboxCommand {
            checked_places: vec![sam_core::sandbox::CheckedPlace {
                at: at.clone(),
                expect: sam_core::place_check::Expect::MountOf { dev: 1, ino: 2 },
                filesystem: 0,
                folder: true,
            }],
            ..Default::default()
        };
        let anyway = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let e = refuse_unexpected_unchecked_places(&with, &ctx, false, &anyway).unwrap_err();
        assert_kept_as_a_stopped_try(e, &at);
    }

    /// Bubblewrap's arguments `words` with every `@` replaced by the tree
    /// `top`'s path.
    fn with_top(words: &[&str], top: &Path) -> Vec<String> {
        let t = top.to_str().unwrap();
        words.iter().map(|w| w.replace('@', t)).collect()
    }

    /// The place and the message a stop for a planted link ends a start
    /// with, or why it did not stop that way.
    fn stopped_at(r: Result<()>) -> (PathBuf, String) {
        let e = r.expect_err("the start goes on");
        let c = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not kept as a stopped try: {e:#}"));
        (c.place.clone(), c.message.clone())
    }

    /// A start that Bubblewrap would make walk a link the app planted in a
    /// tree it can write ends as a place that is not what SAM requires:
    /// the last start that ran keeps its verdicts, the
    /// try is kept with the exact place and what SAM's first look moved
    /// aside, never as a failed start that would replace that record.
    #[test]
    fn a_planted_link_keeps_the_last_start_and_records_a_stopped_try() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink("/oldroot/tmp", home.join(".local")).unwrap();
        let args = with_top(
            &["--bind", "@", "/home/u", "--dir", "/home/u/.local/share"],
            &home,
        );
        let e = planted_link_stop(&args, &[Tree::OwnHome(home.clone())], "Probe").unwrap_err();
        assert_kept_as_a_stopped_try(e, &home.join(".local"));
    }

    /// A folder of the computer the start shows writable is a tree the
    /// look walks: here the runtime folder of the sandbox shows a folder
    /// `R` granted writable, and the display's socket is bound at its
    /// fixed name in it. A link the app left at that name in `R` (to a
    /// folder `O` outside) stops the start before Bubblewrap runs, naming
    /// the link, and `O` stays empty. Bubblewrap before 0.12.0 would make
    /// the socket's file where the link leads.
    #[test]
    fn a_link_planted_in_a_folder_of_the_computer_shown_writable_stops_the_start() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let granted = root.join("R");
        let outside = root.join("O");
        let socket = root.join("S");
        fs::create_dir_all(&granted).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(&socket, "").unwrap();
        std::os::unix::fs::symlink(outside.join("wayland-0"), granted.join("wayland-0")).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        let (r, s) = (granted.to_str().unwrap(), socket.to_str().unwrap());
        let args: Vec<String> = [
            "--tmpfs",
            "/run/user/65530",
            "--bind",
            r,
            "/run/user/65530",
            "--ro-bind",
            s,
            "/run/user/65530/wayland-0",
        ]
        .iter()
        .map(|a| a.to_string())
        .collect();
        let trees = writable_trees(&ctx, &args);
        let (at, message) = stopped_at(planted_link_stop(&args, &trees, "Probe"));
        assert_eq!(at, granted.join("wayland-0"), "{message}");
        assert!(
            message.starts_with("SAM did not start Probe: ")
                && message.contains(&format!(
                    "in {}, a folder of this computer that this app may write, is a link",
                    sam_core::util::tildify(&granted)
                )),
            "{message}"
        );
        let e = planted_link_stop(&args, &trees, "Probe").unwrap_err();
        let c = sam_core::error::changed_place_of(&e).unwrap();
        assert_eq!(c.own_link, None, "not a link in the home SAM keeps");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// The trees of a start hold the host place of each folder of the
    /// computer it shows writable: an extra writable folder, and the whole
    /// home when it is writable. An ordinary home, with a settings folder
    /// that is a link into the home (as dotfile tools make them), stops no
    /// start: SAM's own places there lie on no link.
    #[test]
    fn the_trees_hold_each_folder_of_the_computer_shown_writable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        let shared = root.join("shared");
        for d in [
            ".config",
            ".local/share/fonts",
            ".local/state",
            ".cache",
            ".ssh",
            ".gnupg",
            "Documents",
            "dotfiles/nvim",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink("../dotfiles/nvim", home.join(".config/nvim")).unwrap();
        fs::create_dir_all(&shared).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = home.clone();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        ctx.permissions.filesystem.custom_write = vec![shared.to_str().unwrap().to_string()];
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let trees = writable_trees(&ctx, &command.args);
        assert_eq!(
            trees,
            [
                Tree::OwnHome(ctx.private_home.clone()),
                Tree::Computer(shared.clone())
            ]
        );
        planted_link_stop(&command.args, &trees, "Probe").unwrap();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = sam_core::permissions::Access::Rw;
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let trees = writable_trees(&ctx, &command.args);
        assert!(trees.contains(&Tree::Computer(home.clone())), "{trees:?}");
        assert!(trees.contains(&Tree::Computer(shared.clone())), "{trees:?}");
        planted_link_stop(&command.args, &trees, "Probe").unwrap();
    }

    /// An ordinary home kept with a dotfiles tool, `~/.config` and `~/.ssh`
    /// links into a dotfiles folder, stops no start with the whole home
    /// writable: SAM's own places there (the cover over `~/.ssh`, the
    /// folders it makes in `~/.config`) are put where those links lead, so
    /// the command SAM builds holds no place with a link on its way. The
    /// home is a tree of the start, and the look walks it: a folder on the
    /// way to one of those places that becomes a link after the command
    /// was built stops the same command.
    #[test]
    fn a_home_with_settings_kept_as_links_stops_no_start_with_the_whole_home_writable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        for d in [
            "dotfiles/config/nvim",
            "dotfiles/ssh",
            ".local/share/fonts",
            ".local/state",
            ".cache",
            ".gnupg",
            "Documents",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("dotfiles/ssh/id_ed25519"), "key").unwrap();
        std::os::unix::fs::symlink("dotfiles/config", home.join(".config")).unwrap();
        std::os::unix::fs::symlink("dotfiles/ssh", home.join(".ssh")).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = home.clone();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        ctx.permissions.filesystem.home = true;
        ctx.permissions.filesystem.home_access = sam_core::permissions::Access::Rw;
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let trees = writable_trees(&ctx, &command.args);
        assert!(trees.contains(&Tree::Computer(home.clone())), "{trees:?}");
        let tops: Vec<PathBuf> = trees.iter().map(|t| t.top().to_path_buf()).collect();
        let in_home = sam_core::sandbox::places_in_trees(&command.args, &tops)
            .unwrap()
            .into_iter()
            .filter(|p| tops[p.tree] == home)
            .count();
        assert!(
            in_home > 0,
            "the look walks places in the home: {:?}",
            command.args
        );
        if let Err(e) = planted_link_stop(&command.args, &trees, "Probe") {
            panic!("an ordinary home stopped the start: {e:#}");
        }
        // The control: a folder on the way to one of those places, replaced
        // by a link after the command was built, stops the same command.
        let first = sam_core::sandbox::places_in_trees(&command.args, &tops)
            .unwrap()
            .into_iter()
            .filter(|p| tops[p.tree] == home && p.parts.len() > 1)
            .map(|p| home.join(&p.parts[0]))
            .find(|d| d.symlink_metadata().is_ok_and(|m| m.is_dir()))
            .expect("a place in the home lies below a folder of it");
        let kept = home.join("kept-elsewhere");
        fs::rename(&first, &kept).unwrap();
        std::os::unix::fs::symlink(&kept, &first).unwrap();
        let (at, message) = stopped_at(planted_link_stop(&command.args, &trees, "Probe"));
        assert_eq!(at, first, "{message}");
    }

    /// The command SAM builds for a record that still grants `/tmp`
    /// writable (SAM no longer offers it) binds the computer's `/tmp` at
    /// `/tmp`, and the X11 socket at its fixed name inside it, after it:
    /// the look takes the folder as a tree and walks the way to that name,
    /// as for a runtime folder granted writable (built by hand above: SAM
    /// binds only a granted folder that is there, and a test computer may
    /// have no runtime folder, while every one has `/tmp`). With the
    /// folder's source on the computer taken to a folder of the test (the
    /// command is otherwise as built), a link left at that name there
    /// stops the start, naming it, and the place where it leads stays
    /// empty.
    #[test]
    fn a_link_at_the_display_socket_in_a_tmp_granted_writable_stops_the_start_as_built() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let granted = root.join("tmp");
        let outside = root.join("outside");
        fs::create_dir_all(granted.join(".X11-unix")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        // The computer's X11 socket, as Bubblewrap needs it there to bind.
        let x0 = root.join("X0");
        fs::write(&x0, "").unwrap();
        ctx.host.sockets.x11 = Some(x0);
        ctx.permissions.display.x11 = true;
        ctx.permissions.filesystem.custom_write = vec!["/tmp".into()];
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let mut args = command.args.clone();
        let writable = ["--bind", "--bind-try", "--dev-bind", "--dev-bind-try"];
        let bind = args
            .windows(3)
            .position(|w| writable.contains(&w[0].as_str()) && w[1] == "/tmp" && w[2] == "/tmp")
            .unwrap_or_else(|| panic!("no writable bind of /tmp: {args:?}"));
        let socket = args
            .iter()
            .skip(bind + 3)
            .find(|a| a.starts_with("/tmp/.X11-unix/X"))
            .unwrap_or_else(|| panic!("no X11 socket bound after /tmp: {args:?}"))
            .clone();
        let name = socket.trim_start_matches("/tmp/");
        args[bind + 1] = granted.to_str().unwrap().to_string();
        std::os::unix::fs::symlink(outside.join("X"), granted.join(name)).unwrap();
        let trees = writable_trees(&ctx, &args);
        assert!(
            trees.contains(&Tree::Computer(granted.clone())),
            "{trees:?}"
        );
        let stop = planted_link_stop(&args, &trees, "Probe");
        assert!(stop.is_err(), "the start goes on: {trees:?} {args:?}");
        let (at, message) = stopped_at(stop);
        assert_eq!(at, granted.join(name), "{message}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    /// Each stop names the exact place in the tree the app can write and
    /// what the person can do, and never suggests removing anything: a
    /// link in the private home, a link in the writable app folder's layer
    /// (which sends the person to the setting instead of SAM's hidden
    /// folder), a link the app folder as SAM unpacked it carries below that
    /// layer (the same setting, without blaming the app's changes), a
    /// folder SAM cannot look into, and any other error. Only a link in the
    /// private home is kept as the app's own link in the home SAM keeps for
    /// it, as a stop by SAM's helper keeps one. A link, or a folder SAM
    /// cannot look into, in a folder of the computer the start shows
    /// writable has a text of its own that names that folder and never
    /// says the app made the link, and is not kept as the app's own.
    #[test]
    fn each_stop_names_the_exact_place_and_suggests_no_removal() {
        use sam_core::place_check::TreeStop;
        let at = PathBuf::from("/data/sam/homes/appimage-x-1/.local");
        let named = sam_core::util::tildify(&at);
        let told_in = |stop: TreeStop, tree: &Tree| {
            let own = matches!(stop, TreeStop::Link(_)) && matches!(tree, Tree::OwnHome(_));
            let e = planted_link_error(stop, tree, "Krita");
            let c = sam_core::error::changed_place_of(&e).unwrap();
            assert_eq!(c.place, at);
            // A link in the private home is the app's own link there, as a
            // stop by SAM's helper names it; nothing else is.
            assert_eq!(c.own_link, own.then(|| at.clone()), "{}", c.message);
            assert!(
                c.message.starts_with("SAM did not start Krita: ") && c.message.contains(&named),
                "{}",
                c.message
            );
            let lower = c.message.to_lowercase();
            assert!(
                !lower.contains("remove") && !lower.contains("delete"),
                "{}",
                c.message
            );
            c.message.clone()
        };
        let told = |stop: TreeStop, layer: bool| match layer {
            true => told_in(stop, &Tree::Layer(at.clone(), at.clone())),
            false => told_in(stop, &Tree::OwnHome(at.clone())),
        };
        let home = told(TreeStop::Link(at.clone()), false);
        assert!(
            home.contains("inside a folder of this app, is a link"),
            "{home}"
        );
        assert!(home.contains("Look at it in your file manager"), "{home}");
        let top = at.parent().unwrap().to_path_buf();
        let computer = Tree::Computer(top.clone());
        let linked_here = told_in(TreeStop::Link(at.clone()), &computer);
        let folder = sam_core::util::tildify(&top);
        assert!(
            linked_here.contains(&format!(
                ", in {folder}, a folder of this computer that this app may write, is a link"
            )) && linked_here.contains("You, another app or another program may have made it")
                && linked_here.contains("Look at it in your file manager"),
            "{linked_here}"
        );
        assert!(
            !linked_here.contains("the app made it")
                && !linked_here.contains("inside a folder of this app"),
            "{linked_here}"
        );
        let locked_here = told_in(TreeStop::Unsearchable(at.clone()), &computer);
        assert!(
            locked_here.contains("cannot look into the folder")
                && locked_here.contains(&format!(
                    ", in {folder}, a folder of this computer that this app may write"
                ))
                && !locked_here.contains("inside a folder of this app"),
            "{locked_here}"
        );
        let layer = told(TreeStop::Link(at.clone()), true);
        assert!(
            layer.contains("its own app folder hold a link at"),
            "{layer}"
        );
        assert!(
            layer.contains("Turn off \"Writable app folder\""),
            "{layer}"
        );
        let below = told(TreeStop::LinkBelow(at.clone()), true);
        assert!(
            below.contains("the app folder this app brings holds a link at")
                && below.contains("Turn off \"Writable app folder\"")
                && !below.contains("changes this app made"),
            "{below}"
        );
        let locked = told(TreeStop::Unsearchable(at.clone()), false);
        assert!(locked.contains("cannot look into the folder"), "{locked}");
        assert_eq!(told(TreeStop::Unsearchable(at.clone()), true), locked);
        let eio = std::io::Error::from_raw_os_error(libc::EIO);
        let other = told(TreeStop::Failed(at.clone(), eio), false);
        assert!(
            other.contains("could not check") && other.contains("os error 5"),
            "{other}"
        );
    }

    /// The places SAM looks at in the trees the app can write, for a start
    /// with the private home, the empty folder over SAM's own folder, a bind of SAM's
    /// runner into the home, and a library bound into the writable app
    /// folder: exactly these, written down here by hand, each in its tree
    /// and by its names below the tree's top.
    #[test]
    fn the_places_match_hand_written_expectations() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        let sams = home.join(".local/share/sam");
        fs::create_dir_all(&sams).unwrap();
        fs::create_dir_all(root.join("shared")).unwrap();
        let appdir = root.join("AppDir");
        fs::create_dir_all(appdir.join("usr/lib")).unwrap();
        fs::write(appdir.join("usr/lib/libc.so.6"), "bundled").unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.host.home = home.clone();
        ctx.host.xdg_dirs.clear();
        ctx.owd = home.clone();
        ctx.appdir = appdir;
        ctx.private_home = root.join("homes/app");
        ctx.sam_dirs = vec![sams.clone()];
        ctx.extra_binds = vec![(root.join("shared"), sams.join("inner"), false)];
        ctx.appdir_overlay = Some(root.join("overlay"));
        let p = &mut ctx.permissions;
        p.advanced.persistent_home = true;
        p.advanced.writable_appdir = true;
        p.advanced.system_libraries = vec!["libc.so.6".into()];
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let bound = command.args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && w[2]
                    == ctx
                        .sandbox_appdir
                        .join("usr/lib/libc.so.6")
                        .to_str()
                        .unwrap()
        });
        if !bound {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but this computer has no libc.so.6 SAM would bind"
            );
            sam_core::errln!("skipped: no libc.so.6 SAM would bind here");
            return;
        }
        let trees = writable_trees(&ctx, &command.args);
        assert_eq!(
            trees,
            [
                Tree::OwnHome(ctx.private_home.clone()),
                Tree::Layer(root.join("overlay/upper"), ctx.appdir.clone())
            ]
        );
        let tops: Vec<PathBuf> = trees.iter().map(|t| t.top().to_path_buf()).collect();
        let got: Vec<(usize, String, Option<String>)> =
            sam_core::sandbox::places_in_trees(&command.args, &tops)
                .unwrap()
                .into_iter()
                .map(|p| (p.tree, p.parts.join("/"), p.link_to))
                .collect();
        let want: Vec<(usize, String, Option<String>)> = [
            (0, ".config", None),
            (0, ".local/share", None),
            (0, ".local/state", None),
            (0, ".cache", None),
            (0, ".local/share/sam/inner", None),
            (0, ".local/share/sam", None),
            (1, "usr/lib/libc.so.6", None),
        ]
        .into_iter()
        .map(|(t, p, l): (usize, &str, Option<&str>)| (t, p.to_string(), l.map(String::from)))
        .collect();
        let mut got_sorted = got.clone();
        got_sorted.sort();
        let mut want_sorted = want.clone();
        want_sorted.sort();
        assert_eq!(
            got_sorted, want_sorted,
            "the same places, each once, in any order; as the command holds them: {got:#?}"
        );
        // Without a writable app folder the layer is no tree of the start.
        ctx.permissions.advanced.writable_appdir = false;
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        assert_eq!(
            writable_trees(&ctx, &command.args),
            [Tree::OwnHome(ctx.private_home.clone())]
        );
    }

    /// Room service is served, for every start, the trees the app can
    /// write: the private home, and with a writable app folder also the
    /// layer that takes its changes, and every folder of the computer the
    /// start's command shows writable. Below them a room's Bubblewrap never
    /// walks a link the app planted; Room service's own test
    /// `a_room_never_lets_bubblewrap_walk_a_link_the_app_planted_in_its_home`
    /// proves that refusal for trees it is given, and this one that a start
    /// gives them.
    #[test]
    fn a_start_gives_room_service_the_trees_the_app_can_write() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.private_home = root.join("sam/homes/app");
        ctx.appdir_overlay = Some(root.join("sam/overlays/app"));
        let upper = root.join("sam/overlays/app/upper");
        for d in [&ctx.private_home.join("Music"), &upper.join("usr")] {
            fs::create_dir_all(d).unwrap();
        }
        let served = |ctx: &LaunchContext, args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            room_context(
                ctx,
                &args,
                crate::room_rules::FloorPlan::default(),
                PathBuf::from("/usr/bin/bwrap"),
                kernel::LandlockSpec::default(),
            )
            .writable_trees
        };
        ctx.permissions.advanced.writable_appdir = false;
        assert_eq!(served(&ctx, &[]), [ctx.private_home.clone()]);
        ctx.permissions.advanced.writable_appdir = true;
        assert_eq!(served(&ctx, &[]), [ctx.private_home.clone(), upper.clone()]);
        // A folder of the computer the command shows writable is served
        // too. The private home's own bind adds nothing, nor does a folder
        // in it or in the layer bound writable at another place (they lie
        // in SAM's own trees; each is a real folder here, so only that rule
        // keeps them out), nor a folder shown read-only.
        let shared = root.join("shared");
        let read = root.join("read");
        fs::create_dir_all(&shared).unwrap();
        fs::create_dir_all(&read).unwrap();
        let home = ctx.private_home.clone();
        let music = home.join("Music");
        let usr = upper.join("usr");
        let args = [
            "--bind",
            home.to_str().unwrap(),
            "/home/sam-sample",
            "--bind",
            music.to_str().unwrap(),
            "/music",
            "--bind",
            usr.to_str().unwrap(),
            "/opt/usr",
            "--bind-try",
            shared.to_str().unwrap(),
            shared.to_str().unwrap(),
            "--ro-bind",
            read.to_str().unwrap(),
            read.to_str().unwrap(),
        ];
        assert_eq!(
            served(&ctx, &args),
            [home.clone(), upper.clone(), shared.clone()]
        );
    }

    /// With a writable app folder SAM looks at what the sandbox shows
    /// there, the layer over the app as SAM unpacked it. The AppImage
    /// carries `usr/lib -> ../shared/lib`; a bind of SAM's own makes a
    /// place below `usr/lib`, which Bubblewrap would reach through that
    /// link and on through whatever the app made of `shared` in its layer
    /// (here a link out of the sandbox). The layer does not hold `usr`, so
    /// the start stops at the unpacked app's link, named there, with the
    /// text that sends the person to the setting.
    /// Without a writable app folder the unpacked app is shown read-only,
    /// no app can change it, and the same start goes on. (A library SAM
    /// binds there never goes through such a link: it is bound at its real
    /// place, see
    /// `a_library_reached_through_the_apps_own_link_is_bound_at_its_real_place`.)
    #[test]
    fn a_link_the_unpacked_app_carries_stops_only_a_start_with_a_writable_app_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let appdir = root.join("AppDir");
        fs::create_dir_all(appdir.join("shared/lib")).unwrap();
        fs::create_dir_all(appdir.join("usr")).unwrap();
        std::os::unix::fs::symlink("../shared/lib", appdir.join("usr/lib")).unwrap();
        fs::create_dir_all(root.join("overlay/upper")).unwrap();
        std::os::unix::fs::symlink("/oldroot/tmp", root.join("overlay/upper/shared")).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.appdir = appdir.clone();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        ctx.appdir_overlay = Some(root.join("overlay"));
        ctx.permissions.advanced.writable_appdir = true;
        let plugins = ctx.sandbox_appdir.join("usr/lib/plugins");
        let shown = root.join("plugins");
        fs::create_dir_all(&shown).unwrap();
        ctx.extra_binds = vec![(shown, plugins.clone(), false)];
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let (at, message) = stopped_at(refuse_planted_links(&command, &ctx));
        assert_eq!(at, appdir.join("usr/lib"));
        assert!(
            message.contains("the app folder this app brings holds a link")
                && message.contains("Writable app folder"),
            "{message}"
        );
        ctx.permissions.advanced.writable_appdir = false;
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        assert!(command.args.iter().any(|a| Path::new(a) == plugins));
        refuse_planted_links(&command, &ctx).unwrap();
    }

    /// With a writable app folder, a system library whose bundled copy the
    /// AppImage names through links of its own (`usr/lib -> ../shared/lib`,
    /// and the library file a link to its versioned name) is bound once, at
    /// the file's real place in the app as SAM unpacked it,
    /// `shared/lib/libc-2.31.so`, never through those links. So no link
    /// lies on the way, SAM's look checks that real place, and the start
    /// goes on. A link the app planted in its layer where the AppImage's
    /// links lead (`shared`) still stops the start, named in the layer,
    /// with the text that sends the person to the setting; so does a link
    /// it planted at the real place itself. Without a writable app folder
    /// the system's copy is bound at the name the app uses, as before.
    #[test]
    fn a_library_reached_through_the_apps_own_link_is_bound_at_its_real_place() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let appdir = root.join("AppDir");
        fs::create_dir_all(appdir.join("shared/lib")).unwrap();
        fs::create_dir_all(appdir.join("usr")).unwrap();
        fs::write(appdir.join("shared/lib/libc-2.31.so"), "bundled").unwrap();
        symlink("libc-2.31.so", appdir.join("shared/lib/libc.so.6")).unwrap();
        symlink("../shared/lib", appdir.join("usr/lib")).unwrap();
        symlink("shared/lib", appdir.join("lib")).unwrap();
        let upper = root.join("overlay/upper");
        fs::create_dir_all(&upper).unwrap();
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.appdir = appdir.clone();
        ctx.private_home = root.join("homes/app");
        fs::create_dir_all(&ctx.private_home).unwrap();
        ctx.appdir_overlay = Some(root.join("overlay"));
        ctx.permissions.advanced.writable_appdir = true;
        ctx.permissions.advanced.system_libraries = vec!["libc.so.6".into()];
        // Where the start binds a system copy inside the app folder.
        let inside = ctx.sandbox_appdir.clone();
        let library_binds = |args: &[String]| -> Vec<PathBuf> {
            args.windows(3)
                .filter(|w| w[0] == "--ro-bind")
                .map(|w| PathBuf::from(&w[2]))
                .filter(|at| at.starts_with(&inside) && *at != inside)
                .collect()
        };
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        let bound = library_binds(&command.args);
        if bound.is_empty() {
            assert!(
                std::env::var("SAM_REQUIRE_SANDBOX").as_deref() != Ok("1"),
                "SAM_REQUIRE_SANDBOX=1, but this computer has no libc.so.6 SAM would bind"
            );
            sam_core::errln!("skipped: no libc.so.6 SAM would bind here");
            return;
        }
        assert_eq!(
            bound,
            [inside.join("shared/lib/libc-2.31.so")],
            "once, at the real place"
        );
        // The look checks that real place in the layer (and below it, in
        // the app as SAM unpacked it), and lets the start go on.
        let tops: Vec<PathBuf> = writable_trees(&ctx, &command.args)
            .into_iter()
            .map(|t| t.top().to_path_buf())
            .collect();
        let looked: Vec<String> = sam_core::sandbox::places_in_trees(&command.args, &tops)
            .unwrap()
            .into_iter()
            .filter(|p| p.tree == 1)
            .map(|p| p.parts.join("/"))
            .collect();
        assert_eq!(looked, ["shared/lib/libc-2.31.so"]);
        refuse_planted_links(&command, &ctx).unwrap();
        // The app's link in its layer where the AppImage's links lead, and
        // one at the real place itself, still stop the start.
        for planted in ["shared", "shared/lib/libc-2.31.so"] {
            let at = upper.join(planted);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            symlink("/oldroot/tmp", &at).unwrap();
            let (stopped, message) = stopped_at(refuse_planted_links(&command, &ctx));
            assert_eq!(stopped, at);
            assert!(
                message.contains("the changes this app made to its own app folder hold a link")
                    && message.contains("Writable app folder"),
                "{message}"
            );
            fs::remove_file(&at).unwrap();
        }
        // Without a writable app folder: at the names the app uses.
        ctx.permissions.advanced.writable_appdir = false;
        let command = sam_sandbox::Bubblewrap.build(&ctx).unwrap();
        assert_eq!(
            library_binds(&command.args),
            [
                inside.join("usr/lib/libc.so.6"),
                inside.join("lib/libc.so.6")
            ]
        );
        refuse_planted_links(&command, &ctx).unwrap();
    }

    /// A `-try` bind is looked at like any other, also when its source is
    /// missing: Bubblewrap skips it then, but the source may appear before
    /// Bubblewrap sets up the sandbox, and SAM does not look at sources.
    #[test]
    fn a_try_bind_whose_source_is_missing_is_still_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink("/oldroot/tmp", home.join("x")).unwrap();
        let missing = tmp.path().join("missing");
        let trees = [Tree::OwnHome(home.clone())];
        for place in ["/home/u/x", "/home/u/x/y"] {
            let args = with_top(
                &[
                    "--bind",
                    "@",
                    "/home/u",
                    "--ro-bind-try",
                    missing.to_str().unwrap(),
                    place,
                ],
                &home,
            );
            let (at, message) = stopped_at(planted_link_stop(&args, &trees, "Probe"));
            assert_eq!(at, home.join("x"), "{place}");
            assert!(message.contains("is a link"), "{message}");
        }
        let args = with_top(
            &[
                "--bind",
                "@",
                "/home/u",
                "--ro-bind-try",
                missing.to_str().unwrap(),
                "/home/u/z",
            ],
            &home,
        );
        planted_link_stop(&args, &trees, "Probe").unwrap();
    }

    /// SAM's own link from an earlier start passes: a `--symlink` place
    /// that already holds a link leading exactly where Bubblewrap's link
    /// would lead. A link there leading anywhere else stops, as does a
    /// link on the way to the place, and a link at a place that is not a
    /// link Bubblewrap makes.
    #[test]
    fn sams_own_link_from_an_earlier_start_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join("sub")).unwrap();
        std::os::unix::fs::symlink("/data/Docs", home.join("Documents")).unwrap();
        std::os::unix::fs::symlink("/oldroot/tmp", home.join("way")).unwrap();
        let trees = [Tree::OwnHome(home.clone())];
        let run = |words: &[&str]| {
            let mut all = vec!["--bind", "@", "/home/u"];
            all.extend(words);
            planted_link_stop(&with_top(&all, &home), &trees, "Probe")
        };
        run(&["--symlink", "/data/Docs", "/home/u/Documents"]).unwrap();
        run(&["--symlink", "/data/Docs", "/home/u/sub/new"]).unwrap();
        for words in [
            &["--symlink", "/data/Other", "/home/u/Documents"][..],
            &["--symlink", "/data/Docs/", "/home/u/Documents"],
            &["--dir", "/home/u/Documents"],
            &["--ro-bind", "/data/Docs", "/home/u/Documents"],
        ] {
            let (at, _) = stopped_at(run(words));
            assert_eq!(at, home.join("Documents"), "{words:?}");
        }
        let (at, _) = stopped_at(run(&["--symlink", "/data/Docs", "/home/u/way/Documents"]));
        assert_eq!(at, home.join("way"));
    }

    /// A place with a part `.` or `..` stops the start, in a tree the app
    /// can write or anywhere else (a `..` can lead into a tree from a
    /// place that by its name lies outside), naming the place, with the
    /// text for one of SAM's own places (a user folder written with `..`
    /// in `user-dirs.dirs`, which SAM shows at that name). The walk itself
    /// never takes such a part either.
    #[test]
    fn dot_and_dotdot_parts_stop_the_start() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join("a")).unwrap();
        let trees = [Tree::OwnHome(home.clone())];
        for place in [
            "/home/u/../etc/x",
            "/home/u/./a",
            "/tmp/../home/u/a",
            "/run/.",
        ] {
            let args = with_top(&["--bind", "@", "/home/u", "--dir", place], &home);
            let (at, own) = stopped_at(planted_link_stop(&args, &trees, "Probe"));
            assert_eq!(at, PathBuf::from(place));
            assert!(
                own.starts_with(&format!(
                    "SAM did not start Probe: {place}, where SAM would make a place"
                )) && own.contains("user-dirs.dirs"),
                "{own}"
            );
        }
        let args = with_top(
            &["--bind", "@/a/..", "/home/u", "--dir", "/home/u/b"],
            &home,
        );
        let (at, _) = stopped_at(planted_link_stop(&args, &trees, "Probe"));
        assert_eq!(at, home.join("a/.."));
        let tree = sam_core::place_check::WritableTree::open(&home).unwrap();
        for parts in [vec![".."], vec!["a", "."], vec![""], vec!["a/b"]] {
            let parts: Vec<String> = parts.into_iter().map(String::from).collect();
            assert!(
                matches!(
                    tree.walk(&parts, None),
                    Err(sam_core::place_check::TreeStop::Failed(..))
                ),
                "{parts:?}"
            );
        }
    }

    /// The walk works where `openat2` is refused (a kernel before Linux
    /// 5.6, a container whose syscall filter refuses it): in a thread of
    /// its own whose filter answers `openat2` as such a kernel does, it
    /// still finds a planted link and lets a clean start through.
    #[test]
    fn the_walk_needs_no_openat2() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".config")).unwrap();
        std::os::unix::fs::symlink("/oldroot/tmp", home.join(".local")).unwrap();
        let trees = vec![Tree::OwnHome(home.clone())];
        let args = |dest: &str| with_top(&["--bind", "@", "/home/u", "--dir", dest], &home);
        let (clean, planted) = (args("/home/u/.config/x"), args("/home/u/.local/share"));
        let (refused, clean, planted) = std::thread::spawn(move || {
            let filter = [
                // The call's number; openat2 answered "not here" (ENOSYS);
                // every other call allowed.
                seccompiler::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                seccompiler::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_openat2 as u32,
                },
                seccompiler::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0x0005_0000 | libc::ENOSYS as u32,
                },
                seccompiler::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0x7fff_0000,
                },
            ];
            // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) takes plain integers; it
            // and the filter hold for this thread only.
            let r = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            assert_eq!(r, 0);
            seccompiler::apply_filter(&filter).unwrap();
            let refused = sam_core::place_check::open_no_link(Path::new("/"))
                .err()
                .and_then(|e| e.raw_os_error());
            let clean = planted_link_stop(&clean, &trees, "Probe").map_err(|e| format!("{e:#}"));
            let planted = planted_link_stop(&planted, &trees, "Probe")
                .map_err(|e| sam_core::error::changed_place_of(&e).map(|c| c.place.clone()));
            (refused, clean, planted)
        })
        .join()
        .unwrap();
        assert_eq!(refused, Some(libc::ENOSYS), "openat2 is refused there");
        clean.unwrap();
        assert_eq!(planted, Err(Some(home.join(".local"))));
    }

    /// The sandbox check and the preview (`sam-jail command`) look at the
    /// places Bubblewrap makes as a start does (the preview makes nothing
    /// in the home outside SAM's own folders), so a link the app planted in
    /// its private home stops
    /// them too, naming the place; without it they go on.
    #[test]
    fn the_sandbox_check_and_the_preview_stop_too() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let appdir = root.join("AppDir");
        fs::create_dir_all(&appdir).unwrap();
        fs::write(appdir.join("AppRun"), "#!/bin/sh\n").unwrap();
        let mut app = AppEntry {
            id: "appimage-probe-1".into(),
            name: "Probe".into(),
            extraction: Some(sam_core::model::ExtractionInfo {
                root: root.clone(),
                appdir,
                entry: "AppRun".into(),
                ..Default::default()
            }),
            reviewed: true,
            ..Default::default()
        };
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.advanced.persistent_home = true;
        app.profile.permissions = perms;
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let cfg = Config::default();
        let own = paths.app_home(&app.id);
        let outside = root.join("outside");
        fs::create_dir_all(&own).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(
            Path::new("/oldroot").join(outside.strip_prefix("/").unwrap()),
            own.join(".local"),
        )
        .unwrap();
        let preview = LaunchOptions {
            preview: true,
            ..Default::default()
        };
        let (at, message) = stopped_at(prepare(&app, &preview, &cfg, &paths, &host).map(drop));
        assert_eq!(at, own.join(".local"));
        assert!(message.contains("is a link"), "{message}");
        let (at, _) = stopped_at(crate::verify::verify(&app, &cfg, &paths, &host).map(drop));
        assert_eq!(at, own.join(".local"));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        // Without the link, the preview is prepared.
        fs::remove_file(own.join(".local")).unwrap();
        fs::create_dir_all(own.join(".local/share")).unwrap();
        drop(prepare(&app, &preview, &cfg, &paths, &host).unwrap());
    }

    /// An unpacked app at `root` with the permissions `perms`, reviewed,
    /// for a start prepared in a test.
    fn app_at(root: &Path, perms: sam_core::permissions::PermissionSet) -> AppEntry {
        let appdir = root.join("AppDir");
        fs::create_dir_all(&appdir).unwrap();
        fs::write(appdir.join("AppRun"), "#!/bin/sh\n").unwrap();
        let mut app = AppEntry {
            id: "appimage-places-1".into(),
            name: "Places".into(),
            extraction: Some(sam_core::model::ExtractionInfo {
                root: root.to_path_buf(),
                appdir,
                entry: "AppRun".into(),
                ..Default::default()
            }),
            reviewed: true,
            ..Default::default()
        };
        app.profile.permissions = perms;
        app
    }

    /// The number of files SAM makes room for before it builds the
    /// sandbox is the number of places the build holds, counted after SAM
    /// prepared the home: on a fresh home with the whole home writable, a
    /// start makes the missing start places, which are locked, and so held,
    /// too; counted before the preparation, they were missing from it. A
    /// preview (`sam-jail command`, the app page) makes none of them, and
    /// counts the places of the command it shows.
    #[test]
    fn the_place_count_is_taken_after_the_home_is_prepared() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.filesystem.home = true;
        perms.filesystem.home_access = sam_core::permissions::Access::Rw;
        let app = app_at(&root, perms);
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let preview = LaunchOptions {
            preview: true,
            ..Default::default()
        };
        let looked = prepare(&app, &preview, &Config::default(), &paths, &host).unwrap();
        assert!(
            !host.home.join(".config").exists(),
            "a preview makes no start place"
        );
        let shown = looked.file_limit.as_ref().unwrap().handles;
        assert_eq!(
            shown,
            sam_sandbox::places_to_check(&looked.context, &looked.plan)
        );
        drop(looked);
        // A start, also where SAM's helper is not built beside the test.
        let start = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let prepared = prepare(&app, &start, &Config::default(), &paths, &host).unwrap();
        assert!(
            host.home.join(".config/autostart").is_dir(),
            "the preparation made the start places"
        );
        let counted = prepared.file_limit.as_ref().unwrap().handles;
        let after = sam_sandbox::places_to_check(&prepared.context, &prepared.plan);
        assert_eq!(counted, after, "counted after the preparation");
        assert!(
            counted > shown,
            "{counted} after the preparation, {shown} before: the places it made are held too"
        );
        assert!(
            counted >= prepared.command.checked_places.len() && counted > 3,
            "{counted}: {:?}",
            prepared.command.checked_places
        );
    }

    /// A start binds each granted folder as its one plan decided it, from
    /// the plan's own handle of it: a folder a second program swaps for
    /// another one of the same name after SAM decided (here right after the
    /// plan holds its places, before the home is prepared) is recorded as
    /// the folder SAM judged, so SAM's helper finds another folder there and
    /// ends the start. Decided again, or its path walked again, when the
    /// command is built, the record took the new folder, and the swap
    /// passed. Once the command is built, the plan holds nothing.
    #[test]
    fn a_folder_swapped_after_the_starts_decision_is_recorded_as_decided() {
        use std::os::unix::fs::MetadataExt;
        // The plan holds its places where SAM's helper checks them.
        if crate::find_helper().is_none() {
            crate::contracts::skip("SAM's helper is not built beside this test")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        // The granted folder beside the test program, never below /tmp.
        let exe = std::env::current_exe().unwrap();
        let near = tempfile::Builder::new()
            .prefix("plan-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let near = fs::canonicalize(near.path()).unwrap();
        assert!(!near.starts_with("/tmp"), "{}", near.display());
        let proj = near.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.filesystem.custom_write = vec![proj.display().to_string()];
        let app = app_at(&root, perms);
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let id = |p: &Path| fs::metadata(p).map(|m| (m.dev(), m.ino())).unwrap();
        let judged = id(&proj);
        let (p, away) = (proj.clone(), near.join("proj.away"));
        AFTER_PLAN.with(|step| {
            *step.borrow_mut() = Some(Box::new(move || {
                fs::rename(&p, &away).unwrap();
                fs::create_dir(&p).unwrap();
            }))
        });
        let prepared = prepare(
            &app,
            &LaunchOptions::default(),
            &Config::default(),
            &paths,
            &host,
        );
        AFTER_PLAN.with(|step| *step.borrow_mut() = None);
        let prepared = prepared.unwrap();
        assert!(near.join("proj.away").is_dir(), "the swap took place");
        assert_ne!(id(&proj), judged);
        let record = prepared
            .command
            .checked_places
            .iter()
            .find(|c| c.at == proj)
            .unwrap();
        assert_eq!(
            record.expect,
            sam_core::place_check::Expect::MountOf {
                dev: judged.0,
                ino: judged.1
            },
            "the record names the folder SAM decided on"
        );
        assert_eq!(prepared.plan.holds(), 0, "given back once built");
    }

    /// The descriptors of this process that lead to `target`.
    fn open_at(target: &Path) -> usize {
        fs::read_dir("/proc/self/fd")
            .map(|d| {
                d.flatten()
                    .filter(|e| fs::read_link(e.path()).is_ok_and(|t| t == target))
                    .count()
            })
            .unwrap_or(0)
    }

    /// A start that waits for the records of the running apps (which has
    /// no time limit: another launcher stopped in its look holds them)
    /// holds none of the places it grants while it waits, so a removable
    /// drive holding one stays free; it holds them right after the wait,
    /// before it prepares the home and builds the command, and records the
    /// folder it decided on.
    #[test]
    fn a_start_holds_no_granted_place_while_it_waits_for_the_running_apps() {
        // The plan holds its places where SAM's helper checks them.
        if crate::find_helper().is_none() {
            crate::contracts::skip("SAM's helper is not built beside this test")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let exe = std::env::current_exe().unwrap();
        let near = tempfile::Builder::new()
            .prefix("plan-wait-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let near = fs::canonicalize(near.path()).unwrap();
        assert!(!near.starts_with("/tmp"), "{}", near.display());
        let proj = near.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        // A writable `~/.config` makes the start take its turn with the
        // records of the running apps.
        perms.filesystem.custom_write = vec![
            host.home.join(".config").display().to_string(),
            proj.display().to_string(),
        ];
        let app = app_at(&root, perms);
        // A running start's look holds the records.
        let records = paths.data_dir.join("home-watch");
        fs::create_dir_all(&records).unwrap();
        let lock_file = records.join(".lock");
        let lock = fs::File::create(&lock_file).unwrap();
        // SAFETY: `lock` is open; flock only takes its descriptor.
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        use std::os::fd::AsRawFd;
        let recorded = std::thread::scope(|s| {
            let start = s.spawn(|| {
                prepare(
                    &app,
                    &LaunchOptions::default(),
                    &Config::default(),
                    &paths,
                    &host,
                )
                .map(|p| {
                    p.command
                        .checked_places
                        .iter()
                        .find(|c| c.at == proj)
                        .map(|c| c.expect)
                })
            });
            // The start waits once it opened the records' lock too.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while open_at(&lock_file) < 2 {
                if std::time::Instant::now() >= deadline || start.is_finished() {
                    // Given back first, so that a start still on its way
                    // to the records ends and the scope's join returns.
                    // SAFETY: `lock` is open; flock only takes its descriptor.
                    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
                    panic!("the start never waited for the records");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            let held_while_waiting = open_at(&proj);
            let waiting = !start.is_finished();
            // SAFETY: `lock` is open; flock only takes its descriptor.
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
            let recorded = start.join().unwrap();
            assert!(waiting, "the start waited for the records");
            assert_eq!(
                held_while_waiting, 0,
                "no granted place held while it waits"
            );
            recorded
        })
        .unwrap();
        assert!(
            matches!(
                recorded,
                Some(sam_core::place_check::Expect::MountOf { .. })
            ),
            "{recorded:?}"
        );
    }

    /// `p` as SAM's records of the home write a path.
    fn hex(p: impl AsRef<Path>) -> String {
        use std::os::unix::ffi::OsStrExt;
        p.as_ref()
            .as_os_str()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// For a start whose look at the start acts: SAM's folders at
    /// `root/sam`, the computer with the home `root/home`, and an app that
    /// may write `~/.local` there (so that its start takes its turn with
    /// the records of the running apps) and each of `writable`.
    fn looked_at_start(root: &Path, writable: &[PathBuf]) -> (Paths, HostInfo, AppEntry) {
        let paths = Paths::rooted(&root.join("sam"));
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.filesystem.custom_write = std::iter::once(host.home.join(".local"))
            .chain(writable.iter().cloned())
            .map(|w| w.display().to_string())
            .collect();
        (paths, host, app_at(root, perms))
    }

    /// Keeps the record `name` of a launch of this boot that watches the
    /// home `home` as `line` says.
    fn launch_record(paths: &Paths, name: &str, home: &Path, line: &str) -> PathBuf {
        let records = paths.data_dir.join("home-watch");
        fs::create_dir_all(&records).unwrap();
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let record = records.join(name);
        fs::write(
            &record,
            format!(
                "sam-home-watch 1\nboot {}\nsince 1\naside {}\nhome {}\n{line}\n",
                boot.trim(),
                hex(home.with_file_name("aside")),
                hex(home)
            ),
        )
        .unwrap();
        record
    }

    /// When SAM's look at the start puts back a watched link after SAM
    /// chose what the start shows, the start stops once as a place that
    /// changed, whatever lies behind the link, before anything of the app
    /// runs, and the next start chooses on the home as it is now. Here a
    /// launch whose launcher is gone recorded `~/.config` as a link to
    /// `real`; another app made it a link to `other`. The start grants
    /// `~/cfg/app` writable, `~/cfg` a link to `.config`, so no grant
    /// names `~/.config`, and it chose the other app's `other/app`.
    #[test]
    fn a_start_stops_once_when_sams_look_puts_back_a_link_after_its_choice() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        for d in ["real/app", "other/app"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        std::os::unix::fs::symlink("other", home.join(".config")).unwrap();
        std::os::unix::fs::symlink(".config", home.join("cfg")).unwrap();
        let (paths, host, mut app) = looked_at_start(&root, &[home.join("cfg/app")]);
        // Granted while `~/.config` led to `real` (decision 7 of
        // 2026-11-23).
        app.folder_places.insert(
            home.join("cfg/app").display().to_string(),
            home.join("real/app").display().to_string(),
        );
        let line = format!("link {} {}", hex(".config"), hex("real"));
        launch_record(&paths, "l1-0-gone", &home, &line);
        // Also where SAM's helper is not built beside the test.
        let start = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let e = prepare(&app, &start, &Config::default(), &paths, &host)
            .map(drop)
            .unwrap_err();
        assert_eq!(
            fs::read_link(home.join(".config")).unwrap(),
            Path::new("real"),
            "SAM's look put the link back"
        );
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, home.join(".config"));
        assert!(stop.message.contains("Try again"), "{}", stop.message);
        // Once: the next start chooses the person's folder.
        let next = prepare(&app, &start, &Config::default(), &paths, &host).unwrap();
        let args = &next.command.args;
        let real = home.join("real/app").display().to_string();
        let other = home.join("other").display().to_string();
        assert!(args.contains(&real), "{args:?}");
        assert!(!args.iter().any(|a| a.starts_with(&other)), "{args:?}");
    }

    /// When SAM's look at the start only puts back a watched link an app
    /// removed, moving nothing aside, the start stops once as a place that
    /// changed, before anything of the app runs, and the next start goes
    /// on: SAM chose what the start shows while that link was missing.
    #[test]
    fn a_start_stops_once_when_sams_look_only_puts_back_a_removed_link() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        fs::create_dir_all(home.join("real")).unwrap();
        let (paths, host, app) = looked_at_start(&root, &[]);
        let line = format!("link {} {}", hex(".config"), hex("real"));
        launch_record(&paths, "l1-0-gone", &home, &line);
        let start = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let e = prepare(&app, &start, &Config::default(), &paths, &host)
            .map(drop)
            .unwrap_err();
        assert_eq!(
            fs::read_link(home.join(".config")).unwrap(),
            Path::new("real"),
            "SAM's look put the link back"
        );
        assert!(!root.join("aside").exists(), "nothing was moved aside");
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, home.join(".config"));
        assert!(stop.message.contains("Try again"), "{}", stop.message);
        assert!(stop.moved_aside.is_empty(), "{:?}", stop.moved_aside);
        // Once: the next start goes on.
        drop(prepare(&app, &start, &Config::default(), &paths, &host).unwrap());
    }

    /// When SAM's look at the start only moves aside a file an app planted
    /// where a running launch watches an empty place, with no link put
    /// back, the start stops once too, naming what it moved aside, and the
    /// next start goes on. A planted file can be what SAM chose by: SAM
    /// reads where the user folders are from `~/.config/user-dirs.dirs`
    /// before it chooses, and a planted folder can hold links it followed.
    #[test]
    fn a_start_stops_once_when_sams_look_moves_a_planted_file_aside() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        let (paths, host, app) = looked_at_start(&root, &[]);
        let line = format!("absent {}", hex(".bash_profile"));
        let running = launch_record(&paths, "l1-0-running", &home, &line);
        // Its launcher runs: it holds its record.
        let held = fs::File::open(&running).unwrap();
        // SAFETY: `held` is open; flock only takes its descriptor.
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
        fs::write(home.join(".bash_profile"), "planted").unwrap();
        let start = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let e = prepare(&app, &start, &Config::default(), &paths, &host)
            .map(drop)
            .unwrap_err();
        assert!(
            !home.join(".bash_profile").exists(),
            "SAM's look moved it aside"
        );
        let stop = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not a place that changed: {e:#}"));
        assert_eq!(stop.place, home.join(".bash_profile"));
        assert!(stop.message.contains("Try again"), "{}", stop.message);
        assert_eq!(stop.moved_aside.len(), 1, "{:?}", stop.moved_aside);
        assert!(
            stop.moved_aside[0].contains(".bash_profile"),
            "{:?}",
            stop.moved_aside
        );
        // Once: the next start goes on.
        drop(prepare(&app, &start, &Config::default(), &paths, &host).unwrap());
        assert!(running.exists(), "the running launch keeps its record");
        drop(held);
    }

    /// An app like [`app_at`] whose AppImage file is `img`, unpacked by SAM
    /// from exactly that file, with the extra writable folders `writable`.
    fn app_from(root: &Path, img: &Path, writable: &[&Path]) -> AppEntry {
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.filesystem.custom_write = writable.iter().map(|w| w.display().to_string()).collect();
        let mut app = app_at(root, perms);
        app.source_path = img.to_path_buf();
        app.extraction.as_mut().unwrap().source = fingerprint::compute(img).unwrap();
        app
    }

    /// A preview of the start of `app`, with a home in `root`.
    fn preview_in(root: &Path, app: &AppEntry) -> Prepared {
        let paths = Paths::rooted(&root.join("sam"));
        let mut host = sam_core::sandbox::sample_context().host.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let preview = LaunchOptions {
            preview: true,
            ..Default::default()
        };
        prepare(app, &preview, &Config::default(), &paths, &host).unwrap()
    }

    /// What the start shows at `$APPIMAGE`: the record SAM's helper checks
    /// there, and the variable; `None` where it shows nothing, then with
    /// the start's word that the file is not the AppImage SAM unpacked.
    fn shown_at_appimage(p: &Prepared) -> Option<sam_core::place_check::Expect> {
        let inside = p.context.appimage.as_ref().map(|a| a.inside.clone());
        let env = p.context.app_env.iter().find(|(k, _)| k == "APPIMAGE");
        let record = inside.as_ref().and_then(|at| {
            p.command
                .checked_places
                .iter()
                .find(|c| &c.at == at)
                .map(|c| c.expect)
        });
        match (inside, env, record) {
            (Some(at), Some((_, v)), Some(expect)) if Path::new(v) == at => Some(expect),
            (None, None, None) => {
                assert!(
                    !p.command
                        .args
                        .iter()
                        .any(|a| a.starts_with("/run/sam/") && a.ends_with(".AppImage")),
                    "{:?}",
                    p.command.args
                );
                assert!(
                    p.warnings
                        .iter()
                        .any(|w| w.message.contains("not the AppImage SAM unpacked")),
                    "{:?}",
                    p.warnings
                );
                None
            }
            other => panic!("shown halfway: {other:?}"),
        }
    }

    /// The very file at `p` as SAM's helper expects it.
    fn expect_of(p: &Path) -> sam_core::place_check::Expect {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(p).unwrap();
        sam_core::place_check::Expect::MountOf {
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    /// SAM shows the app its AppImage file at `$APPIMAGE` only when the
    /// file at the AppImage's place is the AppImage SAM unpacked, judged
    /// through the very handle it binds and records: the file itself, and a
    /// copy with the same content at another inode (by its checksum), are
    /// shown; another file there, or a link there to a stand-in key, also
    /// in a folder the app can write, is not shown, `$APPIMAGE` is not set,
    /// and the start says so.
    #[test]
    fn only_the_appimage_sam_unpacked_is_shown_at_appimage() {
        let (_tmp, root) = scratch_beside_tests();
        let apps = root.join("apps");
        fs::create_dir_all(&apps).unwrap();
        let img = apps.join("Tool.AppImage");
        fs::write(&img, "the AppImage SAM unpacked").unwrap();
        let app = app_from(&root, &img, &[]);
        assert_eq!(
            shown_at_appimage(&preview_in(&root, &app)),
            Some(expect_of(&img))
        );

        // A copy with the same content at another inode: shown.
        fs::copy(&img, apps.join("copy")).unwrap();
        fs::rename(apps.join("copy"), &img).unwrap();
        assert_eq!(
            shown_at_appimage(&preview_in(&root, &app)),
            Some(expect_of(&img))
        );

        // Another file at the place: not shown.
        fs::write(apps.join("other"), "another program's file").unwrap();
        fs::rename(apps.join("other"), &img).unwrap();
        assert_eq!(shown_at_appimage(&preview_in(&root, &app)), None);

        // A link there to a stand-in key, in a folder the app cannot write
        // and in one it can.
        let key = root.join("home/.ssh/id_test");
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        fs::write(&key, "SECRET-KEY").unwrap();
        fs::remove_file(&img).unwrap();
        std::os::unix::fs::symlink(&key, &img).unwrap();
        assert_eq!(shown_at_appimage(&preview_in(&root, &app)), None);
        let mut writable = app.clone();
        writable.profile.permissions.filesystem.custom_write = vec![apps.display().to_string()];
        assert_eq!(shown_at_appimage(&preview_in(&root, &writable)), None);
    }

    /// A scratch folder beside the test program, never below `/tmp`, where
    /// SAM refuses extra folders; also for the start-line tests.
    pub(super) fn scratch_beside_tests() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("appimage-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        assert!(!root.starts_with("/tmp"), "{}", root.display());
        (tmp, root)
    }

    /// A link the person keeps on the way to the AppImage (its folder moved
    /// to another disk, a link left in its place) leads to the AppImage SAM
    /// unpacked, so `$APPIMAGE` shows it, also where the app can change the
    /// folder that holds the link.
    #[test]
    fn the_persons_own_link_to_the_appimage_keeps_appimage() {
        let (_tmp, root) = scratch_beside_tests();
        let (shelf, disk) = (root.join("shelf"), root.join("disk"));
        fs::create_dir_all(&shelf).unwrap();
        fs::create_dir_all(&disk).unwrap();
        let real = disk.join("Tool.AppImage");
        fs::write(&real, "the AppImage SAM unpacked").unwrap();
        std::os::unix::fs::symlink(&disk, shelf.join("apps")).unwrap();
        let img = shelf.join("apps/Tool.AppImage");
        for writable in [vec![], vec![shelf.as_path()]] {
            let app = app_from(&root, &img, &writable);
            let p = preview_in(&root, &app);
            assert_eq!(
                shown_at_appimage(&p),
                Some(expect_of(&real)),
                "{writable:?}"
            );
            assert_eq!(p.context.appimage.as_ref().unwrap().file, real);
        }
    }

    /// A named pipe at the AppImage's place (a link there to one) is never
    /// opened for reading and never makes a start wait: SAM opens nothing
    /// there for reading unless it is a regular file. A writer the test
    /// starts first waits in its open of the pipe until any reader opens it,
    /// also one that does not wait itself; it still waits after the start,
    /// which went on at once, showed nothing at `$APPIMAGE` and said that
    /// the file is not the AppImage SAM unpacked.
    #[test]
    fn a_named_pipe_at_the_appimage_never_makes_a_start_wait() {
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::{Duration, Instant};
        let (_tmp, root) = scratch_beside_tests();
        let apps = root.join("apps");
        fs::create_dir_all(&apps).unwrap();
        let img = apps.join("Tool.AppImage");
        fs::write(&img, "the AppImage SAM unpacked").unwrap();
        let app = app_from(&root, &img, &[]);
        let pipe = root.join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.is_ok_and(|s| s.success()), "mkfifo");
        fs::remove_file(&img).unwrap();
        std::os::unix::fs::symlink(&pipe, &img).unwrap();

        // The writer, waiting in its open until a reader opens the pipe.
        let (place_tx, place_rx) = std::sync::mpsc::channel();
        let (opened_tx, opened_rx) = std::sync::mpsc::channel();
        let p = pipe.clone();
        std::thread::spawn(move || {
            let _ = place_tx.send(fs::read_link("/proc/thread-self").ok());
            let _ = opened_tx.send(fs::OpenOptions::new().write(true).open(&p).is_ok());
        });
        let thread = place_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .expect("this thread's place in /proc");
        let syscall = Path::new("/proc").join(thread).join("syscall");
        let waits_in_open = || {
            fs::read_to_string(&syscall).is_ok_and(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<libc::c_long>().ok())
                    == Some(libc::SYS_openat)
            })
        };
        let until = Instant::now() + Duration::from_secs(5);
        while !waits_in_open() {
            assert!(
                Instant::now() < until,
                "the writer never waited in its open"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let at = root.clone();
        std::thread::spawn(move || {
            let shown = shown_at_appimage(&preview_in(&at, &app));
            let _ = tx.send(shown);
        });
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(shown) => assert_eq!(shown, None),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Let a waiting start go before failing.
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&pipe);
                panic!("the start waited on the named pipe at the AppImage's place");
            }
            Err(e) => panic!("the start failed: {e}"),
        }

        // Nothing opened the pipe for reading: the writer still waits.
        assert!(
            opened_rx.try_recv().is_err() && waits_in_open(),
            "the start opened the named pipe at the AppImage's place for reading"
        );
        // Let the writer go.
        let _reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe)
            .unwrap();
        assert_eq!(opened_rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    /// An AppImage file SAM cannot open (here: no right to read it) is not
    /// shown either, and the start gives that reason, not that the file is
    /// another one.
    #[test]
    fn an_appimage_sam_cannot_open_is_not_shown_and_says_why() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, root) = scratch_beside_tests();
        let apps = root.join("apps");
        fs::create_dir_all(&apps).unwrap();
        let img = apps.join("Tool.AppImage");
        fs::write(&img, "the AppImage SAM unpacked").unwrap();
        let app = app_from(&root, &img, &[]);
        fs::set_permissions(&img, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&img).is_ok() {
            crate::contracts::not_here("this test runs with rights that read every file");
            return;
        }
        let p = preview_in(&root, &app);
        assert!(p.context.appimage.is_none());
        assert!(!p.context.app_env.iter().any(|(k, _)| k == "APPIMAGE"));
        let why = p
            .warnings
            .iter()
            .find(|w| w.code == "source-unreadable")
            .unwrap_or_else(|| panic!("{:?}", p.warnings));
        assert!(
            why.message.contains("could not open")
                && why.message.contains("Tool.AppImage")
                && !why.message.contains("not the AppImage SAM unpacked"),
            "{}",
            why.message
        );
        assert!(
            !p.warnings
                .iter()
                .any(|w| w.message.contains("not the AppImage SAM unpacked")),
            "{:?}",
            p.warnings
        );
    }

    /// Room service takes what SAM judged at each place it checks for the
    /// app from the start's own command: a second program that swaps a
    /// source after SAM built the command (here the extra read-only folder
    /// `ref` for the folder `decoy`, renamed into its place) makes Room
    /// service build no room in that start, and the start says why. The
    /// same start without the swap has Room service serving.
    #[test]
    fn room_service_compares_its_sources_with_the_starts_own_record() {
        let probed = HostInfo::probe();
        let Some(bwrap) = probed.tools.bwrap.clone() else {
            crate::contracts::skip("bubblewrap is not installed").unwrap_or_else(|e| panic!("{e}"));
            return;
        };
        if crate::find_helper().is_none() {
            crate::contracts::skip("SAM's helper is not built beside this test")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        if !crate::room_service::bwrap_builds_rooms(&bwrap.path) {
            crate::contracts::not_here("this Bubblewrap builds no room");
            return;
        }
        // Room service's socket lives below the start's runtime folder,
        // whose path must stay short; the folders the app is granted lie
        // beside the test program, never below /tmp.
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let exe = std::env::current_exe().unwrap();
        let near = tempfile::Builder::new()
            .prefix("rooms-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let near = fs::canonicalize(near.path()).unwrap();
        assert!(!near.starts_with("/tmp"), "{}", near.display());
        let (reference, decoy) = (near.join("ref"), near.join("decoy"));
        fs::create_dir_all(&reference).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = true;
        perms.filesystem.custom_read = vec![reference.display().to_string()];
        let app = app_at(&root, perms);
        let mut host = probed.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        fs::create_dir_all(&host.home).unwrap();
        let refusal = |p: &Prepared| {
            p.warnings
                .iter()
                .find(|w| w.code == "room-service-failed")
                .map(|w| w.message.clone())
        };
        let prepared = prepare(
            &app,
            &LaunchOptions::default(),
            &Config::default(),
            &paths,
            &host,
        )
        .unwrap();
        assert!(prepared.rooms.is_some(), "Room service serves this start");
        assert_eq!(refusal(&prepared), None, "control");
        drop(prepared);

        let (r, d) = (reference.clone(), decoy.clone());
        let away = near.join("ref.away");
        AFTER_BUILD.with(|step| {
            *step.borrow_mut() = Some(Box::new(move || {
                fs::rename(&r, &away).unwrap();
                fs::rename(&d, &r).unwrap();
            }))
        });
        let prepared = prepare(
            &app,
            &LaunchOptions::default(),
            &Config::default(),
            &paths,
            &host,
        );
        AFTER_BUILD.with(|step| *step.borrow_mut() = None);
        let prepared = prepared.unwrap();
        assert!(!decoy.exists(), "the swap took place");
        let why = refusal(&prepared).unwrap_or_default();
        assert!(
            why.contains(&reference.display().to_string())
                && why.contains("no room is built this start"),
            "{why:?} {:?}",
            prepared.warnings
        );
    }

    /// The app's running copy keeps a link at the folder holding a cover in
    /// the home SAM keeps for it (`~/dotfiles` there, where a credential
    /// file of the computer's home kept as a link into it is hidden) while
    /// SAM builds the start, and puts a real folder in its place right
    /// after, before SAM's look at the places Bubblewrap makes in that
    /// home. The start ends at the build, naming that link in the home SAM
    /// keeps for the app as the app's own, with the words of that look, and
    /// the try is kept as such a stop: nothing of the app runs, and nothing
    /// is made through the link.
    #[test]
    fn a_link_the_app_keeps_at_a_covers_folder_in_its_own_home_ends_the_start() {
        let probed = HostInfo::probe();
        if probed.tools.bwrap.is_none() {
            crate::contracts::skip("bubblewrap is not installed").unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let paths = Paths::rooted(&root.join("sam"));
        let mut host = probed.without_desktop();
        host.home = root.join("home");
        host.xdg_dirs.clear();
        let home = host.home.clone();
        fs::create_dir_all(home.join(".config/git")).unwrap();
        fs::create_dir_all(home.join("dotfiles")).unwrap();
        fs::write(home.join("dotfiles/git-credentials"), "SECRET\n").unwrap();
        std::os::unix::fs::symlink(
            "../../dotfiles/git-credentials",
            home.join(".config/git/credentials"),
        )
        .unwrap();
        let mut perms = sam_core::permissions::PermissionSet::strict_gui();
        perms.audio.enabled = false;
        perms.advanced.room_service = false;
        perms.advanced.persistent_home = true;
        perms.filesystem.custom_read = vec![home.join(".config/git").display().to_string()];
        let app = app_at(&root, perms);
        let own = paths.app_home(&app.id);
        fs::create_dir_all(own.join("elsewhere")).unwrap();
        let link = own.join("dotfiles");
        std::os::unix::fs::symlink("elsewhere", &link).unwrap();
        let l = link.clone();
        AFTER_BUILD.with(|step| {
            *step.borrow_mut() = Some(Box::new(move || {
                fs::remove_file(&l).unwrap();
                fs::create_dir(&l).unwrap();
            }))
        });
        let r = prepare(
            &app,
            &LaunchOptions::default(),
            &Config::default(),
            &paths,
            &host,
        );
        AFTER_BUILD.with(|step| *step.borrow_mut() = None);
        let Err(e) = r else {
            panic!("the start goes on past the app's own link at a cover's folder");
        };
        let c = sam_core::error::changed_place_of(&e)
            .unwrap_or_else(|| panic!("not kept as a stopped try: {e:#}"));
        assert_eq!(c.own_link.as_deref(), Some(link.as_path()));
        assert_eq!(c.place, link);
        assert_eq!(
            c.message,
            sam_core::sandbox::link_in_own_home(app.display_name(), &link)
        );
        assert!(
            fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()),
            "SAM stopped while it built the start, before the link was gone"
        );
        assert_eq!(fs::read_dir(own.join("elsewhere")).unwrap().count(), 0);
        assert_kept_as_a_stopped_try(e, &link);
    }

    /// Only an ordinary start decides the repair steps on trial: not a
    /// traced or checking run, and not a start that failed for a bus name
    /// SAM just allowed.
    #[test]
    fn only_an_ordinary_start_judges_repair_steps() {
        let opts = LaunchOptions::default();
        let rec = LaunchRecord::default();
        assert!(judges_trials(&opts, &rec));
        let traced = LaunchOptions {
            tracer: Some(vec!["strace".into()]),
            ..Default::default()
        };
        assert!(!judges_trials(&traced, &rec));
        let checking = LaunchOptions {
            probe: Some(Default::default()),
            ..Default::default()
        };
        assert!(!judges_trials(&checking, &rec));
        let named = LaunchRecord {
            learned_names: vec!["org.example.App".into()],
            ..Default::default()
        };
        assert!(!judges_trials(&opts, &named));
    }

    use super::*;

    /// A running-check (`lock_held`, as the window or `sam-jail list` run
    /// it) that meets a start at that moment never ends the start: while
    /// two threads keep checking, every one of many starts gets its lock.
    #[test]
    fn a_running_check_at_the_start_never_ends_the_launch() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("running.lock");
        fs::File::create(&lock).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let counts: Vec<_> = (0..2).map(|_| Arc::new(AtomicU64::new(0))).collect();
        let checkers: Vec<_> = counts
            .iter()
            .map(|count| {
                let (lock, stop, count) = (lock.clone(), stop.clone(), count.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        lock_held(&lock);
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        let total = || {
            counts
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .sum::<u64>()
        };
        // The starts begin only once both checkers are checking.
        let ready = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while counts.iter().any(|c| c.load(Ordering::Relaxed) == 0) {
            assert!(
                std::time::Instant::now() < ready,
                "the running-checks never ran"
            );
            std::thread::yield_now();
        }
        let before = total();
        let mut failed = Vec::new();
        // At least 500 starts over at least 300 ms: many time slices, so
        // the checks run between the starts even on a single busy core.
        let (mut starts, end) = (
            0,
            std::time::Instant::now() + std::time::Duration::from_millis(300),
        );
        while starts < 500 || std::time::Instant::now() < end {
            match hold_lock(&lock) {
                Ok(f) => drop(f),
                Err(e) => failed.push(e.to_string()),
            }
            starts += 1;
        }
        let during = total() - before;
        stop.store(true, Ordering::Relaxed);
        for t in checkers {
            t.join().unwrap();
        }
        assert!(during > 0, "no running-check ran while the starts ran");
        assert!(
            failed.is_empty(),
            "{} of {starts} starts failed: {}",
            failed.len(),
            failed[0]
        );
    }

    /// A lock that stays taken longer than the wait still stops the start,
    /// with a message that names the lock, and in bounded time.
    #[test]
    fn a_lock_held_too_long_stops_the_launch_in_bounded_time() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("running.lock");
        let held = fs::File::create(&lock).unwrap();
        // SAFETY: `held` is an open file; flock only takes its descriptor.
        let taken = unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        assert_eq!(taken, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let path = lock.clone();
        let started = std::time::Instant::now();
        std::thread::spawn(move || {
            let _ = tx.send(hold_lock(&path).map(drop).map_err(|e| e.to_string()));
        });
        let result = rx
            .recv_timeout(LOCK_WAIT + std::time::Duration::from_secs(10))
            .expect("the start waited for the lock without a limit");
        let waited = started.elapsed();
        let err = result.expect_err("the start took a lock another process held");
        assert!(
            err.contains(&lock.display().to_string()) && err.contains("still taken after waiting"),
            "unclear message: {err}"
        );
        assert!(
            waited >= LOCK_WAIT,
            "gave up after {waited:?}, before the wait was over"
        );
        drop(held);
    }

    /// With its input redirected an app has no terminal relay; its output
    /// shown in a terminal still loses clipboard codes and title reports,
    /// even split over two pieces. Output not shown in a terminal passes
    /// unchanged, without a line end added.
    #[test]
    fn output_shown_in_a_terminal_is_filtered_without_the_relay() {
        let mut f = crate::pty::OutputFilter::for_pipe();
        assert_eq!(
            for_terminal(Some(&mut f), b"a\x1b]52;c;aGk=\x07b\n"),
            b"ab\n"
        );
        assert_eq!(for_terminal(Some(&mut f), b"x\x1b[21t"), b"x");
        let mut f = crate::pty::OutputFilter::for_pipe();
        let first = for_terminal(Some(&mut f), b"a\x1b]52;c;");
        let second = for_terminal(Some(&mut f), b"aGk=\x07b");
        assert_eq!(
            [first, second].concat(),
            b"ab",
            "a code split over two pieces"
        );
        assert_eq!(
            for_terminal(None, b"a\x1b]52;c;x\x07b"),
            b"a\x1b]52;c;x\x07b"
        );
    }

    /// Landlock is wanted only where the app's switch wants it and the
    /// kernel has it; the app's strict filter switch works by itself,
    /// without a global setting (audit D-M13).
    #[test]
    fn the_wanted_layers_follow_the_apps_switches() {
        let mut host = sam_core::sandbox::sample_context().host;
        let mut cfg = Config::default();
        let mut p = sam_core::permissions::PermissionSet::strict_gui();
        host.landlock_abi = Some(3);
        p.advanced.landlock = Some(true);
        assert!(wanted_layers(&p, &cfg, &host).0, "switch on, kernel has it");
        p.advanced.landlock = Some(false);
        assert!(
            !wanted_layers(&p, &cfg, &host).0,
            "switched off for this app"
        );
        p.advanced.landlock = Some(true);
        host.landlock_abi = None;
        assert!(
            !wanted_layers(&p, &cfg, &host).0,
            "the kernel has no Landlock"
        );
        cfg.security.baseline_seccomp = false;
        p.advanced.seccomp_strict = false;
        assert!(!wanted_layers(&p, &cfg, &host).1, "no filter wanted");
        p.advanced.seccomp_strict = true;
        assert!(wanted_layers(&p, &cfg, &host).1, "the strict switch alone");
        p.advanced.seccomp_strict = false;
        cfg.security.baseline_seccomp = true;
        p.advanced.seccomp_baseline = true;
        assert!(wanted_layers(&p, &cfg, &host).1, "the baseline in both");
        p.advanced.seccomp_baseline = false;
        assert!(
            !wanted_layers(&p, &cfg, &host).1,
            "the baseline off for this app"
        );
    }

    /// An app whose detection report names `arch` for its start program,
    /// a script when `script` is set.
    fn analyzed(arch: &str, script: bool) -> AppEntry {
        AppEntry {
            detection: Some(sam_core::DependencyReport {
                arch: arch.into(),
                entry_is_script: script,
                entry_binary: Some("usr/bin/game".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// A 32-bit start program gets the filter's 32-bit part (review K-3);
    /// a script among 32-bit files, or an app nobody analyzed, does not.
    #[test]
    fn a_32_bit_start_program_gets_the_filters_32_bit_part() {
        assert!(seccomp_spec(&analyzed("i686", false)).i386);
        assert!(!seccomp_spec(&analyzed("i686", true)).i386, "a script");
        assert!(
            !seccomp_spec(&analyzed("x86_64", false)).i386,
            "a 64-bit program"
        );
        assert!(!seccomp_spec(&AppEntry::default()).i386, "not analyzed");
    }

    /// The app page's and the check's socket note appears
    /// exactly where a start loads the filter with its 32-bit part, whose
    /// socket limit has the socketcall gap: a 32-bit start program with the
    /// filter wanted, by the baseline or by the strict switch alone. Never
    /// for a script, a 64-bit program, an app nobody analyzed, or with the
    /// filter off for the app or for every app; never on a processor
    /// without the 32-bit part.
    #[test]
    fn the_socket_note_follows_the_filters_32_bit_part() {
        let host = sam_core::sandbox::sample_context().host;
        let x86 = cfg!(target_arch = "x86_64");
        let mut cfg = Config::default();
        let mut on = sam_core::permissions::PermissionSet::strict_gui();
        on.advanced.seccomp_baseline = true;
        on.advanced.seccomp_strict = false;
        cfg.security.baseline_seccomp = true;
        let game = analyzed("i686", false);
        assert_eq!(
            socket_limit_incomplete(&game, &on, &cfg, &host),
            x86,
            "a 32-bit start program with the baseline filter"
        );
        let mut strict_only = on.clone();
        strict_only.advanced.seccomp_baseline = false;
        strict_only.advanced.seccomp_strict = true;
        let mut no_baseline = cfg.clone();
        no_baseline.security.baseline_seccomp = false;
        assert_eq!(
            socket_limit_incomplete(&game, &strict_only, &no_baseline, &host),
            x86,
            "the strict switch alone loads the filter"
        );
        assert!(
            !socket_limit_incomplete(&analyzed("i686", true), &on, &cfg, &host),
            "a script among 32-bit files"
        );
        assert!(
            !socket_limit_incomplete(&analyzed("x86_64", false), &on, &cfg, &host),
            "a 64-bit program"
        );
        assert!(
            !socket_limit_incomplete(&AppEntry::default(), &on, &cfg, &host),
            "an app nobody analyzed"
        );
        let mut off = on.clone();
        off.advanced.seccomp_baseline = false;
        assert!(
            !socket_limit_incomplete(&game, &off, &cfg, &host),
            "the filter off for this app"
        );
        assert!(
            !socket_limit_incomplete(&game, &on, &no_baseline, &host),
            "the filter off for every app"
        );
        assert_eq!(
            kernel::SeccompSpec {
                i386: true,
                ..Default::default()
            }
            .filters_32_bit_calls(),
            x86
        );
        for strict in [false, true] {
            for allow_userns in [false, true] {
                for bluetooth in [false, true] {
                    let spec = kernel::SeccompSpec {
                        strict,
                        allow_userns,
                        bluetooth,
                        i386: true,
                        unpacking: false,
                    };
                    assert_eq!(
                        spec.socketcall_unlimited(),
                        x86,
                        "no row limits 32-bit socketcall: strict {strict}, nested {allow_userns}, bluetooth {bluetooth}"
                    );
                }
            }
        }
    }

    /// Without Bubblewrap, starting an app stops while it is being prepared,
    /// before any process is started, and the error says what to install.
    #[test]
    fn a_start_without_bubblewrap_stops_before_anything_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let appdir = tmp.path().join("AppDir");
        std::fs::create_dir_all(&appdir).unwrap();
        std::fs::write(appdir.join("AppRun"), "#!/bin/sh\n").unwrap();
        let app = AppEntry {
            id: "appimage-x-1".into(),
            extraction: Some(sam_core::model::ExtractionInfo {
                root: tmp.path().into(),
                appdir,
                entry: "AppRun".into(),
                ..Default::default()
            }),
            // Confirmed settings: only the missing Bubblewrap stops it.
            reviewed: true,
            ..Default::default()
        };
        let mut host = sam_core::sandbox::sample_context().host;
        host.tools.bwrap = None;
        let paths = Paths::rooted(tmp.path());
        let err = prepare(
            &app,
            &LaunchOptions::default(),
            &Config::default(),
            &paths,
            &host,
        )
        .err()
        .expect("refused")
        .to_string();
        assert!(err.contains("bubblewrap"), "{err}");
        assert!(
            !paths.runtime_dir(&app.id).exists(),
            "nothing was set up for a start"
        );
    }

    /// With "your files", every user folder counts as granted; the start
    /// line names only one the start mounts: a user folder outside the
    /// home that is there, never one that does not exist. Built beside the
    /// test program: in a temporary folder of the system (`/var/tmp`,
    /// `/run/user/…`), SAM would refuse the folder that is there too.
    #[test]
    fn a_terminal_apps_start_line_names_no_user_folder_that_is_not_there() {
        let (_tmp, root) = scratch_beside_tests();
        let home = root.join("home");
        for d in ["home", "data/Docs"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.host.home = home.clone();
        ctx.owd = home.clone();
        ctx.host.xdg_dirs = [("documents", "data/Docs"), ("music", "data/Missing")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), root.join(v)))
            .collect();
        ctx.permissions = sam_core::permissions::PermissionSet::strict_gui();
        ctx.permissions.filesystem.files = sam_core::permissions::Access::Rw;
        let app = AppEntry {
            name: "Tool".into(),
            ..Default::default()
        };
        let line = terminal_banner(&app, &ctx);
        assert!(line.contains("data/Docs"), "{line}");
        assert!(!line.contains("data/Missing"), "{line}");
    }

    /// A terminal app's start line names the extra folders the sandbox
    /// shows, never one inside SAM's own folders, which the sandbox leaves
    /// out wherever SAM keeps them (SAM's data in `~/Games/sam`): read-only
    /// or writable, it was listed as seen (independent review of
    /// decision 9). With the whole home, a user folder outside the home,
    /// which the sandbox shows on its own, is named too, and one inside it
    /// only where the home does not show it at its own access.
    #[test]
    fn a_terminal_apps_start_line_names_only_the_folders_it_sees() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap().join("home");
        let at = |rel: &str| home.join(rel).to_string_lossy().into_owned();
        for d in ["Games/sam/saves", "Games/sam/shared", "work", "notes"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.host.home = home.clone();
        ctx.owd = home.clone();
        ctx.sam_dirs = vec![home.join("Games/sam")];
        ctx.permissions.filesystem.custom_write = vec![at("Games/sam/saves"), at("work")];
        ctx.permissions.filesystem.custom_read = vec![at("Games/sam/shared"), at("notes")];
        let app = AppEntry {
            name: "Tool".into(),
            ..Default::default()
        };
        let line = terminal_banner(&app, &ctx);
        assert!(line.contains(&at("work")), "{line}");
        assert!(line.contains(&at("notes")), "{line}");
        assert!(!line.contains(&at("Games/sam")), "{line}");
        // A user folder set inside SAM's folders, which the sandbox
        // refuses, is not named either; one elsewhere is (independent
        // re-review of decision 9).
        for d in ["Games/sam/docs", "Pictures"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        ctx.host.xdg_dirs = [("documents", "Games/sam/docs"), ("pictures", "Pictures")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), home.join(v)))
            .collect();
        ctx.permissions.filesystem.home = false;
        ctx.permissions.filesystem.documents = sam_core::permissions::Access::Ro;
        ctx.permissions.filesystem.pictures = sam_core::permissions::Access::Ro;
        let line = terminal_banner(&app, &ctx);
        assert!(line.contains(&at("Pictures")), "{line}");
        assert!(!line.contains(&at("Games/sam")), "{line}");
        // A file named on the command line is listed as seen while files
        // opened with the app are shared; with "No access" it is not seen,
        // and the line says that SAM did not share it.
        std::fs::write(home.join("plan.txt"), "x").unwrap();
        ctx.args = vec!["plan.txt".into()];
        ctx.permissions.filesystem.opened_files = sam_core::permissions::Access::Ro;
        let line = terminal_banner(&app, &ctx);
        assert!(line.contains(&at("plan.txt")), "{line}");
        assert!(!line.contains("did not share"), "{line}");
        ctx.permissions.filesystem.opened_files = sam_core::permissions::Access::None;
        let line = terminal_banner(&app, &ctx);
        let sees = line.split(" (files it saves").next().unwrap_or_default();
        assert!(!sees.contains(&at("plan.txt")), "{line}");
        assert!(
            line.contains(&format!("SAM did not share {} with it", at("plan.txt"))),
            "{line}"
        );
        // The checks below name no file on the command line.
        ctx.args = Vec::new();
        // With the whole home, a user folder outside it is shown on its own
        // and named; one inside it is part of the home where the home shows
        // it at its own access, and named with its access where not
        // (Pictures read-only in the writable home).
        let outside = home.parent().unwrap().join("data/Documents");
        std::fs::create_dir_all(&outside).unwrap();
        ctx.host
            .xdg_dirs
            .insert("documents".into(), outside.clone());
        ctx.permissions.filesystem.home = true;
        let line = terminal_banner(&app, &ctx);
        assert!(
            line.contains(&outside.to_string_lossy().into_owned()),
            "{line}"
        );
        assert!(
            line.contains(&format!("{} (read-only)", at("Pictures"))),
            "{line}"
        );
        ctx.permissions.filesystem.pictures = sam_core::permissions::Access::Rw;
        let line = terminal_banner(&app, &ctx);
        assert!(!line.contains(&at("Pictures")), "{line}");
    }

    /// Bubblewrap setup errors are told apart from errors of the app itself.
    #[test]
    fn sandbox_setup_errors_are_told_apart_from_app_errors() {
        assert!(classify_failure(Some(1), "bwrap: Can't mount proc").0);
        assert!(classify_failure(Some(127), "").0);
        let (_, summary, _) = classify_failure(
            Some(127),
            "./app: error while loading shared libraries: libkeybinder-3.0.so.0: cannot open shared object file: No such file or directory",
        );
        assert!(
            summary.contains("libkeybinder-3.0.so.0") && !summary.contains("entry point"),
            "a missing library is named first: {summary}"
        );
        assert!(!classify_failure(Some(1), "app error").0);
        assert!(!classify_failure(None, "").0);
    }

    fn exited(code: i32) -> std::process::ExitStatus {
        std::process::ExitStatus::from_raw(code << 8)
    }

    /// A start is judged by whether Bubblewrap announced the app, not by what the app printed.
    #[test]
    fn a_start_is_judged_by_whether_the_app_started() {
        let started = Some(r#"{"child-pid": 7}"#);
        let never_started = Some(r#"{"exit-code": 1}"#);

        let o = judge_outcome(exited(0), "", started, false, None);
        assert!(o.success && !o.sandbox_failure && o.summary == "exited normally");

        // bwrap never announced the app: a setup failure, whatever stderr says.
        let o = judge_outcome(exited(1), "", never_started, false, None);
        assert!(!o.success && o.sandbox_failure && o.setup_failed);
        // Even a stop request does not turn that into "closed by SAM".
        assert!(judge_outcome(exited(1), "", never_started, true, None).setup_failed);

        // "bwrap:" lines from inside a sandbox that was built (nested bwrap).
        let o = judge_outcome(
            exited(1),
            "bwrap: Creating new namespace failed",
            started,
            false,
            None,
        );
        assert!(!o.sandbox_failure && o.summary == "exited with code 1");
        // Without the status channel, such lines count as a setup failure.
        assert!(
            judge_outcome(exited(1), "bwrap: Can't mount proc", None, false, None).sandbox_failure
        );

        let o = judge_outcome(
            std::process::ExitStatus::from_raw(15),
            "",
            started,
            true,
            None,
        );
        assert!(o.success && o.summary == "closed by SAM");

        let o = judge_outcome(
            std::process::ExitStatus::from_raw(9),
            "",
            started,
            false,
            Some(20),
        );
        assert!(o.success && o.summary.starts_with("kept running for 20 s"));
        // A time limit does not hide an entry point that could not run.
        assert!(!judge_outcome(exited(127), "", started, false, Some(20)).success);

        assert_eq!(
            judge_outcome(
                std::process::ExitStatus::from_raw(11),
                "",
                started,
                false,
                None
            )
            .summary,
            "ended by signal 11 (segmentation fault)"
        );

        // Terminal programs: an exit code of their own is no failed start;
        // a crash, a missing entry point or a sandbox failure is.
        let ran = |st: std::process::ExitStatus| {
            ran_to_its_end(&judge_outcome(st, "", started, false, None), st)
        };
        assert!(ran(exited(1)) && ran(exited(2)));
        assert!(!ran(exited(127)) && !ran(std::process::ExitStatus::from_raw(11)));
        assert!(!ran_to_its_end(
            &judge_outcome(exited(1), "", never_started, false, None),
            exited(1)
        ));
    }
    /// Every socket SAM makes for a launch fits a Unix socket path (107
    /// characters), even for the longest app id (one that grew twice for
    /// names that were taken), the highest process number Linux hands out
    /// and the longest user number (the 240-app run of 2026-11-20: apps
    /// with long ids lost their sound, bus and Wayland security context).
    #[test]
    fn a_launchs_sockets_fit_even_for_the_longest_app_id() {
        let id = sam_intake::id::generate_id(
            &"a long name for an app".repeat(4),
            Path::new("A.AppImage"),
            &"f".repeat(64),
            |id| id.len() < 50,
        );
        assert_eq!(id.len(), 50, "{id}");
        let name = launch_dir_name();
        assert_eq!(launch_dir_pid(&name), Some(std::process::id()));
        assert_ne!(name, launch_dir_name(), "each launch has its own folder");
        let longest = name.replacen(&std::process::id().to_string(), "4194304", 1);
        let dir = Path::new("/run/user/4294967294/sam")
            .join(&id)
            .join(longest);
        for socket in ["wayland-0", "bus", "sound/native"] {
            let p = dir.join(socket);
            assert!(p.as_os_str().len() <= 107, "{} is too long", p.display());
        }
        assert_eq!(launch_dir_pid("l12-3"), Some(12));
        assert_eq!(launch_dir_pid("12-3"), None);
        assert_eq!(launch_dir_pid("lx-3"), None);
    }

    /// Another start of an app runs or is being prepared where another
    /// start folder of the app is held or its process lives; this start's
    /// own folder, a folder of a process that is gone and a name that is no
    /// start folder do not count.
    #[test]
    fn another_start_is_one_whose_folder_is_held_or_whose_process_lives() {
        let t = tempfile::tempdir().unwrap();
        let paths = Paths::rooted(t.path());
        let base = paths.runtime_dir("appimage-x-1");
        let own = base.join(format!("l{}-0", std::process::id()));
        fs::create_dir_all(&own).unwrap();
        assert!(
            !another_start_of(&paths, "appimage-x-1", &own),
            "only its own"
        );
        assert!(!another_start_of(&paths, "appimage-y-2", &own), "no folder");
        // A process number no process has (above the kernel's largest).
        fs::create_dir_all(base.join("l4194305-0")).unwrap();
        fs::create_dir_all(base.join("rooms")).unwrap();
        assert!(!another_start_of(&paths, "appimage-x-1", &own), "gone");
        fs::create_dir_all(base.join(format!("l{}-7", std::process::id()))).unwrap();
        assert!(
            another_start_of(&paths, "appimage-x-1", &own),
            "this process's other start"
        );
    }

    /// Where the look at the start folders vetoes the tidy-up after a run
    /// (another start of the app runs), the lock of the app's own home that
    /// the tidy-up took alone goes back at once: a start that begins in
    /// that moment gets it without waiting.
    #[test]
    fn a_tidy_up_another_start_vetoes_gives_the_lock_back_at_once() {
        // Beside the test program: the plan judges the home it is given.
        let (t, _) = scratch_beside_tests();
        let paths = Paths::rooted(t.path());
        let mut ctx = sam_core::sandbox::sample_context();
        ctx.app_id = "appimage-x-1".into();
        let base = paths.runtime_dir(&ctx.app_id);
        ctx.runtime_dir = base.join(format!("l{}-0", std::process::id()));
        fs::create_dir_all(&ctx.runtime_dir).unwrap();
        fs::create_dir_all(base.join(format!("l{}-7", std::process::id()))).unwrap();
        ctx.host.home = t.path().join("home");
        ctx.host.xdg_dirs.clear();
        ctx.private_home = t.path().join("own");
        ctx.appimage = None;
        for d in [&ctx.host.home, &ctx.private_home] {
            fs::create_dir_all(d).unwrap();
        }
        ctx.permissions = sam_core::permissions::PermissionSet::strict_gui();
        ctx.permissions.filesystem.files = sam_core::permissions::Access::Rw;
        ctx.permissions.advanced.persistent_home = true;
        let plan = sam_sandbox::plan::StartPlan::decide(&ctx, sam_sandbox::plan::Mode::Hold);
        let wait = std::time::Duration::ZERO;
        let lock = crate::app_lock::for_own_home(&paths, &ctx.app_id, wait)
            .unwrap()
            .unwrap();
        let (saved, _) = tidy_own_home(&ctx, &plan, &paths, Some(&lock));
        assert!(saved.is_empty(), "another start runs: {saved:?}");
        assert!(
            crate::app_lock::for_own_home(&paths, &ctx.app_id, wait)
                .unwrap()
                .is_some(),
            "a start that begins now waits for the tidy-up's lock"
        );
    }

    /// SAM removes a name below its handle of the app's own home only while
    /// it is what SAM found there, never following a link: an empty folder
    /// or empty file, or a link with the target SAM found; anything else
    /// is an error before a start (the start ends as a place that changed)
    /// and kept after a run. A link at the name is removed itself, never
    /// what it leads to.
    #[test]
    fn a_name_in_the_apps_own_home_is_removed_only_as_it_was_found() {
        use sam_sandbox::plan::OwnFound;
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let own = t.path().join("own");
        let away = t.path().join("away");
        fs::create_dir_all(&own).unwrap();
        fs::create_dir_all(away.join("full")).unwrap();
        fs::write(away.join("full/kept"), "x").unwrap();
        let dir = open_own_home(&own).unwrap();
        let n = OsStr::new;
        // Before a start, as found.
        fs::write(own.join("a"), "").unwrap();
        assert!(remove_beneath_if(&dir, n("a"), Some(&OwnFound::EmptyFile)).unwrap());
        assert!(!own.join("a").exists());
        fs::create_dir(own.join("b")).unwrap();
        assert!(remove_beneath_if(&dir, n("b"), Some(&OwnFound::EmptyFolder)).unwrap());
        symlink("Old", own.join("c")).unwrap();
        assert!(remove_beneath_if(&dir, n("c"), Some(&OwnFound::Link("Old".into()))).unwrap());
        assert!(!remove_beneath_if(&dir, n("gone"), Some(&OwnFound::EmptyFile)).unwrap());
        // Changed since: an error, and kept.
        fs::write(own.join("d"), "written").unwrap();
        assert!(remove_beneath_if(&dir, n("d"), Some(&OwnFound::EmptyFile)).is_err());
        symlink("New", own.join("e")).unwrap();
        assert!(remove_beneath_if(&dir, n("e"), Some(&OwnFound::Link("Old".into()))).is_err());
        symlink(away.join("full"), own.join("f")).unwrap();
        assert!(remove_beneath_if(&dir, n("f"), Some(&OwnFound::EmptyFolder)).is_err());
        assert!(
            own.join("d").is_file() && own.join("e").is_symlink() && own.join("f").is_symlink()
        );
        // After a run: only an empty folder or file, never through a link.
        fs::create_dir(own.join("g")).unwrap();
        assert!(remove_beneath_if(&dir, n("g"), None).unwrap());
        fs::create_dir_all(own.join("h/x")).unwrap();
        assert!(!remove_beneath_if(&dir, n("h"), None).unwrap());
        assert!(!remove_beneath_if(&dir, n("d"), None).unwrap());
        assert!(!remove_beneath_if(&dir, n("f"), None).unwrap());
        assert!(own.join("h/x").is_dir() && away.join("full/kept").is_file());
    }
}

#[cfg(test)]
mod helper_missing_tests {
    use super::*;

    /// A place in the command that SAM did not expect when it asked about
    /// missing protections is never bound without SAM's helper: also not
    /// when the person chose "Start anyway" for another missing layer
    /// (Landlock wanted, the helper missing), which said nothing about the
    /// place check. With the helper in the sandbox, with the places
    /// expected (refused before, or started anyway without the check), and
    /// in a preview, the start goes on.
    #[test]
    fn a_place_nobody_expected_is_never_bound_without_the_check() {
        let mut ctx = sam_core::sandbox::sample_context();
        let place = sam_core::sandbox::CheckedPlace {
            at: "/home/sam-sample/work".into(),
            expect: sam_core::place_check::Expect::MountOf { dev: 1, ino: 2 },
            filesystem: 0,
            folder: true,
        };
        let with = SandboxCommand {
            checked_places: vec![place],
            ..Default::default()
        };
        let without = SandboxCommand::default();
        let anyway = LaunchOptions {
            start_anyway: true,
            ..Default::default()
        };
        let preview = LaunchOptions {
            preview: true,
            ..Default::default()
        };
        // No helper in the sandbox (missing, started anyway for Landlock).
        ctx.helper = None;
        let e = refuse_unexpected_unchecked_places(&with, &ctx, false, &anyway)
            .expect_err("an unexpected place without the helper stops the start");
        assert!(format!("{e:#}").contains("Try again"), "{e:#}");
        assert!(
            refuse_unexpected_unchecked_places(&with, &ctx, false, &LaunchOptions::default())
                .is_err()
        );
        assert!(refuse_unexpected_unchecked_places(&with, &ctx, true, &anyway).is_ok());
        assert!(refuse_unexpected_unchecked_places(&with, &ctx, false, &preview).is_ok());
        assert!(refuse_unexpected_unchecked_places(&without, &ctx, false, &anyway).is_ok());
        // The helper in the sandbox checks it.
        ctx.helper = Some(sam_core::sandbox::SandboxHelper {
            binary: "/usr/bin/sam-jail-run".into(),
            spec: "/run/sandbox.json".into(),
        });
        assert!(refuse_unexpected_unchecked_places(&with, &ctx, false, &anyway).is_ok());
    }

    /// SAM's helper goes into the sandbox for each of its jobs on its own
    /// (Landlock, the syscall filter, a probe, Room service), so an app
    /// with Room service off still gets its layers; a probe has no rooms.
    #[test]
    fn the_helper_comes_for_each_of_its_jobs() {
        for l in [false, true] {
            for s in [false, true] {
                for r in [false, true] {
                    for p in [false, true] {
                        for c in [false, true] {
                            let w = helper_wanted(l, s, r, p, c);
                            assert_eq!(w.rooms, r && !p, "{l} {s} {r} {p} {c}");
                            assert_eq!(w.layers, l || s || p, "{l} {s} {r} {p} {c}");
                            assert_eq!(w.places, c, "{l} {s} {r} {p} {c}");
                            assert_eq!(
                                w.helper,
                                l || s || (r && !p) || p || c,
                                "{l} {s} {r} {p} {c}"
                            );
                        }
                    }
                }
            }
            // Places to check bring the helper on their own, every kernel
            // layer and Room service off.
            assert!(helper_wanted(false, false, false, false, true).helper);
        }
    }

    /// Without SAM's helper, each warning names only what is really lost:
    /// no word about Landlock and seccomp when the app wanted neither, and
    /// Room service named when it is lost.
    #[test]
    fn a_missing_helper_names_only_what_is_lost() {
        let codes = |l, r| -> Vec<String> {
            helper_missing_warnings(l, r, false)
                .into_iter()
                .map(|w| w.code)
                .collect()
        };
        assert_eq!(codes(false, true), vec!["room-service-failed"]);
        assert_eq!(codes(true, false), vec!["helper-missing"]);
        assert_eq!(
            codes(true, true),
            vec!["helper-missing", "room-service-failed"]
        );
        assert!(codes(false, false).is_empty());
        let with_places: Vec<String> = helper_missing_warnings(false, false, true)
            .into_iter()
            .map(|w| w.code)
            .collect();
        assert_eq!(with_places, vec!["place-check-unavailable"]);
    }

    /// B2 R75, R77: a start that lacks a protection its settings ask for
    /// (SAM's helper missing for Landlock or the syscall filter, the
    /// Wayland security context refused) stops with its own code and names
    /// each missing layer; "Start anyway" lets that one start go on, and
    /// the sandbox check, which reports each layer itself, is never stopped.
    #[test]
    fn a_start_without_a_protection_it_asks_for_stops_unless_started_anyway() {
        let none = MissingAtStart {
            landlock: false,
            seccomp: false,
            places: false,
            wayland: None,
        };
        let opts = LaunchOptions::default();
        assert!(protection_check(&none, &opts).is_ok());
        for (missing, names) in [
            (
                MissingAtStart {
                    landlock: true,
                    seccomp: true,
                    places: false,
                    wayland: None,
                },
                vec!["Landlock", "syscall filter", "sam-jail-run"],
            ),
            (
                MissingAtStart {
                    landlock: false,
                    seccomp: true,
                    places: false,
                    wayland: None,
                },
                vec!["syscall filter", "sam-jail-run"],
            ),
            (
                MissingAtStart {
                    landlock: true,
                    seccomp: false,
                    places: false,
                    wayland: None,
                },
                vec!["Landlock", "sam-jail-run"],
            ),
            (
                MissingAtStart {
                    landlock: false,
                    seccomp: false,
                    places: false,
                    wayland: Some("the compositor refused"),
                },
                vec!["Wayland security context", "the compositor refused"],
            ),
            // The place check alone (every kernel layer off): a missing
            // helper is a missing protection there too.
            (
                MissingAtStart {
                    landlock: false,
                    seccomp: false,
                    places: true,
                    wayland: None,
                },
                vec!["granted folder and opened file", "sam-jail-run"],
            ),
        ] {
            let e = protection_check(&missing, &opts).expect_err("stops");
            assert_eq!(sam_core::error::code_of(&e), Some(PROTECTION_MISSING));
            let text = format!("{e:#}");
            for name in names {
                assert!(text.contains(name), "{name}: {text}");
            }
            if missing.wayland.is_none() {
                assert!(!text.contains("Wayland"), "{text}");
            }
            let anyway = LaunchOptions {
                start_anyway: true,
                ..Default::default()
            };
            assert!(protection_check(&missing, &anyway).is_ok());
            let check = LaunchOptions {
                probe: Some(crate::probe::ProbePlan { checks: vec![] }),
                ..Default::default()
            };
            assert!(protection_check(&missing, &check).is_ok());
            // `sam-jail command` and the app page show the command only.
            let preview = LaunchOptions {
                preview: true,
                ..Default::default()
            };
            assert!(protection_check(&missing, &preview).is_ok());
        }
    }
}

/// What the sandbox check, Landlock, a terminal app's start line and the
/// app page say about the files of each recorded start, held to its record.
#[cfg(test)]
#[path = "start_answers_tests.rs"]
pub(crate) mod start_answers_tests;

/// What a terminal app's start line says about the computer's files, read
/// from the start's plan.
#[cfg(test)]
#[path = "start_line_tests.rs"]
mod start_line_tests;
