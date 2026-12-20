//! The [`SAM`] facade: every user-level operation, shared by CLI and GUI.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::progress::{self, ProgressSink, ADD_STEPS};
use anyhow::{bail, Context, Result};
use sam_core::model::{UpdateBackup, UpdateStatus};
use sam_core::permissions::*;
use sam_core::risk::{assess, RiskAssessment};
use sam_core::util::{now, tildify};
use sam_core::warnings::{evaluate, WarningContext};
use sam_core::*;
use sam_detect::{analyze_appdir_with, inspect, looks_like_appimage, AnalyzeOptions};
use sam_intake::extract::{extract, ExtractRequest, NeedsFallbackConsent};
use sam_intake::fingerprint::{self, SourceStatus};
use sam_intake::normalize::Limits;
use sam_intake::{desktop, id, menu, metadata, peek};
use sam_profile::{check_change, compatibility_profile, find_preset, recommend, ChangeCheck};
use sam_storage::{LogKind, Logs, PresetStore, Registry};
use serde::Serialize;

mod add;
mod facts;
mod maintain;
#[cfg(test)]
mod many_writers;
mod overview;
mod profiles;

pub struct Sam {
    pub paths: Paths,
    pub config: Config,
}

#[derive(Debug, Clone, Default)]
pub struct AddOptions {
    /// User consented to the `--appimage-extract` fallback.
    pub consent_fallback: bool,
    /// Override config `general.desktop_integration`.
    pub launcher: Option<bool>,
    pub preset: Option<String>,
    /// Mark the recommended profile as reviewed.
    pub accept: bool,
    /// Hide other (unsandboxed) menu entries that start this AppImage.
    pub hide_duplicates: bool,
    /// Use these permissions instead of the recommendation (the settings
    /// the user saw and adjusted before creating the sandbox).
    pub permissions: Option<PermissionSet>,
    /// Where the steps report how far they are (`progress::ADD_STEPS`).
    pub progress: crate::progress::ProgressSink,
    /// The person confirmed `permissions` or `preset` although they add
    /// something rated Think twice or Dangerous to SAM's recommendation;
    /// without it `Sam::add` refuses them with `change-needs-yes`.
    pub yes: bool,
}

/// An AppImage found on disk, sandboxed or not (the overview).
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredApp {
    pub path: PathBuf,
    pub size: u64,
    pub name: String,
    pub comment: String,
    pub version: String,
    pub categories: Vec<String>,
    pub category: String,
    pub category_label: String,
    /// Icon extracted for the preview (`<data>/previews/`).
    pub icon: Option<PathBuf>,
    /// Registered app id when this file already has a sandbox.
    pub sandboxed: Option<String>,
    /// A sandboxed app whose file went missing and has this file's checksum.
    pub moved_from: Option<String>,
    /// Unsandboxed menu entries that start this file directly (still visible).
    pub menu_entries: Vec<MenuEntryInfo>,
    /// Found through a menu entry rather than a scanned folder.
    pub from_menu: bool,
    /// Added by hand (`general.scan_files`).
    pub manual: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MenuEntryInfo {
    pub file: PathBuf,
    pub name: String,
    /// System-wide entry: SAM hides it with a user-level override.
    pub system: bool,
}

/// Cached preview of one AppImage, keyed by path, size and mtime.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(default)]
struct Preview {
    key: String,
    name: String,
    comment: String,
    version: String,
    categories: Vec<String>,
    icon: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddOutcome {
    pub entry: AppEntry,
    pub created: bool,
    pub relocated: bool,
    pub needs_fallback_consent: bool,
    /// A tool that would let SAM unpack the AppImage itself (`dwarfs` for
    /// DwarFS images), when the fallback needs consent only for want of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_tool: Option<&'static str>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanItem {
    pub path: PathBuf,
    pub registered: Option<String>,
    /// A missing registered app whose unpacked AppImage has this file's
    /// checksum.
    pub moved_from: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshItem {
    pub id: String,
    pub name: String,
    pub status: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub risk: RiskAssessment,
    /// The permission tags, as on the Permissions page.
    pub tags: Vec<sam_profile::tags::Tag>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PresetApply {
    pub preset: String,
    pub check: ChangeCheck,
    pub applied: bool,
    /// The fingerprint of the preset's permissions as checked; passed back
    /// with `--expect`, only these are applied.
    pub fingerprint: String,
}

/// A sandboxed app as the Permissions page shows it.
#[derive(Debug, Clone, Serialize)]
pub struct OverviewApp {
    #[serde(flatten)]
    pub summary: AppSummary,
    pub permissions: PermissionSet,
    pub tags: Vec<sam_profile::tags::Tag>,
    pub running: bool,
    pub needs_review: bool,
    /// The last start failed, or the AppImage file is missing or damaged.
    pub may_not_start: bool,
}

/// One permission changed for several apps (see `Sam::group_change`).
#[derive(Debug, Clone, Serialize)]
pub struct GroupChange {
    pub key: String,
    /// The value as stored, not as given (`filtered` is stored as `none`):
    /// of the first app whose value changes, else of the first app; a word
    /// as it is, any other value as JSON.
    pub value: String,
    pub applied: bool,
    pub apps: Vec<GroupApp>,
    /// The settings of the changed apps from before the change.
    pub previous: BTreeMap<String, PermissionSet>,
    /// For Undo (`group restore`): per app, the change back from the new
    /// settings to the old ones. Undo takes back only this change, so a
    /// change made to the apps since stays (audit G-F4).
    pub undo: BTreeMap<String, PermissionChange>,
}

/// A change of an app's permissions from `from` to `to`, applied to what
/// the app has when it is applied, step by step
/// ([`sam_profile::SettingsChange`]).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct PermissionChange {
    pub from: PermissionSet,
    pub to: PermissionSet,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupApp {
    pub id: String,
    pub name: String,
    pub check: ChangeCheck,
    pub running: bool,
    /// The app had another value before.
    pub changed: bool,
}

impl Sam {
    pub fn open() -> Result<Self> {
        let paths = Paths::from_env();
        let config = Config::load(&paths)?;
        Ok(Sam { paths, config })
    }

    pub fn with_paths(paths: Paths) -> Result<Self> {
        let config = Config::load(&paths)?;
        Ok(Sam { paths, config })
    }

    pub fn registry(&self) -> Registry {
        Registry::new(&self.paths)
    }

    /// Sets the fields `change` sets on the record of `id` as it is on
    /// disk now, under the record lock ([`Registry::update`]): what other
    /// SAM processes saved meanwhile stays. An error when the
    /// record is gone.
    pub fn update_record(&self, id: &str, change: impl FnOnce(&mut AppEntry)) -> Result<AppEntry> {
        self.registry()
            .update(id, change)?
            .with_context(|| sam_core::i18n::trf("no registered app '{id}'", &[("id", &id)]))
    }

    pub fn host(&self) -> HostInfo {
        HostInfo::probe()
    }

    pub(crate) fn limits(&self) -> Limits {
        let e = &self.config.extraction;
        Limits {
            max_files: e.max_files,
            max_bytes: e.max_size_mb.saturating_mul(1024 * 1024),
            max_seconds: e.max_seconds,
            max_memory: e.max_memory_mb.saturating_mul(1024 * 1024),
        }
    }

    /// The unpack folder, created if missing. A folder SAM creates itself
    /// (or finds empty) gets a marker, so it can later be removed as a whole;
    /// a folder that already held other things never does (see
    /// `unpack_root_is_sams`).
    pub(super) fn unpack_root(&self) -> Result<PathBuf> {
        let root = self.extracted_root();
        let new = fs::read_dir(&root).map_or(true, |mut rd| rd.next().is_none());
        fs::create_dir_all(&root)?;
        if new {
            sam_core::util::write_new(&root.join(UNPACK_MARKER), b"SAM unpacks AppImages here.\n")?;
        }
        Ok(root)
    }

    /// Whether the whole unpack folder is SAM's to delete: the default one, or
    /// one SAM created. The location can be set to any folder, for example
    /// `~/Documents`; cleaning up then deleted every folder in it, and
    /// uninstalling deleted it entirely (regression, audit U-L1).
    pub(super) fn unpack_root_is_sams(&self) -> bool {
        let root = self.extracted_root();
        root == self.paths.default_extracted_dir() || root.join(UNPACK_MARKER).is_file()
    }

    pub fn extracted_root(&self) -> PathBuf {
        self.paths.extracted_root(&self.config.extraction.location)
    }

    pub fn resolve(&self, query: &str) -> Result<AppEntry> {
        self.registry().resolve(query)
    }
}

/// Browsers and chat apps need the network; games do when they link networking libraries.
pub fn app_needs_network(a: &AppEntry) -> bool {
    let by_category = sam_profile::Category::parse(&a.category).is_some_and(|c| c.needs_network());
    let game_online =
        a.category == "game" && a.detection.as_ref().is_some_and(|d| d.requirements.network);
    let file_name = a
        .source_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    by_category || game_online || sam_profile::needs_network_by_purpose(&a.metadata, &file_name)
}

/// The needs an update's note (`pending_changes`) can name, each with how
/// much of it the settings `p` give (0: none). One list, so the note and
/// the check whether a need was granted never name a need differently.
fn need_levels(p: &PermissionSet) -> Vec<(String, u8)> {
    let mut v = vec![
        ("GPU".to_string(), u8::from(p.devices.gpu)),
        ("audio".to_string(), u8::from(p.audio.enabled)),
        (
            "network".to_string(),
            u8::from(p.network.mode == NetworkMode::Full),
        ),
        ("X11".to_string(), u8::from(p.display.x11)),
    ];
    // As the start shows it: a user folder not set on its own has the
    // access of "your files".
    for key in XDG_DIR_KEYS {
        v.push((format!("{key} folder"), p.filesystem.user_folder(key) as u8));
    }
    v
}

fn need_level(p: &PermissionSet, need: &str) -> Option<u8> {
    need_levels(p)
        .into_iter()
        .find(|(n, _)| n == need)
        .map(|(_, l)| l)
}

/// Permissions the new recommendation wants that the user's profile lacks.
pub fn new_requirements(
    old_rec: &PermissionSet,
    new_rec: &PermissionSet,
    cur: &PermissionSet,
) -> Vec<String> {
    let old = need_levels(old_rec);
    let have = need_levels(cur);
    need_levels(new_rec)
        .into_iter()
        .zip(old.iter().zip(&have))
        .filter(|((_, want), ((_, before), (_, has)))| want > before && has < want)
        .map(|((need, _), _)| need)
        .collect()
}

/// What happened to an app that may change the note of its update's needs.
pub enum NoteEvent {
    /// The person saw the note: its "Got It", or the app's review.
    Seen,
    /// The app's settings changed, by whatever way.
    SettingsChanged,
    /// SAM read the app again (an update, Unpack Again): these needs are new.
    Asked(Vec<String>),
}

/// The one place that decides what the note of an update's needs
/// (`pending_changes`) still names (review L5). Only the person seeing it
/// clears it. Otherwise it keeps every need the app's settings do not
/// grant yet, at least at the level its recommendation asks for: a change
/// of other switches, a change for a group of apps on the permissions
/// page, or one while the page hides the note under "changed outside SAM"
/// no longer takes the note away unseen. A need SAM does not know (written
/// by another version) stays until it is seen.
pub fn settle_update_note(entry: &mut AppEntry, event: NoteEvent) {
    match event {
        NoteEvent::Seen => {
            entry.pending_changes.clear();
            return;
        }
        NoteEvent::SettingsChanged => {}
        NoteEvent::Asked(needs) => {
            for need in needs {
                if !entry.pending_changes.contains(&need) {
                    entry.pending_changes.push(need);
                }
            }
        }
    }
    let (rec, cur) = (&entry.recommended, &entry.profile.permissions);
    entry.pending_changes.retain(|need| {
        let asked = need_level(rec, need).unwrap_or(0).max(1);
        need_level(cur, need).is_none_or(|has| has < asked)
    });
}

/// Result of `Sam::self_update`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SelfUpdate {
    /// `current`, `available` or `updated`.
    pub state: String,
    pub latest: Option<String>,
    /// SAM's AppImage after the update (the new file when updated).
    pub path: PathBuf,
    pub detail: String,
    pub page: Option<String>,
}

/// Disk space of one app (bytes).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DiskUsage {
    pub id: String,
    pub name: String,
    pub unpacked: u64,
    pub home: u64,
    pub overlay: u64,
    pub logs: u64,
    /// The version an update replaced (kept for going back).
    pub previous: u64,
    pub total: u64,
    /// The unpacked copy can be deleted (the AppImage is still there).
    pub can_free: bool,
}

/// Data left behind by a removed sandbox.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LeftoverData {
    pub id: String,
    pub paths: Vec<PathBuf>,
    pub size: u64,
}

/// Size of a folder tree in bytes (symlinks are not followed).
fn tree_size(p: &Path) -> u64 {
    let Ok(md) = fs::symlink_metadata(p) else {
        return 0;
    };
    if md.is_dir() {
        fs::read_dir(p)
            .map(|rd| rd.flatten().map(|e| tree_size(&e.path())).sum())
            .unwrap_or(0)
    } else {
        md.len()
    }
}

/// What `Sam::uninstall` removes (or would remove).
#[derive(Debug, Default, Serialize)]
pub struct Uninstall {
    pub apps: Vec<String>,
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    pub problems: Vec<String>,
}

/// What `Sam::remove` of one app deletes when its private data goes too,
/// as `Sam::removal` lists it without deleting anything: the files and
/// folders that exist now, the private home with its size, and the menu
/// entries SAM hid for the app, which come back.
#[derive(Debug, Default, Serialize)]
pub struct Removal {
    pub id: String,
    pub name: String,
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    pub private_home: PathBuf,
    pub private_home_size: u64,
    pub menu_entries: Vec<PathBuf>,
}

/// Refuses folders that cannot be SAM's alone: `/`, the home folder or an
/// ancestor of it, top-level folders. Guards against odd SAM_*_DIR values.
/// The marker file in an unpack folder SAM created itself.
const UNPACK_MARKER: &str = ".sam-unpack-folder";

/// Whether `name`, in the unpack folder, is something SAM put there: an
/// app's folder (`appimage-…`) or a leftover of an unpacking that did not
/// finish. Nothing else is ever deleted by cleaning up.
fn sams_own_unpack_entry(name: &str) -> bool {
    (name.starts_with("appimage-") && sam_storage::valid_id(name))
        || [".incoming-", ".unpack-", ".old-", ".staging-"]
            .iter()
            .any(|p| name.starts_with(p))
}

fn safe_to_delete(d: &Path) -> Result<()> {
    let home = sam_core::util::home_dir();
    if d.components().count() < 3 || home.starts_with(d) {
        bail!(
            "{}",
            sam_core::i18n::trf(
                "refusing to delete {folder}: it is not one of SAM's own folders",
                &[("folder", &d.display())]
            )
        );
    }
    Ok(())
}

/// The process has this file open. Only a regular file counts, never one
/// reached through a link: a planted link must not make another process's
/// file count as a launch's lock (review B2 S6, R85).
fn holds_open(pid: u32, file: &Path) -> bool {
    if !fs::symlink_metadata(file).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(want) = fs::canonicalize(file) else {
        return false;
    };
    fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|fd| fs::read_link(fd.path()).is_ok_and(|t| t == want))
}

/// Asks an app to quit the way logging out does: SIGTERM to the app's own
/// processes, so it can save and close. `sandbox` is the program its
/// launcher `runner` started (Bubblewrap, or pasta with "This computer
/// only"); only processes below it that live in a process namespace of
/// their own (inside the sandbox) are asked, never the first process of
/// such a namespace (Bubblewrap's own). So SAM's helpers are never asked:
/// pasta quits on SIGTERM and Bubblewrap then takes the whole sandbox down
/// at once, with no time to save; the sound relay and the D-Bus proxy are
/// not below `sandbox` at all (review 2026-11-23 F3). Programs in Room
/// service's rooms are not below it either: each room's stand-in, one of
/// the app's processes, is asked and passes it on, so they get the same
/// time ([`ask_room_to_quit`]). Chosen by where a
/// process sits, not by its name, which any process can change. Each
/// process is signalled through a pidfd, after checking it is still the
/// one listed: a process id reused meanwhile is never hit.
pub(crate) fn ask_to_quit(runner: u32, sandbox: u32) {
    let procs = processes();
    // `sandbox` must be the runner's own child.
    if !procs.iter().any(|p| p.pid == sandbox && p.ppid == runner) {
        return;
    }
    let Some((base, _)) = ns_pid(runner) else {
        return;
    };
    ask_inside_to_quit(&procs, sandbox, base);
}

/// Asks the program in a room of Room service to quit, as its app was
/// asked: the room's stand-in, one of the app's own processes, got SIGTERM
/// and passed it on to the service (`room_service::standin`). `room` is
/// the room's Bubblewrap, a child of this process (the service runs in the
/// app's launcher); the same rule as for the app: only processes below it
/// in the room's own process namespace, never its first process
/// (Bubblewrap's own, which every room keeps).
pub(crate) fn ask_room_to_quit(room: u32) {
    let procs = processes();
    let me = std::process::id();
    if !procs.iter().any(|p| p.pid == room && p.ppid == me) {
        return;
    }
    let Some((base, _)) = ns_pid(me) else {
        return;
    };
    ask_inside_to_quit(&procs, room, base);
}

/// SIGTERM to the processes below `top` that live in a deeper process
/// namespace than `base`, except the first process of such a namespace.
fn ask_inside_to_quit(procs: &[Proc], top: u32, base: usize) {
    for p in below(procs, top) {
        match ns_pid(p.pid) {
            Some((depth, inner)) if depth > base && inner != 1 => {
                signal_same(p, libc::SIGTERM);
            }
            _ => {}
        }
    }
}

/// One process as `/proc` lists it.
#[derive(Debug, Clone, Copy)]
struct Proc {
    pid: u32,
    ppid: u32,
    /// When it started (clock ticks since boot): with `pid`, it names one
    /// process for good.
    start: u64,
}

/// The parent and start time from `/proc/<pid>/stat`.
fn stat_of(pid: u32) -> Option<(u32, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // "pid (comm) state ppid ...": comm may contain spaces or ')'.
    let rest: Vec<&str> = stat
        .get(stat.rfind(')')? + 1..)?
        .split_whitespace()
        .collect();
    // After comm: state is field 3, ppid 4, starttime 22.
    Some((rest.get(1)?.parse().ok()?, rest.get(19)?.parse().ok()?))
}

/// Every process on the computer.
fn processes() -> Vec<Proc> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            if let Some((ppid, start)) = stat_of(pid) {
                out.push(Proc { pid, ppid, start });
            }
        }
    }
    out
}

/// All processes below `root` (its children, theirs and so on).
fn below(procs: &[Proc], root: u32) -> Vec<Proc> {
    let mut out: Vec<Proc> = Vec::new();
    let mut frontier = vec![root];
    while let Some(p) = frontier.pop() {
        for c in procs.iter().filter(|c| c.ppid == p) {
            if !out.iter().any(|o| o.pid == c.pid) {
                out.push(*c);
                frontier.push(c.pid);
            }
        }
    }
    out
}

/// How many process namespaces deep `pid` lives (as seen from here), and
/// its number in the innermost one (`NSpid` in `/proc/<pid>/status`).
fn ns_pid(pid: u32) -> Option<(usize, u32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let ids: Vec<u32> = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))?
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    Some((ids.len(), *ids.last()?))
}

/// Sends `sig` to `p` if it is still the same process.
fn signal_same(p: Proc, sig: i32) {
    let Ok(pid) = libc::pid_t::try_from(p.pid) else {
        return;
    };
    let same = || stat_of(p.pid).is_some_and(|(_, start)| start == p.start);
    match pidfd_open(p.pid) {
        // Checked after the pidfd is open: it holds that very process.
        Ok(fd) => {
            if same() {
                pidfd_signal(&fd, sig);
            }
        }
        // No pidfd: a kernel older than 5.3 (ENOSYS), or a seccomp filter
        // around SAM that refuses the call (EPERM in some containers). The
        // app must still be asked; the start time was checked just now.
        Err(e) if e.raw_os_error() != Some(libc::ESRCH) && same() => {
            // SAFETY: kill takes plain integers; a process that is gone only makes it fail.
            unsafe { libc::kill(pid, sig) };
        }
        Err(_) => {}
    }
}

/// A pidfd for process `pid`: a handle that names that one process for
/// good, even once its number is given to another (Linux 5.3 and later).
/// ESRCH when no such process exists.
fn pidfd_open(pid: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
    #[expect(clippy::disallowed_methods, reason = "way out: a syscall, pidfd_open")]
    // SAFETY: pidfd_open takes a process id and flags; it returns a new
    // descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = i32::try_from(fd).map_err(|_| std::io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: a descriptor just returned by the kernel, owned here alone.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Sends `sig` through a pidfd; a process that has ended only makes it fail.
fn pidfd_signal(fd: &std::os::fd::OwnedFd, sig: i32) {
    use std::os::fd::AsRawFd;
    let (nr, fd, info) = (
        libc::SYS_pidfd_send_signal,
        fd.as_raw_fd(),
        std::ptr::null::<libc::siginfo_t>(),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a syscall, pidfd_send_signal"
    )]
    // SAFETY: a valid pidfd, a signal number, no siginfo, no flags.
    let _ = unsafe { libc::syscall(nr, fd, sig, info, 0) };
}

/// A launch's runner that [`Sam::stop`] closes. Its signals go through a
/// pidfd taken while it was shown to hold its launch's `running.lock`
/// open, so they reach that runner and nothing else, however long the
/// closing takes; a process that got its number meanwhile is never hit
/// (review B2 S6, R85: SIGTERM and SIGKILL came up to 25 s after the
/// check, by number).
pub(super) struct Runner {
    pid: u32,
    lock: PathBuf,
    /// None without pidfds (Linux before 5.3, or a seccomp filter that
    /// refuses them): then the lock is checked again before each signal.
    fd: Option<std::os::fd::OwnedFd>,
}

/// What [`Runner::signal`] does.
#[derive(Debug, PartialEq, Eq)]
enum Act {
    /// Nothing: the launch has ended, or the runner is the program that
    /// started SAM.
    Nothing,
    /// The launch runs in this very program: it is asked to end.
    EndOwnLaunch,
    /// The signal goes to the runner.
    Signal,
}

impl Runner {
    /// The process `pid` as a runner to close, if it holds `lock` open.
    /// The pidfd is taken after that check and the check is made once
    /// more, so the pidfd names the very process that holds the lock.
    pub(super) fn holding(pid: u32, lock: &Path) -> Option<Runner> {
        if !holds_open(pid, lock) {
            return None;
        }
        let fd = match pidfd_open(pid) {
            Ok(fd) => Some(fd),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return None,
            Err(_) => None,
        };
        holds_open(pid, lock).then(|| Runner {
            pid,
            lock: lock.to_path_buf(),
            fd,
        })
    }

    /// Its process number, for [`ask_to_quit`] (which checks the sandbox
    /// is still this runner's child).
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    /// Sends `sig` to this runner while its launch runs; never to another
    /// process, and never to a program whose launch has ended.
    /// Without a pidfd, [`launch_ended`](Self::launch_ended) checks right
    /// before the signal that the process still holds the lock open.
    pub(super) fn signal(&self, sig: i32) {
        match self.act() {
            Act::Nothing => {}
            Act::EndOwnLaunch => crate::pty::request_end(),
            Act::Signal => match &self.fd {
                Some(fd) => pidfd_signal(fd, sig),
                None => {
                    let Ok(pid) = libc::pid_t::try_from(self.pid) else {
                        return;
                    };
                    // SAFETY: kill takes plain integers; the process holds
                    // the launch's lock open, checked just now.
                    unsafe { libc::kill(pid, sig) };
                }
            },
        }
    }

    /// What a signal to this runner does. Never a signal to SAM's own
    /// program or the program that started it: a launch run inside this
    /// program (SAM's tests, `sam-jail bench`) has its folder named after
    /// this program, and a signal would end the program asking to close
    /// the app; that launch is asked to end instead (review B2 S6, R85).
    fn act(&self) -> Act {
        if self.launch_ended() {
            Act::Nothing
        } else if self.pid == std::process::id() {
            Act::EndOwnLaunch
        } else if self.pid == std::os::unix::process::parent_id() {
            Act::Nothing
        } else {
            Act::Signal
        }
    }

    /// Whether this runner's launch has ended: the runner has ended, or it
    /// no longer holds the launch's lock. A launch run inside a program
    /// that lives on (SAM's tests, `sam-jail bench`) ends before its
    /// program: waiting for the program and then signalling it would end
    /// the very program that asked to close the app.
    pub(super) fn launch_ended(&self) -> bool {
        self.exited() || !crate::launch::lock_held(&self.lock)
    }

    /// Whether this runner has ended. A pidfd turns readable once its
    /// process has ended, also while it waits to be reaped by its parent
    /// (the window, or the command line, may have started it).
    pub(super) fn exited(&self) -> bool {
        use std::os::fd::AsRawFd;
        match &self.fd {
            Some(fd) => {
                let mut p = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd, no waiting.
                let n = unsafe { libc::poll(&mut p, 1, 0) };
                n > 0 && p.revents & libc::POLLIN != 0
            }
            None => !holds_open(self.pid, &self.lock),
        }
    }
}

/// `remove_dir_all` that also handles folders without permissions, such as
/// the `work/work` folder the kernel's overlay file system leaves behind.
pub fn remove_tree(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fn unlock(p: &Path) {
        let Ok(md) = fs::symlink_metadata(p) else {
            return;
        };
        if md.is_dir() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    unlock(&e.path());
                }
            }
        }
    }
    if fs::remove_dir_all(path).is_ok() {
        return Ok(());
    }
    unlock(path);
    fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
}

/// `after` with each extra folder new to its list, not in the same list
/// of `before`, cleaned as SAM stores a folder that enters its settings
/// ([`sam_core::places::clean_new_folders`], decision 7 of 2026-11-23):
/// without `/.`, doubled or trailing `/`, `..` taken back as Linux reads
/// it, written from `~` in the home. Every way a folder text enters calls
/// it before its question, its refusals and every record that names the
/// text, so the settings, a repair step's undo and a group's undo hold one
/// text. A text the list held already keeps its text.
pub fn cleaned_folders(before: &PermissionSet, mut after: PermissionSet) -> PermissionSet {
    sam_core::places::clean_new_folders(before, &mut after, &sam_core::util::home_dir());
    after
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`add::with_preview_edits`], as `add` makes it.
    fn with_preview_edits(
        seen: &PermissionSet,
        edited: &PermissionSet,
        full: &PermissionSet,
    ) -> PermissionSet {
        add::with_preview_edits(seen, edited, full).unwrap()
    }

    /// When SAM's recommendation improves, the user's own changes are kept.
    #[test]
    fn user_changes_survive_better_recommendation() {
        let base = PermissionSet::strict_gui();
        let mut user = base.clone();
        user.network.mode = NetworkMode::Full;
        user.filesystem.music = Access::Ro;
        let mut newer = base.clone();
        newer.devices.gpu = true;
        newer.audio.enabled = true;
        let m = with_preview_edits(&base, &user, &newer);
        assert!(m.devices.gpu && m.audio.enabled, "detected needs are added");
        assert_eq!(m.network.mode, NetworkMode::Full, "user change kept");
        assert_eq!(m.filesystem.music, Access::Ro, "user change kept");
    }

    /// The edits the person made in the add preview are made on the full
    /// recommendation one by one, and win where it says otherwise: inside
    /// a list too, a D-Bus name the person added stays and one the person
    /// took out stays out, while a name the full recommendation adds to the
    /// same list is added as well (before, the person's list replaced the
    /// recommended one, and what the unpacked app was found to need in it
    /// was dropped).
    #[test]
    fn the_add_preview_edits_win_over_the_full_recommendation() {
        let mut seen = PermissionSet::strict_gui();
        seen.dbus.session.allow.push("org.example.Seen".into());
        let mut edited = seen.clone();
        edited.dbus.session.allow.push("org.example.Mine".into());
        edited
            .dbus
            .session
            .allow
            .retain(|n| n != "org.example.Seen");
        edited.network.mode = NetworkMode::Localhost;
        let mut full = seen.clone();
        full.dbus.session.allow.push("org.example.Found".into());
        full.network.mode = NetworkMode::Full;
        let m = with_preview_edits(&seen, &edited, &full);
        let allow = &m.dbus.session.allow;
        assert!(
            allow.iter().any(|n| n == "org.example.Mine"),
            "the person's name stays: {allow:?}"
        );
        assert!(
            allow.iter().any(|n| n == "org.example.Found"),
            "the recommended name is added: {allow:?}"
        );
        assert!(
            !allow.iter().any(|n| n == "org.example.Seen"),
            "the name the person took out stays out: {allow:?}"
        );
        assert_eq!(
            m.network.mode,
            NetworkMode::Localhost,
            "the person's choice wins over the full recommendation"
        );
    }
}

/// Short description of a signature for messages.
pub(crate) fn sig_words(s: &sam_core::model::SignatureInfo) -> String {
    use sam_core::model::SignatureState as S;
    let key = s
        .fingerprint
        .as_deref()
        .map(|f| format!(" (key {})", &f[f.len().saturating_sub(16)..]))
        .unwrap_or_default();
    match s.state {
        S::Unsigned => "not signed".into(),
        S::Valid => format!("signed{key}"),
        S::Invalid => format!("signed{key}, but the signature does not match"),
        S::Unchecked => "signed (not checked)".into(),
    }
}

/// What the earlier signature was, when the new file is signed with another
/// key or no longer signed. An unsigned app that stays unsigned, or a first
/// signature, is no change worth a warning. An earlier signature that was
/// never checked (GnuPG missing) is no trusted key either: once the new
/// file's signature can be read, SAM cannot tell whether it is the same
/// key, so it counts as a change (review 2026-11-23, U-3).
pub(crate) fn signing_key_change(
    old: Option<&sam_core::model::SignatureInfo>,
    new: &sam_core::model::SignatureInfo,
) -> Option<String> {
    use sam_core::model::SignatureState as S;
    let old = old?;
    if old.state == S::Unchecked {
        return (new.state != S::Unchecked).then(|| sig_words(old));
    }
    let old_fp = old
        .fingerprint
        .as_deref()
        .filter(|_| old.state == S::Valid)?;
    match (new.state, new.fingerprint.as_deref()) {
        (S::Valid, Some(fp)) if fp == old_fp => None,
        (S::Unchecked, _) => None,
        _ => Some(sig_words(old)),
    }
}

/// What the earlier signature was, when it was checked and valid but the new
/// file's signature cannot be checked (GnuPG missing): then nobody can tell
/// whether the key changed, so it needs the same consent as a changed key.
pub(crate) fn signature_unconfirmed(
    old: Option<&sam_core::model::SignatureInfo>,
    new: &sam_core::model::SignatureInfo,
) -> Option<String> {
    use sam_core::model::SignatureState as S;
    let old = old.filter(|o| o.state == S::Valid && o.fingerprint.is_some())?;
    (new.state == S::Unchecked).then(|| sig_words(old))
}

/// When the new file is signed with the same key as the installed one but
/// earlier, it is an older version: an attacker who controls the download
/// could otherwise hand out an old, validly signed release with known holes
/// (audit U-M6). Returns both signing times. Unsigned or unchecked files, a
/// changed key (asked about separately) and records from before SAM kept
/// the time cannot be compared; [`signing_time_unknown`] tells when the key
/// is the same but a time is missing.
pub(crate) fn older_signed_version(
    old: Option<&sam_core::model::SignatureInfo>,
    new: &sam_core::model::SignatureInfo,
) -> Option<(i64, i64)> {
    use sam_core::model::SignatureState as S;
    let old = old.filter(|o| o.state == S::Valid)?;
    if new.state != S::Valid || new.fingerprint.is_none() || new.fingerprint != old.fingerprint {
        return None;
    }
    let (was, now) = (old.signed_at?, new.signed_at?);
    (now < was).then_some((was, now))
}

/// Whether the new file is signed with the same key as the installed one
/// while at least one of the two signing times is unknown (a record from
/// before SAM kept the time, or a time gpgv did not report): then SAM
/// cannot tell whether the update is an older version, and
/// [`older_signed_version`] cannot refuse it (review B2 S6, R94).
pub(crate) fn signing_time_unknown(
    old: Option<&sam_core::model::SignatureInfo>,
    new: &sam_core::model::SignatureInfo,
) -> bool {
    use sam_core::model::SignatureState as S;
    let Some(old) = old.filter(|o| o.state == S::Valid && o.fingerprint.is_some()) else {
        return false;
    };
    new.state == S::Valid
        && new.fingerprint == old.fingerprint
        && (old.signed_at.is_none() || new.signed_at.is_none())
}

#[cfg(test)]
mod signature_tests {
    use super::signing_key_change;
    use sam_core::model::{SignatureInfo, SignatureState as S};

    fn sig(state: S, fp: Option<&str>) -> SignatureInfo {
        SignatureInfo {
            state,
            fingerprint: fp.map(str::to_string),
            detail: String::new(),
            signed_at: None,
        }
    }

    /// An update signed with the same key but earlier than the installed
    /// version is an older version; later, equal, another key, unsigned or
    /// without a time is not judged here.
    #[test]
    fn an_older_signed_version_is_recognized() {
        use super::older_signed_version;
        let at = |state: S, fp: Option<&str>, t: Option<i64>| SignatureInfo {
            signed_at: t,
            ..sig(state, fp)
        };
        let installed = at(S::Valid, Some("A"), Some(2_000));
        assert_eq!(
            older_signed_version(Some(&installed), &at(S::Valid, Some("A"), Some(1_000))),
            Some((2_000, 1_000))
        );
        for new in [
            at(S::Valid, Some("A"), Some(3_000)),
            at(S::Valid, Some("A"), Some(2_000)),
            at(S::Valid, Some("B"), Some(1_000)),
            at(S::Valid, Some("A"), None),
            at(S::Invalid, Some("A"), Some(1_000)),
            at(S::Unsigned, None, None),
        ] {
            assert_eq!(
                older_signed_version(Some(&installed), &new),
                None,
                "{new:?}"
            );
        }
        assert_eq!(
            older_signed_version(
                Some(&at(S::Valid, Some("A"), None)),
                &at(S::Valid, Some("A"), Some(1))
            ),
            None,
            "a record from before SAM kept the time"
        );
        assert_eq!(
            older_signed_version(None, &at(S::Valid, Some("A"), Some(1))),
            None
        );
    }

    /// An update signed with another key, or not signed at all, is noticed.
    #[test]
    fn key_changes_are_noticed() {
        let a = sig(S::Valid, Some("AAAA"));
        assert_eq!(
            signing_key_change(Some(&a), &sig(S::Valid, Some("AAAA"))),
            None,
            "same key"
        );
        assert!(
            signing_key_change(Some(&a), &sig(S::Valid, Some("BBBB"))).is_some(),
            "other key"
        );
        assert!(
            signing_key_change(Some(&a), &sig(S::Unsigned, None)).is_some(),
            "no longer signed"
        );
        assert_eq!(
            signing_key_change(Some(&sig(S::Unsigned, None)), &sig(S::Valid, Some("AAAA"))),
            None,
            "first signature"
        );
        assert_eq!(signing_key_change(None, &sig(S::Unsigned, None)), None);
    }

    /// A signature recorded as "not checked" (GnuPG was missing) lets no key
    /// through: once the new file's signature can be read, whatever it is
    /// (another key, none, a bad one) counts as a change; both unchecked is
    /// no news (review 2026-11-23, U-3).
    #[test]
    fn a_signature_that_was_never_checked_lets_no_key_through() {
        let unchecked = sig(S::Unchecked, None);
        for new in [
            sig(S::Valid, Some("BBBB")),
            sig(S::Unsigned, None),
            sig(S::Invalid, None),
        ] {
            assert_eq!(
                signing_key_change(Some(&unchecked), &new).as_deref(),
                Some("signed (not checked)"),
                "{new:?}"
            );
        }
        assert_eq!(
            signing_key_change(Some(&unchecked), &sig(S::Unchecked, None)),
            None
        );
    }

    /// A signed app whose update cannot be checked (GnuPG missing) is not
    /// waved through: SAM cannot tell whether the key changed.
    #[test]
    fn an_update_that_cannot_be_checked_needs_consent_after_a_valid_signature() {
        use super::signature_unconfirmed;
        let valid = sig(S::Valid, Some("AAAA"));
        assert!(
            signature_unconfirmed(Some(&valid), &sig(S::Unchecked, None)).is_some(),
            "valid before, unchecked now"
        );
        assert_eq!(
            signature_unconfirmed(Some(&valid), &sig(S::Valid, Some("AAAA"))),
            None,
            "checked and the same"
        );
        assert_eq!(
            signature_unconfirmed(Some(&sig(S::Unsigned, None)), &sig(S::Unchecked, None)),
            None,
            "never signed before: nothing to confirm"
        );
        assert_eq!(
            signature_unconfirmed(Some(&sig(S::Unchecked, None)), &sig(S::Unchecked, None)),
            None,
            "never checked before"
        );
        assert_eq!(signature_unconfirmed(None, &sig(S::Unchecked, None)), None);
    }

    /// The same key on both versions, but one signing time unknown (a record
    /// from before SAM kept the time, or a time gpgv did not report): SAM
    /// cannot tell whether the update is older. Both times known, another
    /// key, an unsigned, unchecked or bad file, or no earlier signature is
    /// not this case (review B2 S6, R94).
    #[test]
    fn a_signing_time_that_cannot_be_read_is_noticed() {
        use super::signing_time_unknown;
        let at = |state: S, fp: Option<&str>, t: Option<i64>| SignatureInfo {
            signed_at: t,
            ..sig(state, fp)
        };
        let timed = at(S::Valid, Some("A"), Some(2_000));
        let untimed = at(S::Valid, Some("A"), None);
        assert!(
            signing_time_unknown(Some(&untimed), &at(S::Valid, Some("A"), Some(1_000))),
            "a record without a time"
        );
        assert!(
            signing_time_unknown(Some(&timed), &untimed),
            "a new file without a time"
        );
        assert!(signing_time_unknown(Some(&untimed), &untimed), "neither");
        for (old, new) in [
            (&timed, at(S::Valid, Some("A"), Some(1_000))),
            (&untimed, at(S::Valid, Some("B"), None)),
            (&untimed, at(S::Valid, None, None)),
            (&untimed, at(S::Unchecked, None, None)),
            (&untimed, at(S::Invalid, Some("A"), None)),
            (&untimed, at(S::Unsigned, None, None)),
            (&at(S::Valid, None, None), at(S::Valid, None, None)),
            (&at(S::Invalid, Some("A"), None), untimed.clone()),
            (&at(S::Unchecked, None, None), untimed.clone()),
        ] {
            assert!(!signing_time_unknown(Some(old), &new), "{old:?} {new:?}");
        }
        assert!(
            !signing_time_unknown(None, &untimed),
            "no earlier signature"
        );
    }
}

#[cfg(test)]
mod below_tests {
    use super::{below, Proc};

    /// The processes below an app's sandbox are its children and their
    /// children, and nothing else: quitting asks only those (mutation run
    /// 2026-11-24: the walk could take every other process instead, so
    /// stopping one app would have asked other sandboxes to quit).
    #[test]
    fn only_the_processes_below_a_sandbox_are_its_own() {
        let p = |pid, ppid| Proc {
            pid,
            ppid,
            start: 0,
        };
        // 10 is the sandbox: 11 and 12 its children, 13 a grandchild;
        // 20 and 21 another sandbox, 1 the system.
        let procs = [
            p(1, 0),
            p(10, 1),
            p(11, 10),
            p(12, 10),
            p(13, 11),
            p(20, 1),
            p(21, 20),
        ];
        let mut got: Vec<u32> = below(&procs, 10).iter().map(|c| c.pid).collect();
        got.sort_unstable();
        assert_eq!(got, [11, 12, 13]);
        assert!(below(&procs, 13).is_empty(), "no children, nothing below");
        // Reused process numbers can make a loop: the walk still ends.
        let looped = [p(40, 41), p(41, 40)];
        assert_eq!(below(&looped, 40).len(), 2);
    }
}

#[cfg(test)]
mod quit_tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
    use super::ask_to_quit;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Review 2026-11-23 F3: asking an app to quit reaches the app's own
    /// processes, also one whose program is called `bwrap`, and nothing of
    /// SAM's: not the program the launcher started (here a stand-in for
    /// pasta that quits on SIGTERM, which would take the sandbox down at
    /// once), not a helper beside the sandbox (as the sound relay).
    #[test]
    fn only_the_apps_own_processes_are_asked_to_quit() {
        let host = sam_core::HostInfo::probe();
        if host.tools.bwrap.is_none() || crate::doctor::bwrap_functional(&host).is_err() {
            crate::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let d = t.path().display().to_string();
        // The app's program file is named bwrap, so its process is too.
        std::fs::copy("/bin/sh", t.path().join("bwrap")).unwrap();
        let mut helper = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "trap 'touch {d}/helper-asked; exit' TERM; while :; do sleep 0.1; done"
            ))
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let app = format!(
            "trap 'echo saved > {d}/saved; exit 0' TERM; touch {d}/ready; while :; do sleep 0.1; done"
        );
        let mut root = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "trap 'touch {d}/root-asked; exit' TERM; \
                 bwrap --unshare-user --unshare-pid --die-with-parent --ro-bind / / \
                 --dev /dev --proc /proc --bind {d} {d} -- {d}/bwrap -c \"$0\" & wait",
            ))
            .arg(&app)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let wait_for = |name: &str| {
            let end = Instant::now() + Duration::from_secs(10);
            while Instant::now() < end {
                if t.path().join(name).exists() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        };
        assert!(wait_for("ready"), "the app did not start");
        ask_to_quit(std::process::id(), root.id());
        let saved = wait_for("saved");
        std::thread::sleep(Duration::from_millis(300));
        let root_asked = t.path().join("root-asked").exists();
        let helper_asked = t.path().join("helper-asked").exists();
        // A signal that reached the helper before its trap was set ends it
        // without a mark: it must still run, as the later launch in
        // stop.rs's closing test.
        let helper_runs = helper.try_wait().unwrap().is_none();
        for c in [&mut helper, &mut root] {
            let _ = c.kill();
            let _ = c.wait();
        }
        assert!(saved, "the app was not asked to quit");
        assert!(!root_asked, "the program the launcher started was asked");
        assert!(!helper_asked, "a helper beside the sandbox was asked");
        assert!(helper_runs, "a helper beside the sandbox was ended");
    }
}

#[cfg(test)]
mod runner_tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
    use super::{holds_open, pidfd_open, Act, Runner};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// A process that holds `file` open (as its input), as a runner holds
    /// its launch's lock; `locked`: also locked, as while its launch runs.
    fn holder(file: &std::path::Path, locked: bool) -> Child {
        use std::os::fd::AsRawFd;
        let f = std::fs::File::open(file).unwrap();
        if locked {
            // SAFETY: `f` is an open file; flock only takes its descriptor.
            assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
        }
        Command::new("sh")
            .arg("-c")
            .arg("while :; do sleep 0.1; done")
            .stdin(Stdio::from(f))
            .spawn()
            .unwrap()
    }

    /// `f` within five seconds.
    fn soon(f: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// A process is taken as a launch's runner only while it holds that
    /// launch's lock open (review B2 S6, R85).
    #[test]
    fn a_runner_is_taken_only_while_it_holds_its_launchs_lock() {
        let t = tempfile::tempdir().unwrap();
        let (lock, other) = (t.path().join("running.lock"), t.path().join("other.lock"));
        std::fs::write(&lock, "").unwrap();
        std::fs::write(&other, "").unwrap();
        let mut child = holder(&lock, true);
        let held = soon(|| Runner::holding(child.id(), &lock).is_some());
        let not_held = Runner::holding(child.id(), &other).is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(held, "the process holding the lock was not taken");
        assert!(not_held, "a process without the lock was taken");
        assert!(
            Runner::holding(child.id(), &lock).is_none(),
            "a process that has ended was taken"
        );
    }

    /// A runner signalled through its pidfd counts as ended as soon as it
    /// has ended, also before its parent has collected it, as the window
    /// or the command line may be (review B2 S6, R85).
    #[test]
    fn a_closed_runner_counts_as_ended_before_it_is_collected() {
        if !crate::contracts::isolated_only("signalling processes by number") {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let lock = t.path().join("running.lock");
        std::fs::write(&lock, "").unwrap();
        let mut child = holder(&lock, true);
        assert!(soon(|| Runner::holding(child.id(), &lock).is_some()));
        let runner = Runner::holding(child.id(), &lock).unwrap();
        assert!(
            runner.fd.is_some(),
            "no pidfd: SAM needs Linux 5.3 or later for this test"
        );
        let running = !runner.exited();
        runner.signal(libc::SIGKILL);
        let ended = soon(|| runner.exited());
        // Collected only now, after the checks.
        let _ = child.kill();
        let _ = child.wait();
        assert!(running, "a running runner counted as ended");
        assert!(ended, "an ended runner was still waited for");
    }

    /// Without pidfds (Linux before 5.3) a runner is signalled only while
    /// it still holds its launch's lock, checked right before each signal,
    /// and counts as ended once it holds it no more (review B2 S6, R85).
    #[test]
    fn without_a_pidfd_a_runner_is_signalled_only_while_it_holds_its_lock() {
        if !crate::contracts::isolated_only("signalling processes by number") {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let (lock, other) = (t.path().join("running.lock"), t.path().join("other.lock"));
        std::fs::write(&lock, "").unwrap();
        std::fs::write(&other, "").unwrap();
        let mut child = holder(&lock, true);
        assert!(soon(|| Runner::holding(child.id(), &lock).is_some()));
        let pid = child.id();
        // Another launch's lock, held here: that launch runs, but not in
        // the child (as when the number now names another process).
        let held_elsewhere = std::fs::File::open(&other).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&held_elsewhere);
        // SAFETY: an open file; flock only takes its descriptor.
        let locked = unsafe { libc::flock(fd, libc::LOCK_EX) };
        assert_eq!(locked, 0);
        let elsewhere = Runner {
            pid,
            lock: other,
            fd: None,
        };
        elsewhere.signal(libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(300));
        let spared = child.try_wait().unwrap().is_none();
        drop(held_elsewhere);
        let runner = Runner {
            pid,
            lock,
            fd: None,
        };
        let running = !runner.exited();
        runner.signal(libc::SIGKILL);
        let ended = soon(|| runner.exited());
        let _ = child.kill();
        let _ = child.wait();
        assert!(spared, "a process without the lock was signalled");
        assert!(running, "a runner holding its lock counted as ended");
        assert!(ended, "an ended runner was still waited for");
    }

    /// A runner whose launch has ended (its lock is free) while its program
    /// lives on, as a launch run inside SAM's tests or `sam-jail bench`,
    /// counts as done and is never signalled: closing would otherwise wait
    /// for the program that asked and then end it (review B2 S6, R85).
    #[test]
    fn a_program_whose_launch_has_ended_is_neither_waited_for_nor_signalled() {
        if !crate::contracts::isolated_only("signalling processes by number") {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let lock = t.path().join("running.lock");
        std::fs::write(&lock, "").unwrap();
        let mut child = holder(&lock, false);
        assert!(soon(|| Runner::holding(child.id(), &lock).is_some()));
        let runner = Runner::holding(child.id(), &lock).unwrap();
        let done = runner.launch_ended();
        runner.signal(libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(300));
        let spared = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(done, "a program whose launch ended was waited for");
        assert!(spared, "a program whose launch ended was signalled");
    }

    /// A runner that is SAM's own program (a launch run inside it, as in
    /// SAM's tests) is never signalled: its launch is asked to end instead.
    /// The program that started SAM is never signalled either. Checked on
    /// the decision, so a missing guard fails here instead of ending this
    /// test program (review B2 S6, R85).
    #[test]
    fn sams_own_program_and_its_parent_are_never_signalled() {
        use std::os::fd::AsRawFd;
        let t = tempfile::tempdir().unwrap();
        let lock = t.path().join("running.lock");
        // This program holds the launch's lock, as an in-process launch does.
        let held = std::fs::File::create(&lock).unwrap();
        // SAFETY: an open file; flock only takes its descriptor.
        let locked = unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) };
        assert_eq!(locked, 0);
        let own = Runner::holding(std::process::id(), &lock).expect("this program holds the lock");
        assert_eq!(
            own.act(),
            Act::EndOwnLaunch,
            "SAM's own program would be signalled"
        );
        let parent = std::os::unix::process::parent_id();
        let fd = pidfd_open(parent).ok();
        assert!(
            fd.is_some(),
            "no pidfd: SAM needs Linux 5.3 or later for this test"
        );
        let starter = Runner {
            pid: parent,
            lock: lock.clone(),
            fd,
        };
        assert_eq!(
            starter.act(),
            Act::Nothing,
            "the program that started SAM would be signalled"
        );
        drop(held);
    }

    /// A launch's lock reached through a link is never taken as held, nor
    /// as held open by a runner: a planted link must not make another
    /// process's file count as a running launch (review B2 S6, R85).
    #[test]
    fn a_lock_reached_through_a_link_is_never_taken() {
        let t = tempfile::tempdir().unwrap();
        let lock = t.path().join("elsewhere.lock");
        std::fs::write(&lock, "").unwrap();
        let link = t.path().join("running.lock");
        std::os::unix::fs::symlink(&lock, &link).unwrap();
        let mut child = holder(&lock, true);
        let real = soon(|| holds_open(child.id(), &lock) && crate::launch::lock_held(&lock));
        let through_link = holds_open(child.id(), &link) || crate::launch::lock_held(&link);
        let _ = child.kill();
        let _ = child.wait();
        assert!(real, "the stand-in did not hold the lock");
        assert!(!through_link, "a lock reached through a link was taken");
    }
}
