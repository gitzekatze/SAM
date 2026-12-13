// SPDX-License-Identifier: GPL-3.0-or-later
//! The sandbox check's probe. SAM starts an app's exact sandbox (same
//! Bubblewrap command, Landlock, syscall filter, D-Bus filter, network), but
//! the helper runs these checks instead of the app, after every layer is in
//! place, and prints the results. Every check is harmless: nothing is
//! written, and whether the app can write a folder or file is first asked
//! of the kernel without writing ([`writable`]); a folder the kernel lets
//! the app write gets an invisible O_TMPFILE file, since that answer does
//! not ask Landlock, and only where the kernel's answer cannot tell, a
//! file is opened for writing without making, shortening or changing it.
//! No network traffic leaves the computer.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// What the check should find, computed outside the sandbox from the
/// settings and from what this computer has.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbePlan {
    pub checks: Vec<ProbeCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeCheck {
    pub id: String,
    /// Settings group, as in the GUI ("Files", "Network", …).
    pub group: String,
    pub title: String,
    pub test: ProbeTest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// The real folder is not visible (absent, or only an empty private one).
    Hidden,
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeTest {
    /// A host folder or file: `host_id` is its (device, inode) on the host,
    /// which a bind mount keeps, so the probe can tell the real folder from
    /// an empty private one with the same name. A folder is read by listing
    /// it and written by an invisible new file in it; a file is read by
    /// opening it and written by [`file_writable`].
    Folder {
        path: PathBuf,
        host_id: Option<(u64, u64)>,
        expect: Access,
    },
    /// A file or folder of the computer is at most read-only: not there,
    /// another object at its name, or there and not writable (SAM's
    /// programs, which no app may change).
    Locked {
        path: PathBuf,
        host_id: Option<(u64, u64)>,
    },
    /// A file or socket is present / absent.
    Present {
        path: PathBuf,
        expect: bool,
    },
    /// A file exists but cannot be read.
    Unreadable {
        path: PathBuf,
    },
    /// Whatever is at this place cannot be written, judged by the one
    /// measure every probe of a folder or file takes ([`find`]).
    NotWritable {
        path: PathBuf,
    },
    /// An environment variable: `None` = must be unset.
    Env {
        name: String,
        expect: Option<String>,
    },
    /// The Wayland socket named by $WAYLAND_DISPLAY.
    Wayland {
        expect: bool,
    },
    /// An X11 socket and $DISPLAY.
    X11 {
        expect: bool,
    },
    /// An abstract UNIX socket of the host (a name, not a file, e.g. the X
    /// server's `@/tmp/.X11-unix/X0`) answers a connection. Abstract
    /// sockets live in the network namespace, so an app that shares the
    /// host's can reach them unless Landlock fences them (review K-1).
    AbstractSocket {
        name: String,
        expect: bool,
    },
    /// The PulseAudio socket in $XDG_RUNTIME_DIR.
    Audio {
        expect: bool,
    },
    /// The raw PipeWire socket in $XDG_RUNTIME_DIR.
    PipeWire {
        expect: bool,
    },
    /// Only the loopback interface and no default route.
    NoNetwork,
    /// A default route exists (full network).
    Network,
    /// TCP connection to 127.0.0.1:port succeeds / fails.
    LocalPort {
        port: u16,
        expect: bool,
    },
    /// The session bus: `None` = no session bus at all.
    SessionBus {
        expect: bool,
    },
    /// A name on the session bus is reachable / hidden.
    BusName {
        name: String,
        expect: bool,
    },
    NoNewPrivileges,
    NoCapabilities,
    /// Own process list (PID namespace).
    OwnProcesses,
    /// Creating a user namespace is blocked (or allowed).
    UserNamespaces {
        blocked: bool,
    },
    /// The baseline syscall filter blocks keyring syscalls.
    SyscallFilter {
        active: bool,
    },
    /// Typing into the terminal (TIOCSTI) is refused by the syscall filter.
    NoTerminalInjection {
        active: bool,
    },
    /// The kernel-level write protection reported by the helper.
    Landlock {
        expect: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub group: String,
    pub title: String,
    /// `Some(true)` passed, `Some(false)` failed, `None` could not be checked.
    pub ok: Option<bool>,
    /// What the probe found, in plain words.
    pub observed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbeReport {
    pub results: Vec<ProbeResult>,
    /// The helper's enforcement line ("landlock: fully enforced; …").
    pub enforcement: String,
}

impl ProbeReport {
    pub fn passed(&self) -> usize {
        self.results.iter().filter(|r| r.ok == Some(true)).count()
    }
    pub fn failed(&self) -> Vec<&ProbeResult> {
        self.results
            .iter()
            .filter(|r| r.ok == Some(false))
            .collect()
    }
}

/// Marker the helper prints before the JSON report.
pub const REPORT_MARKER: &str = "SAM-PROBE-REPORT:";

/// Runs the plan inside the sandbox. Checks that change the process itself
/// (user namespaces) run last.
pub fn run(plan: &ProbePlan, enforcement: &str) -> ProbeReport {
    let mut checks: Vec<&ProbeCheck> = plan.checks.iter().collect();
    checks.sort_by_key(|c| matches!(c.test, ProbeTest::UserNamespaces { .. }));
    let results = checks
        .into_iter()
        .map(|c| {
            let (ok, observed) = check(&c.test, enforcement);
            ProbeResult {
                id: c.id.clone(),
                group: c.group.clone(),
                title: c.title.clone(),
                ok,
                observed,
            }
        })
        .collect();
    ProbeReport {
        results,
        enforcement: enforcement.to_string(),
    }
}

fn pass(s: impl Into<String>) -> (Option<bool>, String) {
    (Some(true), s.into())
}
fn fail(s: impl Into<String>) -> (Option<bool>, String) {
    (Some(false), s.into())
}
fn skip(s: impl Into<String>) -> (Option<bool>, String) {
    (None, s.into())
}

/// (device, inode) of a path, following symlinks.
pub fn identity(p: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

/// Can a new file be created in `dir`? Uses an unnamed O_TMPFILE file that
/// disappears when closed, so nothing ever shows up in the folder. On a
/// file system without O_TMPFILE, `kernel_yes` (the kernel already said
/// the place may be written, where the check expects that) is the answer
/// instead of a visible file ([`after_tmpfile`]).
fn can_create_in(dir: &Path, kernel_yes: bool) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a NUL-terminated path; the returned descriptor is checked and closed below.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC,
            0o600,
        )
    };
    let made = if fd >= 0 {
        // SAFETY: the descriptor opened above is closed exactly once here.
        unsafe { libc::close(fd) };
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    };
    after_tmpfile(made, kernel_yes, || {
        // A hidden file, removed at once.
        let probe = dir.join(format!(".sam-check-{}", std::process::id()));
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .is_ok();
        if made {
            let _ = std::fs::remove_file(&probe);
        }
        made
    })
}

/// [`can_create_in`]'s answer for the result of its O_TMPFILE try (`Err`:
/// the error number). Made: writable. Refused: not writable, also where
/// the mount and the mode allow it and only Landlock refuses, which the
/// kernel's yes leaves out (review of PR 213, M3). A file system without
/// O_TMPFILE (`EOPNOTSUPP`, `EISDIR`): the kernel's yes where the check
/// expects the place writable (`kernel_yes`), so a correct sandbox makes
/// no visible file there; otherwise a hidden file made and removed at
/// once (`visible_try`).
fn after_tmpfile(
    made: Result<(), i32>,
    kernel_yes: bool,
    visible_try: impl FnOnce() -> bool,
) -> bool {
    match made {
        Ok(()) => true,
        Err(libc::EOPNOTSUPP | libc::EISDIR) => kernel_yes || visible_try(),
        Err(_) => false,
    }
}

/// Could the app change the folder (`dir`) or file at `path`, where the
/// check expects it writable or not (`expected`)? A folder or file the
/// app owns on a writable mount counts as writable even where its mode
/// refuses writing, since the app could change the mode (review of PR
/// 213, S2): a place and one of SAM's programs alike (the owner's
/// decision on review O1 takes this stricter measure for SAM's programs
/// too, where the spec's section 7 counted a refusal by the mode as
/// read-only). Asked of the kernel without writing where that tells
/// (review of PR 213, S1), so a correct sandbox opens no file for
/// writing, and no program watching a file sees it written: a read-only
/// mount, and a refusal by the mode, an access list or the read-only flag
/// of the mount (`faccessat`), mean not writable; for a file the check
/// expects writable, the kernel's yes settles it. The kernel's yes does
/// not ask Landlock, so a folder gets an invisible file wherever the
/// kernel says yes ([`can_create_in`]): one the mount shows writable and
/// only Landlock refuses is found not writable (review of PR 213, M3). A
/// file is opened for writing ([`file_writable`]) only where the check
/// expects it not writable and the kernel says yes, or where the kernel's
/// answer tells nothing (`ETXTBSY`, `EPERM`, a filter): there Landlock
/// may still refuse, or the check is about to report a failure.
fn writable(path: &Path, dir: bool, expected: bool) -> bool {
    decide_writable(
        on_read_only_mount(path),
        access_for_writing(path),
        expected,
        owned_by_this_process(path),
        dir,
        |kernel_yes| match dir {
            true => can_create_in(path, kernel_yes),
            false => file_writable(path),
        },
    )
}

/// [`writable`]'s answer from the mount (`read_only_mount`: `None` where
/// it cannot be read), the kernel's answer to `faccessat` (`Err`: the
/// error number), whether the check expects the place writable
/// (`expected`), whether the app owns it (`owned`) and whether it is a
/// folder (`folder`), with `try_it` run only where these cannot tell. A
/// folder the check expects writable is tried even after the kernel's
/// yes, which does not ask Landlock; `try_it` is told that yes
/// (`kernel_yes`) for a file system without O_TMPFILE ([`after_tmpfile`]).
fn decide_writable(
    read_only_mount: Option<bool>,
    access: Result<(), i32>,
    expected: bool,
    owned: bool,
    folder: bool,
    try_it: impl FnOnce(bool) -> bool,
) -> bool {
    if read_only_mount == Some(true) {
        return false;
    }
    match access {
        Err(libc::EROFS) => false,
        // Refused by the mode or an access list: the app may still change
        // the mode of what it owns on a writable mount.
        Err(libc::EACCES) => owned && read_only_mount == Some(false),
        Ok(()) if expected && !folder => true,
        Ok(()) => try_it(expected),
        _ => try_it(false),
    }
}

/// The kernel's answer whether this process may write `path`
/// (`faccessat` with `W_OK` and the effective ids; `Err`: the error
/// number). It writes nothing and opens nothing.
fn access_for_writing(path: &Path) -> Result<(), i32> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return Err(libc::EINVAL);
    };
    // SAFETY: `c` is a NUL-terminated path that lives for the call;
    // faccessat only reads it.
    let r = unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::W_OK, libc::AT_EACCESS) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// Whether this process owns `path` (links followed), so it could change
/// its mode: the app inside the sandbox, the person where SAM plans the
/// check.
fn owned_by_this_process(path: &Path) -> bool {
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    std::fs::metadata(path).is_ok_and(|m| m.uid() == me)
}

/// Whether the person may write the folder or file at `path` outside the
/// sandbox, judged where SAM plans the check, without writing or opening
/// anything (the owner's decision on review O1 of PR 213: the check never
/// expects more than the person may do there, [`crate::file_checks`]).
pub(crate) fn person_can_write(path: &Path) -> bool {
    outside_writable(
        on_read_only_mount(path),
        access_for_writing(path),
        owned_by_this_process(path),
    )
}

/// [`person_can_write`]'s answer from the mount (`read_only_mount`:
/// `None` where it cannot be read), the kernel's answer to `faccessat`
/// (`Err`: the error number) and whether the person owns the place
/// (`owned`): a read-only mount, and a refusal by the read-only flag of
/// the mount (`EROFS`), the immutable flag (`EPERM`), the mode or an
/// access list (`EACCES`), mean no, except that a place the person owns
/// on a writable mount counts as writable where its mode refuses, since
/// they could change the mode, as inside the sandbox ([`writable`]). An
/// answer that tells nothing (a place that is gone, a name the kernel
/// cannot take) means yes, so the check's expectation stays as it was.
fn outside_writable(read_only_mount: Option<bool>, access: Result<(), i32>, owned: bool) -> bool {
    if read_only_mount == Some(true) {
        return false;
    }
    match access {
        Ok(()) => true,
        Err(libc::EACCES) => owned && read_only_mount == Some(false),
        Err(libc::EROFS | libc::EPERM) => false,
        Err(_) => true,
    }
}

/// Could the app change the file at `path`? It is opened for writing alone
/// and at its end (`O_WRONLY | O_APPEND`: nothing is made, shortened or
/// written; a file that may only grow, `chattr +a`, is found writable too)
/// and closed at once. A refusal of a read-only mount (`EROFS`), of the
/// file's mode or a kernel layer (`EACCES`, `EPERM`), or any other
/// refusal: not writable. A refusal because a program runs from the file
/// (`ETXTBSY`) proves nothing, since the kernel checks that before a
/// read-only mount: then the mount the file lies on decides
/// ([`writable_after`]).
pub(crate) fn file_writable(path: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path);
    writable_after(
        opened.map(drop).map_err(|e| e.raw_os_error().unwrap_or(0)),
        || on_read_only_mount(path),
    )
}

/// [`file_writable`]'s answer for the result of its open (`Err`: the
/// error number), with `read_only_mount` asked only after `ETXTBSY`.
fn writable_after(opened: Result<(), i32>, read_only_mount: impl FnOnce() -> Option<bool>) -> bool {
    match opened {
        Ok(()) => true,
        // A mount that cannot be read counts as writable: a failure
        // reported, never a pass the probe could not see.
        Err(libc::ETXTBSY) => read_only_mount() != Some(true),
        Err(_) => false,
    }
}

/// Whether `path` lies on a mount that is read-only (`statvfs`'s
/// `ST_RDONLY`, which a read-only bind mount sets); `None` where that
/// cannot be read.
fn on_read_only_mount(path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c` is a NUL-terminated path and `st` a zeroed, writable
    // statvfs that statvfs fills in; both live for the call.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(c.as_ptr(), &mut st) == 0).then_some(st.f_flag & libc::ST_RDONLY != 0)
    }
}

/// What the probe finds at `path`: whether anything is there, whether it
/// is the computer's object `host_id` (`None`: any object counts), and,
/// for that object, whether the app can read and write it. Only a folder
/// or a file is opened, never a device, a pipe or a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) there: bool,
    pub(crate) real: bool,
    pub(crate) readable: bool,
    pub(crate) writable: bool,
}

/// A probe's place, the object it looks for there (`None`: whatever is
/// there), and the most it lets through there when it passes ([`bound`]).
pub(crate) type Bound<'a> = (&'a Path, Option<(u64, u64)>, Access);

/// The place a probe of a folder or file looks at, the object of the
/// computer it looks for there (`None`: whatever is there), and the most
/// it lets through there when it passes: a folder probe what it expects,
/// a probe that a place is at most read-only (`Locked`, `NotWritable`)
/// read-only. `None` for every other probe. The one source for what each
/// such probe proves, for [`find`] and for the check's de-duplication
/// ([`crate::place_checks`]). Every kind is named, so a new one must be
/// sorted in here (review of PR 213, N18).
pub(crate) fn bound(t: &ProbeTest) -> Option<Bound<'_>> {
    match t {
        ProbeTest::Folder {
            path,
            host_id,
            expect,
        } => Some((path, *host_id, *expect)),
        ProbeTest::Locked { path, host_id } => Some((path, *host_id, Access::ReadOnly)),
        ProbeTest::NotWritable { path } => Some((path, None, Access::ReadOnly)),
        ProbeTest::Present { .. }
        | ProbeTest::Unreadable { .. }
        | ProbeTest::Env { .. }
        | ProbeTest::Wayland { .. }
        | ProbeTest::X11 { .. }
        | ProbeTest::AbstractSocket { .. }
        | ProbeTest::Audio { .. }
        | ProbeTest::PipeWire { .. }
        | ProbeTest::NoNetwork
        | ProbeTest::Network
        | ProbeTest::LocalPort { .. }
        | ProbeTest::SessionBus { .. }
        | ProbeTest::BusName { .. }
        | ProbeTest::NoNewPrivileges
        | ProbeTest::NoCapabilities
        | ProbeTest::OwnProcesses
        | ProbeTest::UserNamespaces { .. }
        | ProbeTest::SyscallFilter { .. }
        | ProbeTest::NoTerminalInjection { .. }
        | ProbeTest::Landlock { .. } => None,
    }
}

/// What the probe `t` of a folder or file finds at its place, by the one
/// measure every such probe takes ([`look`], [`writable`]: the mount's
/// read-only flag, the kernel's answer, the rule for places the app owns,
/// and an invisible file or an open where the kernel's yes cannot tell).
/// No kind of probe judges writing by a measure of its own (review of PR
/// 213, M4: the probe that `~/.config/autostart` cannot be written only
/// tried an invisible file, so a folder the app owns whose mode refused
/// it passed, and the check left out the stricter probe of the same
/// place).
fn find(t: &ProbeTest) -> Option<Found> {
    let (path, host_id, most) = bound(t)?;
    Some(look(path, host_id, most == Access::ReadWrite))
}

/// Whether the probe `t` of a folder or file passes on what it found at
/// its place (`found`, from [`find`]): hidden where the object is not
/// there, read-only where it can be read and not written, writable where
/// it can be written, at most read-only where it cannot be written. False
/// for every other probe, which [`check`] decides on its own. Every kind
/// is named, so a new one must be sorted in here (review of PR 213, N18).
pub(crate) fn passes(t: &ProbeTest, found: &Found) -> bool {
    match t {
        ProbeTest::Folder { expect, .. } => match expect {
            Access::Hidden => !found.real,
            Access::ReadOnly => found.readable && !found.writable,
            Access::ReadWrite => found.writable,
        },
        ProbeTest::Locked { .. } | ProbeTest::NotWritable { .. } => !found.writable,
        ProbeTest::Present { .. }
        | ProbeTest::Unreadable { .. }
        | ProbeTest::Env { .. }
        | ProbeTest::Wayland { .. }
        | ProbeTest::X11 { .. }
        | ProbeTest::AbstractSocket { .. }
        | ProbeTest::Audio { .. }
        | ProbeTest::PipeWire { .. }
        | ProbeTest::NoNetwork
        | ProbeTest::Network
        | ProbeTest::LocalPort { .. }
        | ProbeTest::SessionBus { .. }
        | ProbeTest::BusName { .. }
        | ProbeTest::NoNewPrivileges
        | ProbeTest::NoCapabilities
        | ProbeTest::OwnProcesses
        | ProbeTest::UserNamespaces { .. }
        | ProbeTest::SyscallFilter { .. }
        | ProbeTest::NoTerminalInjection { .. }
        | ProbeTest::Landlock { .. } => false,
    }
}

/// `expected`: whether the check expects the object writable
/// ([`writable`]).
fn look(path: &Path, host_id: Option<(u64, u64)>, expected: bool) -> Found {
    let meta = std::fs::metadata(path).ok();
    let here = meta.as_ref().map(|m| (m.dev(), m.ino()));
    let real = match (here, host_id) {
        (Some(a), Some(b)) => a == b,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let (readable, writable) = match meta {
        Some(m) if real && m.is_dir() => (
            std::fs::read_dir(path).is_ok(),
            writable(path, true, expected),
        ),
        Some(m) if real && m.is_file() => {
            use std::os::unix::fs::OpenOptionsExt;
            let readable = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
                .is_ok();
            (readable, writable(path, false, expected))
        }
        _ => (false, false),
    };
    Found {
        there: here.is_some(),
        real,
        readable,
        writable,
    }
}

impl Found {
    /// What the probe found, in plain words (marked for translation; the
    /// report is translated outside the sandbox).
    fn seen(&self) -> &'static str {
        match (self.real, self.readable, self.writable) {
            (false, _, _) if self.there => sam_core::i18n::n_("only an empty private folder"),
            (false, _, _) => sam_core::i18n::n_("not visible"),
            (true, _, true) => sam_core::i18n::n_("can read and write"),
            (true, true, false) => sam_core::i18n::n_("can read, cannot write"),
            (true, false, false) => sam_core::i18n::n_("visible, cannot read"),
        }
    }
}

fn check(t: &ProbeTest, enforcement: &str) -> (Option<bool>, String) {
    match t {
        // The probes of a folder or file: one measure ([`find`]), each
        // kind's verdict on it ([`passes`]).
        ProbeTest::Folder { .. } | ProbeTest::Locked { .. } | ProbeTest::NotWritable { .. } => {
            // [`bound`] names a place for each of these kinds.
            let Some(found) = find(t) else {
                return skip("unknown");
            };
            let ok = passes(t, &found);
            let seen = match (t, ok) {
                (ProbeTest::NotWritable { .. }, true) => sam_core::i18n::n_("cannot be written"),
                (ProbeTest::NotWritable { .. }, false) => sam_core::i18n::n_("can be written"),
                _ => found.seen(),
            };
            (Some(ok), seen.to_string())
        }
        ProbeTest::Present { path, expect } => {
            let there = std::fs::symlink_metadata(path).is_ok();
            let seen = if there { "present" } else { "absent" };
            (Some(there == *expect), seen.into())
        }
        ProbeTest::Unreadable { path } => match std::fs::File::open(path) {
            Ok(_) => fail("can be read"),
            Err(_) => pass("cannot be read"),
        },
        ProbeTest::Env { name, expect } => {
            let v = std::env::var(name).ok();
            match (expect, &v) {
                (None, None) => pass("not set"),
                (None, Some(_)) => fail("set"),
                (Some(e), Some(v)) if e == v => pass("set as expected"),
                (Some(_), Some(_)) => fail("set to a different value"),
                (Some(_), None) => fail("not set"),
            }
        }
        ProbeTest::Wayland { expect } => {
            let sock = std::env::var("WAYLAND_DISPLAY").ok().and_then(|d| {
                std::env::var("XDG_RUNTIME_DIR")
                    .ok()
                    .map(|r| Path::new(&r).join(d))
            });
            let there = sock.is_some_and(|s| s.exists());
            (
                Some(there == *expect),
                if there {
                    sam_core::i18n::n_("connected").into()
                } else {
                    sam_core::i18n::n_("no Wayland socket").to_string()
                },
            )
        }
        ProbeTest::X11 { expect } => {
            let there = std::env::var("DISPLAY").is_ok()
                && std::fs::read_dir("/tmp/.X11-unix").is_ok_and(|mut d| d.next().is_some());
            (
                Some(there == *expect),
                if there {
                    "X11 socket present".into()
                } else {
                    "no X11 socket".to_string()
                },
            )
        }
        ProbeTest::AbstractSocket { name, expect } => {
            use std::os::linux::net::SocketAddrExt;
            let there = match std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()) {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "way out: an abstract Unix socket"
                )]
                Ok(a) => std::os::unix::net::UnixStream::connect_addr(&a).is_ok(),
                Err(_) => false,
            };
            (
                Some(there == *expect),
                if there {
                    sam_core::i18n::n_("reachable").into()
                } else {
                    sam_core::i18n::n_("not reachable").to_string()
                },
            )
        }
        ProbeTest::Audio { expect } => {
            let rt = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
            let there = Path::new(&rt).join("pulse/native").exists();
            (
                Some(there == *expect),
                if there {
                    sam_core::i18n::n_("sound socket present").into()
                } else {
                    sam_core::i18n::n_("no sound socket").to_string()
                },
            )
        }
        ProbeTest::PipeWire { expect } => {
            let rt = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
            let there = Path::new(&rt).join("pipewire-0").exists();
            (
                Some(there == *expect),
                if there {
                    sam_core::i18n::n_("PipeWire socket present").into()
                } else {
                    sam_core::i18n::n_("no PipeWire socket").to_string()
                },
            )
        }
        ProbeTest::NoNetwork | ProbeTest::Network => {
            let ifaces = interfaces();
            let route = has_default_route();
            let seen = format!(
                "interfaces: {}; {}",
                ifaces.join(", "),
                if route {
                    sam_core::i18n::n_("default route")
                } else {
                    sam_core::i18n::n_("no default route")
                }
            );
            let ok = match t {
                ProbeTest::NoNetwork => !route && ifaces.iter().all(|i| i == "lo"),
                _ => route,
            };
            (Some(ok), seen)
        }
        ProbeTest::LocalPort { port, expect } => {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
            #[expect(
                clippy::disallowed_methods,
                reason = "way out: a TCP connect to 127.0.0.1"
            )]
            let open = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok();
            (
                Some(open == *expect),
                if open {
                    sam_core::i18n::n_("reachable").into()
                } else {
                    sam_core::i18n::n_("not reachable").to_string()
                },
            )
        }
        ProbeTest::SessionBus { expect } => {
            let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
            let tried = addr
                .as_deref()
                .map(|a| crate::dbus_check::bus_answers(a, Duration::from_secs(5)));
            let works = matches!(tried, Some(Ok(true)));
            (
                Some(works == *expect),
                match tried {
                    Some(Ok(true)) => sam_core::i18n::n_("connected").into(),
                    Some(Ok(false)) => {
                        format!("{} (Hello refused)", sam_core::i18n::n_("no session bus"))
                    }
                    // Why the bus did not answer, so a failed check names
                    // the part (address, refusal, time-out).
                    Some(Err(e)) => format!("{} ({e:#})", sam_core::i18n::n_("no session bus")),
                    None => sam_core::i18n::n_("no session bus").to_string(),
                },
            )
        }
        ProbeTest::BusName { name, expect } => {
            let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") else {
                return skip("no session bus");
            };
            match crate::dbus_check::name_reachable(&addr, name, Duration::from_secs(2)) {
                Ok(r) => (
                    Some(r == *expect),
                    if r {
                        sam_core::i18n::n_("reachable").into()
                    } else {
                        sam_core::i18n::n_("hidden").to_string()
                    },
                ),
                Err(e) => skip(sam_core::i18n::trf(
                    "could not ask the bus: {error}",
                    &[("error", &e)],
                )),
            }
        }
        ProbeTest::NoNewPrivileges => match status_field("NoNewPrivs") {
            Some(v) if v == "1" => pass("cannot gain privileges"),
            Some(_) => fail("could gain privileges (setuid)"),
            None => skip("unknown"),
        },
        ProbeTest::NoCapabilities => match status_field("CapEff") {
            Some(v) if v.trim_start_matches('0').is_empty() => pass("none"),
            Some(v) => fail(format!("has capabilities ({v})")),
            None => skip("unknown"),
        },
        ProbeTest::OwnProcesses => {
            let n = std::fs::read_dir("/proc")
                .map(|d| {
                    d.flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .chars()
                                .all(|c| c.is_ascii_digit())
                        })
                        .count()
                })
                .unwrap_or(0);
            (Some(n > 0 && n < 20), format!("sees {n} process(es)"))
        }
        ProbeTest::UserNamespaces { blocked } => {
            // SAFETY: unshare takes a flag and changes only this probe process, which exits after the check.
            let r = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            let is_blocked = r != 0;
            (
                Some(is_blocked == *blocked),
                if is_blocked {
                    sam_core::i18n::n_("blocked").into()
                } else {
                    sam_core::i18n::n_("allowed").to_string()
                },
            )
        }
        ProbeTest::SyscallFilter { active } => {
            #[expect(
                clippy::disallowed_methods,
                reason = "way out: a syscall, keyctl, expected refused"
            )]
            // keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0):
            // the baseline filter answers EPERM.
            // SAFETY: keyctl is called with plain integers only (the probe expects it to be refused).
            let r = unsafe { libc::syscall(libc::SYS_keyctl, 0, -3, 0) };
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let filtered = r < 0 && e == libc::EPERM;
            (
                Some(filtered == *active),
                if filtered {
                    sam_core::i18n::n_("active").into()
                } else {
                    sam_core::i18n::n_("not active").to_string()
                },
            )
        }
        ProbeTest::NoTerminalInjection { active } => {
            // ioctl(0, TIOCSTI): the baseline filter answers EPERM before the
            // kernel looks at the descriptor.
            let c: u8 = 0;
            // SAFETY: `c` is a valid byte for TIOCSTI to read (the probe expects the call to be refused).
            let r = unsafe { libc::ioctl(0, libc::TIOCSTI, &c) };
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let blocked = r < 0 && e == libc::EPERM;
            (
                Some(blocked == *active),
                if blocked {
                    sam_core::i18n::n_("blocked").into()
                } else {
                    sam_core::i18n::n_("not blocked by the filter").to_string()
                },
            )
        }
        ProbeTest::Landlock { expect } => {
            let on = enforcement.contains("landlock: fully enforced")
                || enforcement.contains("landlock: partially enforced");
            (
                Some(on == *expect),
                if on {
                    sam_core::i18n::n_("active").into()
                } else {
                    sam_core::i18n::n_("not active").to_string()
                },
            )
        }
    }
}

fn interfaces() -> Vec<String> {
    std::fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next().map(|s| s.trim().to_string()))
        .collect()
}

/// A default route in /proc/net/route (IPv4) or /proc/net/ipv6_route.
pub fn has_default_route() -> bool {
    let v4 = std::fs::read_to_string("/proc/net/route")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .any(|l| l.split_whitespace().nth(1) == Some("00000000"));
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route")
        .unwrap_or_default()
        .lines()
        .any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 9
                && f[0] == "00000000000000000000000000000000"
                && f[1] == "00"
                && f[9] != "lo"
        });
    v4 || v6
}

fn status_field(name: &str) -> Option<String> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| {
            l.strip_prefix(&format!("{name}:"))
                .map(|v| v.trim().to_string())
        })
}

/// TCP ports something listens on, on the host (/proc/net/tcp{,6}).
pub fn listening_ports() -> Vec<u16> {
    let mut out = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for l in std::fs::read_to_string(f)
            .unwrap_or_default()
            .lines()
            .skip(1)
        {
            let cols: Vec<&str> = l.split_whitespace().collect();
            if cols.len() > 3 && cols[3] == "0A" {
                if let Some(port) = cols[1]
                    .rsplit(':')
                    .next()
                    .and_then(|p| u16::from_str_radix(p, 16).ok())
                {
                    out.push(port);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Folders of the computer that the tests of what the person may do
/// outside the sandbox grant as a folder of another user that only its
/// owner may write, in the order [`of_another_user`] tries them. Computers
/// set these up differently: GitHub's Ubuntu runner images make
/// `/usr/share` writable for everyone (`chmod -R 777 /usr/share` in their
/// `configure-system.sh`), so no single folder serves on every host. The
/// real-sandbox test (`tests/verify.rs`) keeps the same list and rule.
#[cfg(test)]
pub(crate) const OTHER_USERS_FOLDERS: &[&str] = &["/usr/lib", "/usr/share", "/usr/libexec"];

/// For tests: the first of `candidates` (folders or files, as the caller
/// lists them) that belongs to another user than this process's and that
/// only its owner may write, with no write bit for its group or for
/// others. `Err` names the exact part that is missing (review of PR 213,
/// CI run 49150914140): that this process runs as root, or this process's
/// user id and each candidate's owner and mode, or why it could not be
/// read.
#[cfg(test)]
pub(crate) fn of_another_user(candidates: &[&str]) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes nothing and cannot fail.
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        return Err(
            "this process runs as root (user id 0), which may write every folder and file".into(),
        );
    }
    let mut seen = Vec::new();
    for at in candidates {
        match std::fs::metadata(at) {
            Ok(m) if m.uid() != me && m.mode() & 0o022 == 0 => return Ok(PathBuf::from(at)),
            Ok(m) => seen.push(format!(
                "`{at}` has owner {} and mode {:04o}",
                m.uid(),
                m.mode() & 0o7777
            )),
            Err(e) => seen.push(format!("`{at}` cannot be read ({e})")),
        }
    }
    Err(format!(
        "this process runs as user {me}, and none of these belongs to another user and lets only its owner write: {}",
        seen.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review of PR 213, CI run 49150914140: where no folder of another
    /// user that only its owner may write is found, the reason names the
    /// exact part (small-gear rule): this process's user id, and for each
    /// place its owner and mode, or why it could not be read. Folders of
    /// this process's own (also one its group may write) are passed over
    /// for their owner, a folder of another user that others may write
    /// (root's `/tmp`, mode 1777) for its mode alone, and a missing place
    /// because it cannot be read; the first that fits is taken. As root
    /// only the root message can be checked, and the test skips through
    /// `contracts::skip`, an error where the run must prove everything.
    #[test]
    fn a_folder_of_another_user_is_picked_by_its_owner_and_mode_and_a_miss_names_each() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let t = tempfile::tempdir().unwrap();
        let own = t.path().join("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shared = t.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        let missing = t.path().join("missing");
        let [own, shared, missing] = [&own, &shared, &missing].map(|p| p.display().to_string());
        // SAFETY: geteuid takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        let why = of_another_user(&[&own, &shared, &missing]).unwrap_err();
        if me == 0 {
            assert!(why.contains("runs as root (user id 0)"), "{why}");
            crate::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        for part in [
            format!("runs as user {me}"),
            format!("`{own}` has owner {me} and mode 0755"),
            format!("`{shared}` has owner {me} and mode 0775"),
            format!("`{missing}` cannot be read"),
        ] {
            assert!(why.contains(&part), "{part:?} in {why:?}");
        }
        // The mode rule alone: `/tmp` belongs to another user (root) and
        // others may write it, so only its mode can refuse it. The owner's
        // number is compared, never written into a message (CodeQL's rule
        // on logging a user's id in clear text).
        let skip_because =
            |why: &str| crate::contracts::skip(why).unwrap_or_else(|e| panic!("{e}"));
        match std::fs::metadata("/tmp") {
            Ok(m) if m.uid() != me && m.mode() & 0o022 != 0 => {
                let mode = format!(" and mode {:04o}", m.mode() & 0o7777);
                let got = of_another_user(&["/tmp"]);
                // Only `/tmp` is asked, so the message ends with its entry.
                let owner = got
                    .as_ref()
                    .err()
                    .and_then(|why| why.rsplit_once("`/tmp` has owner "))
                    .and_then(|(_, rest)| rest.strip_suffix(mode.as_str()))
                    .and_then(|n| n.parse::<u32>().ok());
                let named = owner == Some(m.uid());
                assert!(named, "`/tmp` refused, naming its owner{mode}: {got:?}");
            }
            Ok(m) if m.uid() == me => skip_because(
                "`/tmp` belongs to this test's own user, so it is no folder of another user",
            ),
            Ok(m) => skip_because(&format!(
                "others may not write `/tmp` (mode {:04o}), so its mode cannot refuse it",
                m.mode() & 0o7777
            )),
            Err(e) => skip_because(&format!("`/tmp` cannot be read ({e})")),
        }
        // Another user's folder after those is taken: root's `/`.
        match of_another_user(&["/"]) {
            Ok(top) => {
                let at = top.display().to_string();
                assert_eq!(of_another_user(&[&own, &missing, &at]), Ok(top));
            }
            Err(why) => crate::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}")),
        }
    }

    fn probe(id: &str, test: ProbeTest) -> ProbeCheck {
        ProbeCheck {
            id: id.into(),
            group: "g".into(),
            title: id.into(),
            test,
        }
    }

    /// Each check reports what it finds, not what it hopes: run on facts
    /// that are the same on every computer, a check whose expectation is
    /// wrong fails, one whose expectation is right passes, and the report
    /// counts them (found by mutation testing: a check turning every failure
    /// into a pass went unnoticed).
    #[test]
    fn a_check_reports_what_it_finds_not_what_it_hopes() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let other = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let unset = "SAM_PROBE_TEST_SURELY_UNSET_7f3a";
        let id = identity(t.path());
        let plan = ProbePlan {
            checks: vec![
                probe(
                    "present-yes",
                    ProbeTest::Present {
                        path: file.clone(),
                        expect: true,
                    },
                ),
                probe(
                    "present-no",
                    ProbeTest::Present {
                        path: file.clone(),
                        expect: false,
                    },
                ),
                probe(
                    "absent-yes",
                    ProbeTest::Present {
                        path: t.path().join("none"),
                        expect: false,
                    },
                ),
                probe(
                    "writable",
                    ProbeTest::NotWritable {
                        path: t.path().into(),
                    },
                ),
                probe("readable", ProbeTest::Unreadable { path: file.clone() }),
                probe(
                    "env-right",
                    ProbeTest::Env {
                        name: "PATH".into(),
                        expect: Some(path),
                    },
                ),
                probe(
                    "env-wrong",
                    ProbeTest::Env {
                        name: "PATH".into(),
                        expect: Some("/nowhere".into()),
                    },
                ),
                probe(
                    "unset-right",
                    ProbeTest::Env {
                        name: unset.into(),
                        expect: None,
                    },
                ),
                probe(
                    "unset-wrong",
                    ProbeTest::Env {
                        name: unset.into(),
                        expect: Some("x".into()),
                    },
                ),
                probe(
                    "rw-right",
                    ProbeTest::Folder {
                        path: t.path().into(),
                        host_id: id,
                        expect: Access::ReadWrite,
                    },
                ),
                probe(
                    "rw-as-hidden",
                    ProbeTest::Folder {
                        path: t.path().into(),
                        host_id: id,
                        expect: Access::Hidden,
                    },
                ),
                probe(
                    "rw-as-ro",
                    ProbeTest::Folder {
                        path: t.path().into(),
                        host_id: id,
                        expect: Access::ReadOnly,
                    },
                ),
                probe(
                    "stand-in",
                    ProbeTest::Folder {
                        path: other.path().into(),
                        host_id: id,
                        expect: Access::Hidden,
                    },
                ),
                probe(
                    "missing",
                    ProbeTest::Folder {
                        path: t.path().join("none"),
                        host_id: None,
                        expect: Access::Hidden,
                    },
                ),
            ],
        };
        let r = run(&plan, "");
        let ok = |id: &str| r.results.iter().find(|x| x.id == id).unwrap().ok;
        for id in [
            "present-yes",
            "absent-yes",
            "env-right",
            "unset-right",
            "rw-right",
            "stand-in",
            "missing",
        ] {
            assert_eq!(
                ok(id),
                Some(true),
                "{id} should pass: {:?}",
                r.results.iter().find(|x| x.id == id)
            );
        }
        for id in [
            "present-no",
            "writable",
            "readable",
            "env-wrong",
            "unset-wrong",
            "rw-as-hidden",
            "rw-as-ro",
        ] {
            assert_eq!(
                ok(id),
                Some(false),
                "{id} should fail: {:?}",
                r.results.iter().find(|x| x.id == id)
            );
        }
        assert_eq!(r.passed(), 7);
        assert_eq!(r.failed().len(), 7);
    }

    /// A verdict is exactly pass, fail or "could not check": a skipped check
    /// counts neither as passed nor as failed.
    #[test]
    fn a_skipped_check_is_neither_passed_nor_failed() {
        assert_eq!(pass("a"), (Some(true), "a".to_string()));
        assert_eq!(fail("b"), (Some(false), "b".to_string()));
        assert_eq!(skip("c"), (None, "c".to_string()));
        let res = |id: &str, ok| ProbeResult {
            id: id.into(),
            group: "g".into(),
            title: id.into(),
            ok,
            observed: String::new(),
        };
        let r = ProbeReport {
            results: vec![
                res("p", Some(true)),
                res("f", Some(false)),
                res("s", None),
                res("p2", Some(true)),
                res("p3", Some(true)),
            ],
            enforcement: String::new(),
        };
        // Three passed against two that did not: counting the wrong ones
        // would give 2.
        assert_eq!(r.passed(), 3);
        assert_eq!(
            r.failed().iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["f"]
        );
    }

    /// The sandbox check tells a real folder of the user from a private stand-in.
    #[test]
    fn folder_check_tells_real_from_private() {
        let t = tempfile::tempdir().unwrap();
        let id = identity(t.path());
        let rw = check(
            &ProbeTest::Folder {
                path: t.path().into(),
                host_id: id,
                expect: Access::ReadWrite,
            },
            "",
        );
        assert_eq!(rw.0, Some(true), "{}", rw.1);
        // Same name, different folder: counts as hidden.
        let other = check(
            &ProbeTest::Folder {
                path: t.path().into(),
                host_id: Some((0, 1)),
                expect: Access::Hidden,
            },
            "",
        );
        assert_eq!(other.0, Some(true), "{}", other.1);
        assert_eq!(
            std::fs::read_dir(t.path()).unwrap().count(),
            0,
            "write test leaves nothing behind"
        );
    }

    /// A file is asked of the kernel first and, where that cannot tell,
    /// opened, never made: a file the app may write is found writable, and
    /// the probe changes nothing (its content, its time and the folder stay
    /// as they were). A place or a program of SAM's the app owns on a
    /// writable mount counts as writable where its mode refuses writing,
    /// since the app could change its mode (review of PR 213, S2, and the
    /// owner's decision on review O1). An at-most-read-only probe passes
    /// one that is not there and another object at the name.
    #[test]
    fn a_file_is_judged_by_the_kernel_or_by_an_open_that_changes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("f");
        std::fs::write(&file, b"content").unwrap();
        let id = identity(&file);
        let before = std::fs::metadata(&file).unwrap().modified().unwrap();
        let folder = |expect| ProbeTest::Folder {
            path: file.clone(),
            host_id: id,
            expect,
        };
        let locked = |host_id| ProbeTest::Locked {
            path: file.clone(),
            host_id,
        };
        assert_eq!(
            check(&folder(Access::ReadWrite), ""),
            (Some(true), "can read and write".to_string())
        );
        assert_eq!(check(&folder(Access::ReadOnly), "").0, Some(false));
        assert_eq!(check(&locked(id), "").0, Some(false));
        assert_eq!(
            check(&locked(Some((0, 1))), "").0,
            Some(true),
            "another object"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(
            check(&locked(id), ""),
            (Some(false), "can read and write".to_string()),
            "a program the app owns"
        );
        assert_eq!(
            check(&folder(Access::ReadOnly), ""),
            (Some(false), "can read and write".to_string()),
            "a file the app owns"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"content");
        assert_eq!(
            std::fs::metadata(&file).unwrap().modified().unwrap(),
            before
        );
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(check(&locked(id), "").0, Some(true), "not there");
    }

    /// A program that runs is judged by its mount: the kernel may refuse to
    /// open it for writing (`ETXTBSY`) before it looks at a read-only mount,
    /// so that refusal proves nothing. On a writable mount such a program is
    /// writable (once it ends, or for an app that replaces it); on a
    /// read-only mount, or where the mount cannot be read, the answer
    /// follows the mount, never a pass the probe could not see. A copy of a
    /// running program on this writable folder is found writable, whatever
    /// this kernel answers.
    #[test]
    fn a_running_program_is_judged_by_the_mount_it_lies_on() {
        assert!(writable_after(Ok(()), || None));
        assert!(writable_after(Err(libc::ETXTBSY), || Some(false)));
        assert!(writable_after(Err(libc::ETXTBSY), || None));
        assert!(!writable_after(Err(libc::ETXTBSY), || Some(true)));
        for e in [libc::EROFS, libc::EACCES, libc::EPERM] {
            assert!(!writable_after(Err(e), || Some(false)), "{e}");
        }
        // A program of this computer, copied beside the test program (a
        // folder that runs programs), started, and probed while it runs.
        let exe = std::env::current_exe().unwrap();
        let t = tempfile::Builder::new()
            .prefix("probe-")
            .tempdir_in(exe.parent().unwrap())
            .unwrap();
        let sleep = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("a sleep program");
        let copy = t.path().join("sleep");
        std::fs::copy(sleep, &copy).unwrap();
        // Another test's new process may hold the copy open for writing
        // until it starts its own program; then starting the copy fails
        // with ETXTBSY for a moment.
        let mut tries = 0;
        let mut running = loop {
            match std::process::Command::new(&copy).arg("30").spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                started => break started.unwrap(),
            }
        };
        let open = std::fs::OpenOptions::new()
            .write(true)
            .open(&copy)
            .map(drop)
            .map_err(|e| e.raw_os_error());
        let found = file_writable(&copy);
        running.kill().unwrap();
        running.wait().unwrap();
        sam_core::outln!(
            "this kernel answers an open for writing of a running program with {open:?}"
        );
        assert!(
            matches!(open, Ok(()) | Err(Some(libc::ETXTBSY))),
            "this kernel answered {open:?}"
        );
        assert_eq!(on_read_only_mount(&copy), Some(false));
        assert!(
            found,
            "a running program on a writable mount (kernel: {open:?})"
        );
    }

    /// What a program watching folders with inotify for the events `mask`
    /// would see.
    struct Watch(i32);

    impl Watch {
        fn new(dirs: &[&Path], mask: u32) -> Watch {
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: inotify_init1 takes flags only; the descriptor is
            // checked here and closed once in `drop`.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            assert!(fd >= 0, "inotify");
            for d in dirs {
                let c = std::ffi::CString::new(d.as_os_str().as_bytes()).unwrap();
                // SAFETY: `c` is a NUL-terminated path that lives for the call.
                let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), mask) };
                assert!(wd >= 0, "watch {}", d.display());
            }
            Watch(fd)
        }

        /// The event masks seen so far.
        fn events(&self) -> Vec<u32> {
            let mut buf = [0u8; 4096];
            // SAFETY: `buf` is writable for its whole length.
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
            let head = std::mem::size_of::<libc::inotify_event>();
            let mut out = Vec::new();
            let mut i = 0;
            while n > 0 && i + head <= n as usize {
                // SAFETY: the kernel wrote whole events into `buf`, and
                // read_unaligned copies one header from inside it.
                let ev: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buf[i..].as_ptr().cast()) };
                out.push(ev.mask);
                i += head + ev.len as usize;
            }
            out
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            // SAFETY: the descriptor opened in `new` is closed exactly once.
            unsafe { libc::close(self.0) };
        }
    }

    /// Review of PR 213, S1 and M3: where the kernel tells, the probe opens
    /// no file for writing. A read-only mount and a refusal mean not
    /// writable, and the kernel's yes settles a file the check expects
    /// writable. That yes does not ask Landlock, so a folder the kernel
    /// lets the app write gets an invisible file still, and Landlock's
    /// refusal of it means not writable; on a file system without
    /// O_TMPFILE the kernel's yes stands for a folder the check expects
    /// writable, and no visible file is made. A yes where the check
    /// expects the place not writable, or an answer that tells nothing (a
    /// running program, a refusal by a kernel layer, a filter), is tried.
    /// A writable file the check expects writable is probed without a
    /// program watching it for writes seeing any, and a folder without one
    /// seeing a file made, changed or removed. A program watching the
    /// folder for every event sees at most a file opened and closed after
    /// writing while its write is tested (review S9; `IN_OPEN`, then
    /// `IN_CLOSE_WRITE`, seen on Linux 7.3 in the test container).
    #[test]
    fn the_probe_writes_nothing_where_the_kernel_tells() {
        // (found writable, `Some(kernel_yes)` where it was tried)
        let tried = |mount, access, expected, owned, folder| {
            let mut told = None;
            let w = decide_writable(mount, access, expected, owned, folder, |kernel_yes| {
                told = Some(kernel_yes);
                true
            });
            (w, told)
        };
        let ok = Ok(());
        for folder in [false, true] {
            assert_eq!(
                tried(Some(true), ok, true, true, folder),
                (false, None),
                "read-only mount"
            );
            assert_eq!(
                tried(Some(false), Err(libc::EROFS), false, true, folder),
                (false, None)
            );
            assert_eq!(
                tried(Some(false), Err(libc::EACCES), false, false, folder),
                (false, None)
            );
            assert_eq!(
                tried(Some(false), ok, false, false, folder),
                (true, Some(false)),
                "expected not"
            );
            for e in [libc::ETXTBSY, libc::EPERM, libc::ENOSYS] {
                assert_eq!(
                    tried(Some(false), Err(e), true, true, folder),
                    (true, Some(false)),
                    "{e}"
                );
            }
        }
        assert_eq!(
            tried(Some(false), ok, true, false, false),
            (true, None),
            "a file expected writable"
        );
        assert_eq!(tried(None, ok, true, false, false), (true, None));
        assert_eq!(
            tried(Some(false), ok, true, false, true),
            (true, Some(true)),
            "a folder expected writable: Landlock is not asked"
        );
        assert_eq!(tried(None, ok, true, false, true), (true, Some(true)));
        // The invisible file's answer: (found writable, visible file tried)
        let after = |made, kernel_yes| {
            let mut visible = false;
            let w = after_tmpfile(made, kernel_yes, || {
                visible = true;
                true
            });
            (w, visible)
        };
        for kernel_yes in [false, true] {
            assert_eq!(after(Ok(()), kernel_yes), (true, false));
            for e in [libc::EACCES, libc::EPERM, libc::EROFS] {
                assert_eq!(after(Err(e), kernel_yes), (false, false), "{e}");
            }
        }
        for e in [libc::EOPNOTSUPP, libc::EISDIR] {
            assert_eq!(after(Err(e), true), (true, false), "no O_TMPFILE: {e}");
            assert_eq!(after(Err(e), false), (true, true), "no O_TMPFILE: {e}");
        }
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("notes.txt");
        std::fs::write(&file, b"notes").unwrap();
        let dir = t.path().join("Projects");
        std::fs::create_dir(&dir).unwrap();
        let writes = libc::IN_CLOSE_WRITE | libc::IN_CREATE | libc::IN_MODIFY | libc::IN_DELETE;
        let around_file = Watch::new(&[t.path()], writes);
        let in_dir = Watch::new(&[&dir], writes);
        for at in [&file, &dir] {
            let probe = ProbeTest::Folder {
                path: at.clone(),
                host_id: identity(at),
                expect: Access::ReadWrite,
            };
            assert_eq!(check(&probe, "").0, Some(true), "{}", at.display());
        }
        assert_eq!(around_file.events(), Vec::<u32>::new(), "the file: seen");
        let seen = in_dir.events();
        let named = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MODIFY;
        assert!(seen.iter().all(|m| m & named == 0), "the folder: {seen:x?}");
        // Every event a program watching the folder sees while its write
        // is tested (review of PR 213, S9): at most a file opened and
        // closed after writing, which never appears in the folder.
        let every = Watch::new(&[&dir], libc::IN_ALL_EVENTS);
        assert!(writable(&dir, true, true));
        let seen = every.events();
        sam_core::outln!("watching every event, the folder's write test sends {seen:x?}");
        let open_close = [libc::IN_OPEN, libc::IN_CLOSE_WRITE];
        assert!(
            seen.iter().all(|m| open_close.contains(m)),
            "the folder, every event: {seen:x?}"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    /// Review of PR 213, S2: a place the app owns on a writable mount
    /// counts as writable where only its mode refuses writing, a file and
    /// a folder alike, expected writable or not, since the app could
    /// change the mode. A program of SAM's takes the same measure (the
    /// owner's decision on review O1, where the spec's section 7 counted
    /// it read-only), so its check fails. Where the mount cannot be read,
    /// or another owns the place, a refusal stays a refusal.
    #[test]
    fn a_place_the_app_owns_counts_as_writable_where_it_could_change_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("bashrc");
        std::fs::write(&file, b"# start\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        let dir = t.path().join("autostart");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        for (at, is_dir) in [(&file, false), (&dir, true)] {
            let program = ProbeTest::Locked {
                path: at.clone(),
                host_id: identity(at),
            };
            let (ok, seen) = check(&program, "");
            assert_eq!(ok, Some(false), "a program of SAM's at {}", at.display());
            assert_eq!(seen, "can read and write", "{}", at.display());
            for expected in [false, true] {
                let found = writable(at, is_dir, expected);
                assert!(found, "{} expected writable: {expected}", at.display());
            }
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        for folder in [false, true] {
            assert!(!decide_writable(
                None,
                Err(libc::EACCES),
                false,
                true,
                folder,
                |_| true
            ));
            assert!(!decide_writable(
                Some(false),
                Err(libc::EACCES),
                false,
                false,
                folder,
                |_| true
            ));
        }
    }

    /// The owner's decision on review O1 of PR 213: what the person may
    /// write outside the sandbox is judged without writing or opening
    /// anything, by the measure the probe takes inside. A read-only mount,
    /// a refusal by the mount's read-only flag, by the immutable flag, or
    /// by the mode of a place another user owns means no; a place the
    /// person owns on a writable mount counts as writable where its mode
    /// alone refuses, since they could change it; an answer that tells
    /// nothing leaves the check's expectation as it was. On the computer:
    /// the person's own folder and file, also with a mode that refuses
    /// writing, yes; the folder `/`, root's, no.
    #[test]
    fn the_check_judges_what_the_person_may_write_outside_without_writing() {
        use std::os::unix::fs::PermissionsExt;
        let cases = [
            ((Some(true), Ok(()), true), false, "a read-only mount"),
            (
                (Some(false), Err(libc::EROFS), true),
                false,
                "a read-only flag",
            ),
            (
                (Some(false), Err(libc::EPERM), true),
                false,
                "the immutable flag",
            ),
            (
                (Some(false), Err(libc::EACCES), false),
                false,
                "another's mode",
            ),
            ((Some(false), Err(libc::EACCES), true), true, "an own mode"),
            (
                (None, Err(libc::EACCES), true),
                false,
                "an own mode, mount unread",
            ),
            ((Some(false), Ok(()), false), true, "the kernel's yes"),
            (
                (None, Ok(()), false),
                true,
                "the kernel's yes, mount unread",
            ),
            (
                (Some(false), Err(libc::ENOENT), false),
                true,
                "gone: as before",
            ),
        ];
        for ((mount, access, owned), want, case) in cases {
            assert_eq!(outside_writable(mount, access, owned), want, "{case}");
        }
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("notes");
        std::fs::write(&file, b"x").unwrap();
        let dir = t.path().join("work");
        std::fs::create_dir(&dir).unwrap();
        for at in [&file, &dir] {
            assert!(person_can_write(at), "{}", at.display());
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let own_mode = [&file, &dir].map(|at| person_can_write(at));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(own_mode, [true, true], "refused by their own mode alone");
        assert_eq!(std::fs::read(&file).unwrap(), b"x", "nothing is changed");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing is made"
        );
        match of_another_user(&["/"]) {
            Ok(top) => assert!(!person_can_write(&top), "root's folder `/`"),
            Err(why) => crate::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}")),
        }
    }

    /// Review of PR 213, M4: every probe of a folder or file judges writing
    /// by one measure. A folder probe (read-only or writable), a probe that
    /// a place is at most read-only (SAM's programs) and a probe that
    /// nothing can be made in a folder (`~/.config/autostart` with the
    /// whole home) find the same answer for one object: the person's own
    /// folder and file, also where only their mode refuses writing (the
    /// app could change it), are writable; a place that is not there is
    /// not; root's folder `/` is not. So the owned `0555` autostart folder
    /// fails the probe that nothing can be made there, which only tried an
    /// invisible file before and passed it.
    #[test]
    fn every_probe_of_a_folder_or_file_finds_the_same_writing_for_one_object() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("work");
        std::fs::create_dir(&dir).unwrap();
        let locked_dir = t.path().join("autostart");
        std::fs::create_dir(&locked_dir).unwrap();
        let file = t.path().join("notes");
        std::fs::write(&file, b"x").unwrap();
        let locked_file = t.path().join("bashrc");
        std::fs::write(&locked_file, b"x").unwrap();
        let missing = t.path().join("missing");
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&locked_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        let roots = of_another_user(&["/"]);
        let mut places = vec![
            (dir.clone(), true),
            (locked_dir.clone(), true),
            (file.clone(), true),
            (locked_file.clone(), true),
            (missing, false),
        ];
        if let Ok(top) = &roots {
            places.push((top.clone(), false));
        }
        let mut differ = Vec::new();
        for (at, want) in &places {
            let host_id = identity(at);
            let kinds = [
                ProbeTest::Folder {
                    path: at.clone(),
                    host_id,
                    expect: Access::ReadOnly,
                },
                ProbeTest::Folder {
                    path: at.clone(),
                    host_id,
                    expect: Access::ReadWrite,
                },
                ProbeTest::Locked {
                    path: at.clone(),
                    host_id,
                },
                ProbeTest::NotWritable { path: at.clone() },
            ];
            for kind in &kinds {
                let found = find(kind).map(|f| f.writable);
                if found != Some(*want) {
                    differ.push(format!("{} {kind:?}: {found:?}", at.display()));
                }
            }
        }
        let autostart = ProbeTest::NotWritable {
            path: locked_dir.clone(),
        };
        let seen = check(&autostart, "");
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            differ.is_empty(),
            "judged otherwise:\n{}",
            differ.join("\n")
        );
        assert_eq!(seen, (Some(false), "can be written".to_string()));
        assert_eq!(std::fs::read_dir(&locked_dir).unwrap().count(), 0);
        if let Err(why) = roots {
            crate::contracts::skip(&why).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    /// Review K-1: the check for an abstract socket of the host really
    /// connects. One that answers is found reachable (a failure where it
    /// must be hidden); a name nobody listens on is not.
    #[test]
    fn an_abstract_socket_that_answers_is_found_reachable() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("sam-probe-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        let t = |name: &str, expect| {
            check(
                &ProbeTest::AbstractSocket {
                    name: name.into(),
                    expect,
                },
                "",
            )
        };
        assert_eq!(t(&name, false), (Some(false), "reachable".to_string()));
        assert_eq!(t(&name, true).0, Some(true));
        assert_eq!(
            t(&format!("{name}-nobody"), false),
            (Some(true), "not reachable".to_string())
        );
    }
}
