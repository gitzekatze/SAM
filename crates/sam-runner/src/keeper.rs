//! The keeper: SAM ends the helpers of a launch itself when the launcher is
//! gone, however it ended (owner decision A of 2026-11-28).
//!
//! Each helper a launch starts (the sandbox command, which is pasta with
//! "This computer only" or Bubblewrap without it; the D-Bus filter; the
//! sound relay) gets a parent-death signal, so the kernel ends it when the
//! launcher dies. On Fedora 45 and Ubuntu 26.04 pasta did not end with a
//! killed launcher although SAM had set that signal, and pasta, still
//! running, kept the whole sandbox alive. The keeper is the line that holds
//! whatever drops the signal. On Fedora 45 SELinux also refused the signal
//! that pasta, as it died, sent to the outer Bubblewrap under it; the
//! keeper therefore ends the sandbox command's own children too, first.
//!
//! The keeper is a small process forked from the launcher once its helpers
//! run. It holds a handle on each helper (a pidfd: it names that very
//! process, never another one that later gets the same process number) and
//! the reading end of a pipe whose writing end only the launcher holds.
//! When the launcher is gone, the kernel closes that end with it, even
//! after SIGKILL, and the keeper's read returns: it then sends SIGKILL to
//! each helper through its handle and ends. It runs no program. When a launch
//! ends normally, the launcher closes its end itself after it has ended its
//! helpers in its own order, so the keeper finds nothing left to end.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Child;

/// The helpers of one launch, each by a handle on its process, until
/// [`Helpers::keep`] hands them to a keeper.
#[derive(Default)]
pub struct Helpers {
    held: Vec<(u32, OwnedFd)>,
    /// The sandbox command among `held` (pasta, or Bubblewrap without it),
    /// whose own children the keeper also ends.
    sandbox: Option<u32>,
    /// Helpers SAM could take no handle on, with the reason.
    lost: Vec<String>,
}

impl Helpers {
    /// Takes a handle on `child`, a helper this launch has just started and
    /// not yet waited for (so its process number still names it).
    pub fn add(&mut self, child: &Child) {
        match pidfd_open(child.id()) {
            Ok(fd) => self.held.push((child.id(), fd)),
            Err(e) => self.lost.push(format!("process {}: {e}", child.id())),
        }
    }

    /// The same for the sandbox command: when the launcher is gone, the
    /// keeper also ends the command's own children (the outer Bubblewrap
    /// under pasta), before the command itself.
    pub fn add_sandbox(&mut self, child: &Child) {
        let before = self.held.len();
        self.add(child);
        if self.held.len() > before {
            self.sandbox = Some(child.id());
        }
    }

    /// The process numbers of the helpers held, in the order they came.
    pub fn pids(&self) -> Vec<u32> {
        self.held.iter().map(|(pid, _)| *pid).collect()
    }

    /// Starts the keeper for the helpers held. Without a keeper (no helper,
    /// or the kernel refused a handle, a pipe or a new process), the
    /// helpers still have their parent-death signals; the text says what
    /// is missing, for the launch log.
    pub fn keep(self) -> (Option<Keeper>, Option<String>) {
        let mut problems = self.lost;
        if self.held.is_empty() {
            return (None, (!problems.is_empty()).then(|| problems.join("; ")));
        }
        match start_keeper(&self.held, self.sandbox) {
            Ok((k, note)) => {
                problems.extend(note);
                (Some(k), (!problems.is_empty()).then(|| problems.join("; ")))
            }
            Err(e) => {
                problems.push(e);
                (None, Some(problems.join("; ")))
            }
        }
    }
}

/// A running keeper. Dropping it closes the launcher's end of the pipe:
/// the keeper ends what is left of the helpers and is waited for, so no
/// keeper outlives a launch that ended normally. A keeper that has not
/// ended within [`KEEPER_END`] (it should take moments) is ended, so the
/// end of a launch never waits on it.
pub struct Keeper {
    pid: libc::pid_t,
    end: Option<OwnedFd>,
}

impl Keeper {
    /// The keeper's process number.
    pub fn pid(&self) -> u32 {
        self.pid as u32
    }
}

/// How long the end of a launch waits for its keeper to end.
const KEEPER_END: std::time::Duration = std::time::Duration::from_secs(5);

impl Drop for Keeper {
    fn drop(&mut self) {
        drop(self.end.take());
        let deadline = std::time::Instant::now() + KEEPER_END;
        let mut status = 0;
        loop {
            // SAFETY: `pid` is this process's own child, not yet waited for.
            let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if r != 0 {
                // Waited for (or no longer a child of this process).
                return;
            }
            if std::time::Instant::now() > deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // SAFETY: `pid` is this process's own child that has not been
        // waited for, so its number cannot name another process yet.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
        // SAFETY: as above, waited for once here.
        while unsafe { libc::waitpid(self.pid, &mut status, 0) } < 0 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

/// The signals that would end or stop the keeper before the launcher
/// (logging out, Ctrl+C, Ctrl+Z in the terminal): the keeper ignores them
/// and ends only when the launcher is gone, so it is still there when it is
/// needed.
const IGNORED: [libc::c_int; 7] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// The sandbox command, for the keeper's child: its handle, its process
/// number and the file that lists its children, all made before the fork.
struct Sandbox {
    pidfd: RawFd,
    pid: u32,
    children: std::ffi::CString,
}

/// At most this many children of the sandbox command are ended (it has one,
/// the outer Bubblewrap); the list is read into a buffer on the stack.
const MAX_CHILDREN: usize = 64;

/// The keeper, and a note for the launch log when it works with less.
fn start_keeper(
    held: &[(u32, OwnedFd)],
    sandbox: Option<u32>,
) -> Result<(Keeper, Option<String>), String> {
    let mut ends = [0; 2];
    // SAFETY: pipe2 writes two descriptors into `ends`. Close-on-exec: no
    // program SAM starts later gets a copy of the launcher's end, which
    // would keep the keeper waiting after the launcher is gone.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!(
            "the keeper's pipe: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: two descriptors just returned by the kernel, owned here alone.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    // Everything the child needs is made here, before the fork: the child
    // of a process with threads may only make async-signal-safe calls (no
    // allocation, no locks).
    let pidfds: Vec<RawFd> = held.iter().map(|(_, fd)| fd.as_raw_fd()).collect();
    let mut kept: Vec<RawFd> = pidfds.clone();
    kept.push(read_end.as_raw_fd());
    kept.sort_unstable();
    let highest = highest_descriptor();
    // The children step reads /proc, which must show the keeper's own
    // process namespace: otherwise a number read there would name another
    // process for pidfd_open, and an unrelated process could be ended.
    let mut note = None;
    let sandbox = sandbox.filter(|_| {
        let own = proc_shows_own_namespace();
        if !own {
            note = Some(
                "/proc does not show SAM's own process namespace, so the keeper does not end the sandbox command's children"
                    .to_string(),
            );
        }
        own
    });
    let sandbox = sandbox.and_then(|pid| {
        let (_, fd) = held.iter().find(|(p, _)| *p == pid)?;
        Some(Sandbox {
            pidfd: fd.as_raw_fd(),
            pid,
            children: std::ffi::CString::new(format!("/proc/{pid}/task/{pid}/children")).ok()?,
        })
    });
    #[expect(clippy::disallowed_methods, reason = "way out: a fork of the keeper")]
    // SAFETY: the child runs only async-signal-safe system calls (prctl,
    // signal, close_range or close, open, read, poll, pidfd_open,
    // pidfd_send_signal, _exit) on memory made before the fork or on the
    // stack, so forking from this threaded process is sound; it never
    // returns into Rust code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "the keeper's process: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: see above; every slice was made before the fork.
        unsafe {
            keeper_main(
                read_end.as_raw_fd(),
                &kept,
                &pidfds,
                highest,
                sandbox.as_ref(),
            )
        }
    }
    // The launcher keeps only its end of the pipe: its copies of the
    // handles and of the reading end close when `held` and `read_end` go.
    drop(read_end);
    Ok((
        Keeper {
            pid,
            end: Some(write_end),
        },
        note,
    ))
}

/// Whether `/proc` is procfs and shows this process's own process
/// namespace (`/proc/self` names this process's number there).
fn proc_shows_own_namespace() -> bool {
    // SAFETY: statfs writes into a zeroed local.
    let procfs = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        libc::statfs(c"/proc".as_ptr(), &mut st) == 0 && st.f_type == libc::PROC_SUPER_MAGIC
    };
    let link = std::fs::read_link("/proc/self").unwrap_or_default();
    procfs && proc_is_own(link.as_os_str().as_encoded_bytes(), std::process::id())
}

/// Whether the target of `/proc/self` (`self_link`) is `own_pid`.
fn proc_is_own(self_link: &[u8], own_pid: u32) -> bool {
    number(self_link).is_some_and(|n| n == i64::from(own_pid))
}

/// A whole decimal number (an optional `-` and digits), nothing else.
fn number(text: &[u8]) -> Option<i64> {
    let (neg, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, text),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some(if neg { -v } else { v })
}

/// The highest descriptor number to close one by one where the kernel has
/// no close_range (before Linux 5.9).
fn highest_descriptor() -> RawFd {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into `lim`.
    let cur = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        lim.rlim_cur
    } else {
        4096
    };
    cur.clamp(1024, 65536) as RawFd
}

/// The keeper itself, in the forked child: holds only `read_end` and the
/// helpers' handles, waits until the launcher is gone, then ends every
/// helper and itself.
///
/// # Safety
/// Only in a freshly forked child; `kept` (sorted), `pidfds` and `sandbox`
/// were made before the fork.
unsafe fn keeper_main(
    read_end: RawFd,
    kept: &[RawFd],
    pidfds: &[RawFd],
    highest: RawFd,
    sandbox: Option<&Sandbox>,
) -> ! {
    // SAFETY: plain system calls on numbers and memory made before the fork.
    unsafe {
        // The keeper's name in process lists.
        libc::prctl(libc::PR_SET_NAME, c"sam-keeper".as_ptr());
        for sig in IGNORED {
            libc::signal(sig, libc::SIG_IGN);
        }
        close_all_but(kept, highest);
        let mut byte = 0u8;
        loop {
            let n = libc::read(read_end, (&raw mut byte).cast(), 1);
            if n > 0
                || (n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR))
            {
                continue;
            }
            // End of file: no writing end is left, the launcher is gone
            // (or ended its launch). Any other error ends the helpers too.
            break;
        }
        // The sandbox command's own children first: on Fedora 45 SELinux
        // refuses the parent-death signal that pasta, as it dies, would
        // send to the outer Bubblewrap, which then keeps the sandbox alive.
        // The keeper runs as the launcher and may end it.
        if let Some(s) = sandbox {
            kill_children(s);
        }
        for &fd in pidfds {
            // A helper that has already ended gives ESRCH: nothing to do.
            send_kill(fd);
        }
        libc::_exit(0)
    }
}

/// Ends the direct children of the sandbox command, each through a handle
/// on that very process. A child is ended only when the command still ran
/// before its list was read and after every child was checked (so its
/// process number named it throughout and the list is its own), the
/// handle names the listed number (`/proc/self/fdinfo`), and the child's
/// own parent is the command: a process number used again is never
/// signalled. A command that has already ended has its children skipped
/// (the safe choice: its list could then be another process's). The list
/// needs a kernel with `/proc/PID/task/PID/children` (CONFIG_PROC_CHILDREN,
/// as on Fedora, Ubuntu and Arch); without it no child is found and only
/// the command is ended, as before. Async-signal-safe: no allocation,
/// buffers on the stack.
///
/// # Safety
/// For the keeper's child.
unsafe fn kill_children(s: &Sandbox) {
    if ended(s.pidfd) {
        return;
    }
    let mut list = [0u8; 4096];
    // SAFETY: a valid C string; reads into the stack buffer.
    let n = unsafe { read_small(s.children.as_bytes_with_nul(), &mut list) };
    // SAFETY: as above.
    if n == 0 || unsafe { handle_pid(s.pidfd) } != Some(i64::from(s.pid)) {
        return;
    }
    let mut kids = [-1 as RawFd; MAX_CHILDREN];
    let mut count = 0;
    let mut num: u32 = 0;
    let mut digits = false;
    for &b in list[..n].iter().chain(b" ") {
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(u32::from(b - b'0'));
            digits = true;
            continue;
        }
        if digits && count < MAX_CHILDREN {
            if let Ok(fd) = pidfd_open_raw(num) {
                // SAFETY: as above.
                let (named, parent) = unsafe { (handle_pid(fd), parent_of(num)) };
                if child_confirmed(num, named, parent, s.pid) {
                    kids[count] = fd;
                    count += 1;
                } else {
                    // SAFETY: a descriptor this child just opened.
                    unsafe { libc::close(fd) };
                }
            }
        }
        num = 0;
        digits = false;
    }
    if !ended(s.pidfd) {
        for &k in &kids[..count] {
            send_kill(k);
        }
    }
}

/// Whether a listed child may be ended: its handle names exactly the listed
/// number, and its parent is the sandbox command.
fn child_confirmed(listed: u32, named: Option<i64>, parent: Option<u32>, command: u32) -> bool {
    named == Some(i64::from(listed)) && parent == Some(command)
}

/// Whether the process behind `pidfd` has ended. Async-signal-safe.
fn ended(pidfd: RawFd) -> bool {
    let mut p = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, no waiting.
    let r = unsafe { libc::poll(&mut p, 1, 0) };
    r != 0
}

/// Writes `bytes` into `buf` at `at`; the new end.
fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
    at + bytes.len()
}

/// Writes `n` in decimal into `buf` at `at`; the new end.
fn put_num(buf: &mut [u8], at: usize, n: u32) -> usize {
    let mut digits = [0u8; 10];
    let (mut len, mut rest) = (0, n);
    loop {
        digits[len] = b'0' + (rest % 10) as u8;
        len += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    digits[..len].reverse();
    put(buf, at, &digits[..len])
}

/// Reads at most `buf.len()` bytes of the file at `path` (ending in a zero
/// byte) in one read; 0 on any failure. Async-signal-safe.
///
/// # Safety
/// `path` must end in a zero byte.
unsafe fn read_small(path: &[u8], buf: &mut [u8]) -> usize {
    // SAFETY: a zero-terminated path; reads into `buf`.
    unsafe {
        let fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return 0;
        }
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        libc::close(fd);
        usize::try_from(n).unwrap_or(0)
    }
}

/// The process number a pidfd names, from its `Pid:` line in
/// `/proc/self/fdinfo`. Async-signal-safe.
///
/// # Safety
/// For the keeper's child (or any caller with a valid descriptor).
unsafe fn handle_pid(pidfd: RawFd) -> Option<i64> {
    let mut path = [0u8; 40];
    let at = put(&mut path, 0, b"/proc/self/fdinfo/");
    let at = put_num(&mut path, at, u32::try_from(pidfd).ok()?);
    put(&mut path, at, b"\0");
    let mut info = [0u8; 1024];
    // SAFETY: `path` ends in a zero byte.
    let n = unsafe { read_small(&path, &mut info) };
    fdinfo_pid(&info[..n])
}

/// The number on the `Pid:` line of a pidfd's fdinfo text.
fn fdinfo_pid(text: &[u8]) -> Option<i64> {
    let line = text
        .split(|&b| b == b'\n')
        .find(|l| l.starts_with(b"Pid:"))?;
    let value = &line[4..];
    let first = value.iter().position(|b| !b.is_ascii_whitespace())?;
    number(value[first..].trim_ascii_end())
}

/// The parent of process `pid`, from `/proc/PID/stat`. Async-signal-safe.
///
/// # Safety
/// For the keeper's child.
unsafe fn parent_of(pid: u32) -> Option<u32> {
    let mut path = [0u8; 32];
    let at = put(&mut path, 0, b"/proc/");
    let at = put_num(&mut path, at, pid);
    put(&mut path, at, b"/stat\0");
    let mut stat = [0u8; 1024];
    // SAFETY: `path` ends in a zero byte.
    let n = unsafe { read_small(&path, &mut stat) };
    stat_parent(&stat[..n])
}

/// The parent's number in a `/proc/PID/stat` text: the field after the
/// state, which follows the last `)`.
fn stat_parent(stat: &[u8]) -> Option<u32> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    // ") S PPID ..."
    let mut fields = stat[close + 1..]
        .split(|&b| b == b' ')
        .filter(|f| !f.is_empty());
    fields.next()?;
    u32::try_from(number(fields.next()?)?).ok()
}

/// Closes every descriptor except `kept` (sorted): the keeper holds no copy
/// of the launcher's end of its pipe, of another launch's pipe, of the
/// app's terminal or output, or of a lock.
///
/// # Safety
/// Async-signal-safe; for the keeper's child.
unsafe fn close_all_but(kept: &[RawFd], highest: RawFd) {
    let mut next: u32 = 0;
    let mut whole = true;
    for &k in kept {
        let k = k as u32;
        if k > next {
            whole &= close_range(next, k - 1);
        }
        next = k + 1;
    }
    whole &= close_range(next, u32::MAX);
    if !whole {
        // No close_range here: one by one.
        for fd in 0..=highest {
            if !kept.contains(&fd) {
                // SAFETY: closing a number that may not be open is harmless.
                unsafe { libc::close(fd) };
            }
        }
    }
}

fn close_range(first: u32, last: u32) -> bool {
    #[expect(clippy::disallowed_methods, reason = "way out: a syscall, close_range")]
    // SAFETY: close_range takes two numbers and flags; it only closes.
    let r = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) };
    r == 0
}

fn pidfd_open(pid: u32) -> std::io::Result<OwnedFd> {
    let fd = pidfd_open_raw(pid).map_err(|()| std::io::Error::last_os_error())?;
    // SAFETY: a descriptor just returned by the kernel, owned here alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A handle on process `pid` (close-on-exec). Async-signal-safe.
fn pidfd_open_raw(pid: u32) -> Result<RawFd, ()> {
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a syscall, pidfd_open of a helper"
    )]
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor
    // (close-on-exec) or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
    if fd < 0 {
        Err(())
    } else {
        Ok(fd)
    }
}

/// SIGKILL to the process behind `pidfd`. Async-signal-safe.
fn send_kill(pidfd: RawFd) {
    let info = std::ptr::null::<libc::siginfo_t>();
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a syscall, pidfd_send_signal of the keeper"
    )]
    // SAFETY: a pidfd, a signal number, no info, no flags.
    let _ = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd, libc::SIGKILL, info, 0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Set for this test program started again as the stand-in launcher:
    /// the folder it works in.
    const LAUNCHER_ROLE: &str = "SAM_KEEPER_TEST_LAUNCHER";

    /// A stand-in program that listens on the Unix socket named by its
    /// first argument and then waits (for the D-Bus filter and the sound
    /// relay, whose starts wait until their socket accepts).
    const LISTEN: &str = "import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(); time.sleep(300)";

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// Whether the process behind `pidfd` has ended within `secs`.
    fn ended_within(pidfd: &OwnedFd, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            let mut p = libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd, a timeout in milliseconds.
            if unsafe { libc::poll(&mut p, 1, 100) } > 0 {
                return true;
            }
            if Instant::now() > end {
                return false;
            }
        }
    }

    /// The stand-in launcher: this test program again. It starts the three
    /// kinds of helper through SAM's own start paths, each a stand-in whose
    /// program clears its parent-death signal (`setpriv --pdeathsig clear`),
    /// writes each helper's process number, starts the keeper and waits to
    /// be killed.
    fn stand_in_launcher(dir: &Path) -> ! {
        let d = dir.display();
        let mut helpers = Helpers::default();
        // The sandbox command (pasta with "This computer only").
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!("echo $$ > {d}/sandbox.pid; exec setpriv --pdeathsig clear -- sleep 300"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        crate::launch::die_with_launcher(&mut cmd);
        let _sandbox = crate::launch::spawn_sandbox(&mut cmd, &mut helpers).unwrap();
        // The D-Bus filter: xdg-dbus-proxy's second argument is its socket.
        let run = dir.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let mut host = sam_core::HostInfo {
            home: dir.to_path_buf(),
            ..Default::default()
        };
        host.tools.xdg_dbus_proxy = Some(sam_core::host::Tool {
            path: script(
                dir,
                "xdg-dbus-proxy",
                &format!("echo $$ > {d}/dbus.pid; exec setpriv --pdeathsig clear -- python3 -c '{LISTEN}' \"$2\""),
            ),
            version: None,
        });
        host.sockets.dbus_session_address = Some("unix:path=/nonexistent/bus".into());
        let _proxy = crate::dbus_proxy::DbusProxy::start(
            &host,
            &sam_core::permissions::DbusBusPerms::default(),
            &run,
            "keeper-test",
            &|_| true,
            &mut helpers,
        )
        .unwrap();
        // The sound relay: a stand-in for Bubblewrap, whose last argument
        // is the relay's settings file (the socket's address is in it).
        host.tools.bwrap = Some(sam_core::host::Tool {
            path: script(
                dir,
                "bwrap",
                &format!(
                    r#"echo $$ > {d}/sound.pid; for a; do conf=$a; done; sock=$(sed -n 's/.*"unix:\(.*\)".*/\1/p' "$conf"); exec setpriv --pdeathsig clear -- python3 -c '{LISTEN}' "$sock""#
                ),
            ),
            version: None,
        });
        host.tools.pipewire = Some(sam_core::host::Tool {
            path: "/bin/true".into(),
            version: None,
        });
        let remote = dir.join("pipewire-0");
        std::fs::write(&remote, "").unwrap();
        host.sockets.pipewire = Some(remote);
        let _relay =
            crate::sound_relay::SoundRelay::start_for_launch(&host, &run, &mut helpers).unwrap();
        let (keeper, problem) = helpers.keep();
        assert!(problem.is_none(), "{problem:?}");
        assert!(keeper.is_some(), "no keeper");
        std::fs::write(dir.join("ready"), "").unwrap();
        // Killed by the test long before this.
        std::thread::sleep(Duration::from_secs(120));
        std::process::exit(3)
    }

    /// A helper whose parent-death signal is gone (seen with pasta on
    /// Fedora 45 and Ubuntu 26.04) still ends when its launcher is killed
    /// with SIGKILL: SAM's keeper ends it. Checked for each kind
    /// of helper SAM starts (the sandbox command, the D-Bus filter, the
    /// sound relay), each through SAM's own start path; without the keeper
    /// all three keep running.
    #[test]
    fn a_helper_whose_parent_death_signal_is_cleared_still_ends_with_its_launcher() {
        if let Some(dir) = std::env::var_os(LAUNCHER_ROLE) {
            stand_in_launcher(Path::new(&dir));
        }
        for (tool, why) in [
            (
                "setpriv",
                "setpriv (util-linux) clears the stand-in helpers' parent-death signal",
            ),
            ("python3", "python3 runs the stand-in helpers' sockets"),
        ] {
            if sam_core::util::which(tool).is_none() {
                crate::contracts::skip(&format!("{why}, and {tool} is not installed"))
                    .unwrap_or_else(|e| panic!("{e}"));
                return;
            }
        }
        let t = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let mut launcher = Command::new(std::env::current_exe().unwrap());
        let mut launcher = launcher
            .args([
                "keeper::tests::a_helper_whose_parent_death_signal_is_cleared_still_ends_with_its_launcher",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LAUNCHER_ROLE, &dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !dir.join("ready").exists() {
            if let Some(st) = launcher.try_wait().unwrap() {
                let mut err = String::new();
                use std::io::Read;
                launcher
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .ok();
                panic!("the stand-in launcher ended before it was ready ({st}): {err}");
            }
            if start.elapsed() > Duration::from_secs(30) {
                launcher.kill().ok();
                launcher.wait().ok();
                panic!("the stand-in launcher was not ready within 30 seconds");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // A handle on each helper, taken while the launcher still runs (so
        // the process number names the launcher's own child), and checked
        // to be that child.
        let mut helpers = Vec::new();
        for name in ["sandbox", "dbus", "sound"] {
            let file = dir.join(format!("{name}.pid"));
            let start = Instant::now();
            let pid: u32 = loop {
                if let Some(pid) = std::fs::read_to_string(&file)
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                {
                    break pid;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "the {name} helper wrote no process number"
                );
                std::thread::sleep(Duration::from_millis(20));
            };
            let fd = pidfd_open(pid).unwrap();
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            assert!(
                status.lines().any(|l| l
                    .split_whitespace()
                    .eq(["PPid:", &launcher.id().to_string()])),
                "the {name} helper is not the stand-in launcher's child: {status}"
            );
            assert!(
                !ended_within(&fd, 0),
                "the {name} helper ended before the test"
            );
            helpers.push((name, fd));
        }
        launcher.kill().unwrap(); // SIGKILL: no clean-up code runs
        launcher.wait().unwrap();
        let survivors: Vec<&str> = helpers
            .iter()
            .filter(|(_, fd)| !ended_within(fd, 10))
            .map(|(name, _)| *name)
            .collect();
        // Never left running after the test.
        for (_, fd) in &helpers {
            send_kill(fd.as_raw_fd());
        }
        assert!(
            survivors.is_empty(),
            "these helpers outlived their killed launcher: {survivors:?}"
        );
    }

    /// Set for this test program started again as the stand-in launcher of
    /// the test below: the folder it works in.
    const CHILD_LAUNCHER_ROLE: &str = "SAM_KEEPER_TEST_CHILD_LAUNCHER";

    /// The stand-in launcher for the test below: a sandbox command (with
    /// its parent-death signal cleared) whose child does not end with it,
    /// as the outer Bubblewrap under pasta did on Fedora 45.
    fn stand_in_launcher_with_a_child(dir: &Path) -> ! {
        let d = dir.display();
        let mut helpers = Helpers::default();
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!(
                "echo $$ > {d}/sandbox.pid; exec setpriv --pdeathsig clear -- sh -c 'sleep 300 & echo $! > {d}/child.tmp; mv {d}/child.tmp {d}/child.pid; wait'"
            ),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        crate::launch::die_with_launcher(&mut cmd);
        let _sandbox = crate::launch::spawn_sandbox(&mut cmd, &mut helpers).unwrap();
        let start = Instant::now();
        while !dir.join("child.pid").exists() {
            assert!(start.elapsed() < Duration::from_secs(10), "no child");
            std::thread::sleep(Duration::from_millis(20));
        }
        let (keeper, problem) = helpers.keep();
        assert!(problem.is_none(), "{problem:?}");
        assert!(keeper.is_some(), "no keeper");
        std::fs::write(dir.join("ready"), "").unwrap();
        std::thread::sleep(Duration::from_secs(120));
        std::process::exit(3)
    }

    /// When the launcher is killed, the keeper also ends the sandbox
    /// command's own children, before the command: a child that would not
    /// end with the command (on Fedora 45, SELinux stopped the signal that
    /// pasta, as it died, sent to the outer Bubblewrap) is gone too. Each is
    /// checked to be the stand-in's own before the test looks.
    #[test]
    fn the_sandbox_commands_children_end_with_a_killed_launcher() {
        if let Some(dir) = std::env::var_os(CHILD_LAUNCHER_ROLE) {
            stand_in_launcher_with_a_child(Path::new(&dir));
        }
        if sam_core::util::which("setpriv").is_none() {
            crate::contracts::skip(
                "setpriv (util-linux) clears the stand-in's parent-death signal, and setpriv is not installed",
            )
            .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let mut launcher = Command::new(std::env::current_exe().unwrap())
            .args([
                "keeper::tests::the_sandbox_commands_children_end_with_a_killed_launcher",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_LAUNCHER_ROLE, &dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !dir.join("ready").exists() {
            if let Some(st) = launcher.try_wait().unwrap() {
                let mut err = String::new();
                use std::io::Read;
                launcher
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .ok();
                panic!("the stand-in launcher ended before it was ready ({st}): {err}");
            }
            if start.elapsed() > Duration::from_secs(30) {
                launcher.kill().ok();
                launcher.wait().ok();
                panic!("the stand-in launcher was not ready within 30 seconds");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let read_pid = |name: &str| -> u32 {
            std::fs::read_to_string(dir.join(name))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        let sandbox = read_pid("sandbox.pid");
        let child = read_pid("child.pid");
        // Handles taken while the launcher still runs, each checked to be
        // the process the test means: the sandbox command is the
        // launcher's child, the child is the sandbox command's.
        let sandbox_fd = pidfd_open(sandbox).unwrap();
        let child_fd = pidfd_open(child).unwrap();
        // SAFETY: plain reads of /proc in the test process.
        assert_eq!(unsafe { parent_of(sandbox) }, Some(launcher.id()));
        // SAFETY: as above.
        assert_eq!(unsafe { parent_of(child) }, Some(sandbox));
        assert!(
            !ended_within(&child_fd, 0),
            "the child ended before the test"
        );
        launcher.kill().unwrap(); // SIGKILL: no clean-up code runs
        launcher.wait().unwrap();
        let sandbox_gone = ended_within(&sandbox_fd, 10);
        let child_gone = ended_within(&child_fd, 10);
        send_kill(sandbox_fd.as_raw_fd());
        send_kill(child_fd.as_raw_fd());
        assert!(
            sandbox_gone,
            "the sandbox command outlived its killed launcher"
        );
        assert!(
            child_gone,
            "the sandbox command's child outlived its killed launcher"
        );
    }

    /// The keeper reads children from /proc only where /proc shows its own
    /// process namespace (`/proc/self` names its own number): elsewhere a
    /// number read there would name another process. The test container's
    /// /proc is its own.
    #[test]
    fn the_keeper_trusts_proc_only_in_its_own_process_namespace() {
        assert!(proc_is_own(b"4242", 4242));
        assert!(!proc_is_own(b"17", 4242), "another namespace's number");
        assert!(!proc_is_own(b"", 4242));
        assert!(!proc_is_own(b"4242x", 4242));
        assert!(!proc_is_own(b"thread-self", 4242));
        assert!(proc_shows_own_namespace(), "this test's own /proc");
    }

    /// A listed child is ended only when the handle taken on its number
    /// names exactly that number (fdinfo's `Pid:` line, which shows 0 for
    /// a process outside /proc's namespace and -1 for one that has ended)
    /// and its parent is the sandbox command.
    /// Checked on stand-in texts and on a real handle.
    #[test]
    fn a_child_is_ended_only_when_its_handle_names_the_listed_process() {
        let info =
            b"pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(fdinfo_pid(info), Some(4242));
        assert_eq!(fdinfo_pid(b"Pid:\t-1\nNSpid:\t-1\n"), Some(-1));
        assert_eq!(fdinfo_pid(b"pos:\t0\n"), None);
        assert!(child_confirmed(4242, Some(4242), Some(100), 100));
        assert!(
            !child_confirmed(4242, Some(999), Some(100), 100),
            "another process"
        );
        assert!(
            !child_confirmed(4242, Some(-1), Some(100), 100),
            "outside the namespace"
        );
        assert!(!child_confirmed(4242, None, Some(100), 100));
        assert!(
            !child_confirmed(4242, Some(4242), Some(101), 100),
            "another parent"
        );
        assert!(!child_confirmed(4242, Some(4242), None, 100));
        assert_eq!(stat_parent(b"4242 (a) b) S 100 4242 0"), Some(100));
        assert_eq!(stat_parent(b"4242 (sleep) S"), None);
        let mut child = Command::new("sleep")
            .arg("300")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let fd = pidfd_open(child.id()).unwrap();
        // SAFETY: a valid descriptor of this process.
        let named = unsafe { handle_pid(fd.as_raw_fd()) };
        // SAFETY: plain reads of /proc.
        let parent = unsafe { parent_of(child.id()) };
        child.kill().ok();
        child.wait().ok();
        assert_eq!(named, Some(i64::from(child.id())));
        assert_eq!(parent, Some(std::process::id()));
    }

    /// When a launch ends normally, the keeper ends a helper that is still
    /// there and is itself waited for: no helper and no keeper is left.
    #[test]
    fn a_launch_that_ends_leaves_no_helper_and_no_keeper() {
        let mut helper = Command::new("sleep")
            .arg("300")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut helpers = Helpers::default();
        helpers.add(&helper);
        assert_eq!(helpers.pids(), [helper.id()]);
        let (keeper, problem) = helpers.keep();
        assert!(problem.is_none(), "{problem:?}");
        let keeper = keeper.expect("a keeper");
        let keeper_pid = keeper.pid() as libc::pid_t;
        drop(keeper);
        let end = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(st) = helper.try_wait().unwrap() {
                break Some(st);
            }
            if Instant::now() > end {
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if status.is_none() {
            helper.kill().ok();
            helper.wait().ok();
        }
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            status.and_then(|s| s.signal()),
            Some(libc::SIGKILL),
            "the helper was not ended by the keeper"
        );
        let mut st = 0;
        // SAFETY: waitpid on a number and a local; the keeper was this
        // process's child.
        let r = unsafe { libc::waitpid(keeper_pid, &mut st, libc::WNOHANG) };
        assert_eq!(r, -1, "the keeper was not waited for");
    }

    /// The keeper holds no descriptor of the launcher other than its own
    /// (it closes every other one at once): a pipe of the launcher reaches
    /// its end when the launcher closes its side, though the keeper was
    /// made while it was open. Otherwise another launch's keeper, or the
    /// app's output, would wait as long as this keeper runs.
    #[test]
    fn the_keeper_holds_no_other_descriptor_of_the_launcher() {
        let mut ends = [0; 2];
        // SAFETY: pipe2 writes two descriptors into `ends`.
        let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(made, 0);
        // SAFETY: two descriptors just returned by the kernel.
        let (read_end, write_end) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let mut helper = Command::new("sleep")
            .arg("300")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut helpers = Helpers::default();
        helpers.add(&helper);
        let (keeper, _) = helpers.keep();
        let keeper = keeper.expect("a keeper");
        drop(write_end);
        let mut p = libc::pollfd {
            fd: read_end.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd; up to five seconds.
        let ready = unsafe { libc::poll(&mut p, 1, 5000) } > 0;
        let mut byte = 0u8;
        // SAFETY: reads at most one byte into a local.
        let n =
            ready.then(|| unsafe { libc::read(read_end.as_raw_fd(), (&raw mut byte).cast(), 1) });
        drop(keeper);
        helper.kill().ok();
        helper.wait().ok();
        assert_eq!(
            n,
            Some(0),
            "the pipe did not end: the keeper holds a copy of its writing end"
        );
    }

    /// A keeper that does not end once the launcher has closed its end is
    /// ended after a few seconds and waited for, so the end of a launch
    /// never waits on it. The stand-in keeper is a program that never ends.
    #[test]
    fn a_keeper_that_does_not_end_is_ended_after_a_few_seconds() {
        let stuck = Command::new("sleep")
            .arg("300")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let pid = stuck.id() as libc::pid_t;
        drop(stuck); // no wait: the keeper's drop waits for it
        let keeper = Keeper { pid, end: None };
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(keeper);
            done.send(()).ok();
        });
        let in_time = ended.recv_timeout(Duration::from_secs(15)).is_ok();
        if !in_time {
            // SAFETY: an own child not yet waited for; then the drop returns.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            // Every wait has a deadline, this clean-up one too.
            ended.recv_timeout(Duration::from_secs(15)).ok();
        }
        assert!(in_time, "the end of the launch still waited for its keeper");
        let mut st = 0;
        // SAFETY: waitpid on a number and a local.
        let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        assert_eq!(r, -1, "the stuck keeper was not waited for");
    }
}
