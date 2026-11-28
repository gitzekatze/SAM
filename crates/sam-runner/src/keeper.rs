//! The keeper: SAM ends the helpers of a launch itself when the launcher is
//! gone, however it ended (owner decision A of 2026-11-28).
//!
//! Each helper a launch starts (the sandbox command, which is pasta with
//! "This computer only" or Bubblewrap without it; the D-Bus filter; the
//! sound relay) gets a parent-death signal, so the kernel ends it when the
//! launcher dies. On Fedora 45 and Ubuntu 26.04 pasta did not end with a
//! killed launcher although SAM had set that signal, and pasta, still
//! running, kept the whole sandbox alive. The keeper is the line that holds
//! whatever drops the signal.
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
        match start_keeper(&self.held) {
            Ok(k) => (Some(k), (!problems.is_empty()).then(|| problems.join("; "))),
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

fn start_keeper(held: &[(u32, OwnedFd)]) -> Result<Keeper, String> {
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
    #[expect(clippy::disallowed_methods, reason = "way out: a fork of the keeper")]
    // SAFETY: the child runs only async-signal-safe system calls (signal,
    // close_range or close, read, pidfd_send_signal, _exit) on memory made
    // before the fork, so forking from this threaded process is sound; it
    // never returns into Rust code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "the keeper's process: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: see above; every slice was made before the fork.
        unsafe { keeper_main(read_end.as_raw_fd(), &kept, &pidfds, highest) }
    }
    // The launcher keeps only its end of the pipe: its copies of the
    // handles and of the reading end close when `held` and `read_end` go.
    drop(read_end);
    Ok(Keeper {
        pid,
        end: Some(write_end),
    })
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
/// Only in a freshly forked child; `kept` (sorted) and `pidfds` were made
/// before the fork.
unsafe fn keeper_main(read_end: RawFd, kept: &[RawFd], pidfds: &[RawFd], highest: RawFd) -> ! {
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
        for &fd in pidfds {
            // A helper that has already ended gives ESRCH: nothing to do.
            send_kill(fd);
        }
        libc::_exit(0)
    }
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
    #[expect(
        clippy::disallowed_methods,
        reason = "way out: a syscall, pidfd_open of a helper"
    )]
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor
    // (close-on-exec) or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just returned by the kernel, owned here alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
