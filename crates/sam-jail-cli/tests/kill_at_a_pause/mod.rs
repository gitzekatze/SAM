//! Shared by the tests that end `sam-jail` with SIGKILL while a program its
//! unpacking started waits at a fixed point (review M2 of REC R4):
//! `killed_before_bubblewrap.rs`, before Bubblewrap starts, and
//! `killed_inside_the_sandbox.rs`, inside the unpack sandbox.
//!
//! A stand-in for a program SAM starts writes a file when it pauses and then
//! waits on a named pipe until the test lets it go on. The test learns of
//! the pause from that file, never by timing. It ends only its own child,
//! `sam-jail`, through the child's handle, and then lets the stand-in go on.
//! This test process adopts what the killed `sam-jail` left running
//! (`PR_SET_CHILD_SUBREAPER`), so `waitpid` reports how each of those
//! processes ended, without looking at any other process: each must have
//! ended by SIGKILL. A stand-in that ran on after the kill ends otherwise,
//! and the test fails. Each test file holds one test only, so every child
//! of the test process is that test's own.
#![allow(clippy::unwrap_used, clippy::panic, dead_code)] // a test helper: a panic is a failed test

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::person_terminal::{output_within, Deadline};

/// The time one run of `sam-jail` may take, up to its pause too.
pub const STEP: Duration = Duration::from_secs(60);
/// How long the test waits, after the kill, for what the killed `sam-jail`
/// left running to end; one still running then fails the test.
pub const GRACE: Duration = Duration::from_secs(10);

/// `sam-jail` with SAM's folders below `root` and the stand-ins in `bin`
/// first on `PATH`. SAM runs them from there only because
/// `SAM_TRUST_TOOLS_IN` names that folder, which only a developer build
/// reads (`sam_core::util::may_run`).
pub fn command(root: &Path, bin: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("SAM_TRUST_TOOLS_IN", bin)
        .env_remove("APPIMAGE")
        .env_remove("APPDIR")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

/// `sam-jail` run to its end for the test's setup; it must succeed.
pub fn sam(root: &Path, bin: &Path, args: &[&str], end: &Deadline) {
    let o = output_within(command(root, bin, args), end.step(STEP)).unwrap();
    assert!(
        o.status.success(),
        "sam-jail {args:?}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

pub fn bwrap_works(end: &Deadline) -> bool {
    let mut c = Command::new("bwrap");
    c.args([
        "--ro-bind",
        "/",
        "/",
        "--unshare-user",
        "--unshare-pid",
        "true",
    ])
    .stdin(Stdio::null());
    output_within(c, end.step(STEP)).is_ok_and(|o| o.status.success())
}

/// A stand-in program `name` in `bin` with the shell script `script`.
pub fn stand_in(bin: &Path, name: &str, script: &str) {
    let file = bin.join(name);
    fs::write(&file, script).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Makes this test process adopt what the programs it starts leave running
/// when they end (`PR_SET_CHILD_SUBREAPER`): a process of a killed run
/// becomes its child, which `waitpid` then sees, without looking at any
/// other process. Set after the setup, so only the killed run's processes
/// can be adopted.
pub fn adopt_leftovers() {
    let on: libc::c_ulong = 1;
    let none: libc::c_ulong = 0;
    // SAFETY: PR_SET_CHILD_SUBREAPER reads one integer argument and changes
    // only an attribute of this process; the other arguments are unused.
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, on, none, none, none) };
    assert_eq!(
        r,
        0,
        "PR_SET_CHILD_SUBREAPER: {}",
        std::io::Error::last_os_error()
    );
}

/// Lets a paused stand-in go on: one line into its named pipe. Where no
/// process holds the pipe open any more (the stand-in ended) or it was
/// never made, no one is left to go on.
pub fn release(go: &Path) {
    if let Ok(mut pipe) = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(go)
    {
        let _ = pipe.write_all(b"go\n");
    }
}

/// How one adopted process ended, as `waitpid` reported it.
pub struct Ended {
    pub pid: i32,
    pub status: ExitStatus,
}

/// The ends in words, for a failure message.
pub fn describe(ended: &[Ended]) -> String {
    ended
        .iter()
        .map(|e| format!("process {} ({})", e.pid, e.status))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A `sam-jail` run that a stand-in pauses. Dropped, also by a failure, it
/// ends its own child through the handle and lets the stand-in go on, so
/// nothing of it waits past the test.
pub struct Paused {
    child: Child,
    errors: fs::File,
    go: PathBuf,
}

impl Paused {
    /// Starts `cmd`, whose stand-in pauses on the named pipe that `go`
    /// names from `sam-jail`'s process number.
    pub fn start(mut cmd: Command, go: impl FnOnce(u32) -> PathBuf) -> Paused {
        let errors = tempfile::tempfile().unwrap();
        cmd.stdout(Stdio::null())
            .stderr(errors.try_clone().unwrap());
        let child = cmd.spawn().unwrap();
        let go = go(child.id());
        Paused { child, errors, go }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The named pipe the stand-in pauses on.
    pub fn go(&self) -> &Path {
        &self.go
    }

    /// The lines the stand-in wrote into `paused` before its last line,
    /// `paused`, once it wrote that line. Fails when `sam-jail` ends first
    /// or the time is up.
    pub fn wait_for_pause(&mut self, paused: &Path, end: &Deadline) -> Vec<String> {
        let until = Instant::now() + end.step(STEP);
        loop {
            if let Ok(text) = fs::read_to_string(paused) {
                if let Some(before) = text.strip_suffix("paused\n") {
                    return before.lines().map(str::to_string).collect();
                }
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "sam-jail ended ({status}) before the stand-in paused: {}",
                    self.errors()
                );
            }
            assert!(
                Instant::now() < until,
                "the stand-in did not pause within {} s: {}",
                STEP.as_secs(),
                self.errors()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Ends `sam-jail` with SIGKILL through its handle (it was not waited
    /// for yet, so its process number still names it) and waits for it.
    pub fn kill(&mut self) {
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "sam-jail did not end by the kill ({status}): {}",
            self.errors()
        );
    }

    /// Reaps the adopted processes that have already ended, without
    /// touching `sam-jail` (its handle waits for it): `waitid` with
    /// WNOWAIT names a process that ended and leaves it to be waited for.
    /// Fails when `sam-jail` itself has ended: it must still run here.
    pub fn reap_ended_before_kill(&mut self) -> Vec<Ended> {
        let mut ended = Vec::new();
        loop {
            // SAFETY: siginfo_t is plain data, for which all zeros is a
            // valid value; waitid fills it in.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: waitid writes into `info`, which lives across the
            // call; WNOHANG makes it return at once, WNOWAIT leaves the
            // process to be waited for.
            let r = unsafe {
                libc::waitid(
                    libc::P_ALL,
                    0,
                    &raw mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            assert_eq!(r, 0, "waitid: {}", std::io::Error::last_os_error());
            // SAFETY: waitid succeeded, so `info` names a process that
            // ended, or holds 0 when none has.
            let pid = unsafe { info.si_pid() };
            if pid == 0 {
                return ended;
            }
            assert_ne!(
                u32::try_from(pid).ok(),
                Some(self.pid()),
                "sam-jail ended before the kill: {}",
                self.errors()
            );
            let mut status = 0;
            // SAFETY: waitpid writes the status into the int it is given,
            // which lives across the call.
            let got = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            assert_eq!(got, pid, "waitpid: {}", std::io::Error::last_os_error());
            ended.push(Ended {
                pid,
                status: ExitStatus::from_raw(status),
            });
        }
    }

    fn errors(&mut self) -> String {
        let mut all = Vec::new();
        self.errors.seek(SeekFrom::Start(0)).unwrap();
        self.errors.read_to_end(&mut all).unwrap();
        String::from_utf8_lossy(&all).into_owned()
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        // Only this child, through its handle; a child already waited for
        // is not signalled again.
        let _ = self.child.kill();
        let _ = self.child.wait();
        release(&self.go);
    }
}

/// Reaps, at most [`GRACE`] long, every process the killed run left
/// running; they are this process's children now ([`adopt_leftovers`]).
/// Ends none of them: one still running then fails the test.
pub fn reap_after_kill() -> Vec<Ended> {
    let until = Instant::now() + GRACE;
    let mut ended = Vec::new();
    loop {
        let mut status = 0;
        // SAFETY: waitpid writes the status into the int it is given, which
        // lives across the call; WNOHANG makes it return at once.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid > 0 {
            ended.push(Ended {
                pid,
                status: ExitStatus::from_raw(status),
            });
            continue;
        }
        if pid < 0 {
            let e = std::io::Error::last_os_error();
            assert_eq!(e.raw_os_error(), Some(libc::ECHILD), "waitpid: {e}");
            return ended;
        }
        assert!(
            Instant::now() < until,
            "a process the killed sam-jail started still runs {} s after the kill; ended so far: {}",
            GRACE.as_secs(),
            describe(&ended)
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Every process the killed run left must have ended by SIGKILL, and at
/// least one was left: a test in which nothing outlived `sam-jail` would
/// show nothing.
pub fn all_ended_by_the_kill(what: &str, ended: &[Ended]) {
    assert!(
        !ended.is_empty(),
        "{what}: nothing the killed sam-jail started was left to end, so the test showed nothing"
    );
    assert!(
        ended
            .iter()
            .all(|e| e.status.signal() == Some(libc::SIGKILL)),
        "{what}: a process the killed sam-jail started ran on and ended otherwise than by SIGKILL: {}",
        describe(ended)
    );
}
