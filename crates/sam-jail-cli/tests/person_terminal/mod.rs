//! Shared by the tests that start `sam-jail` the way a person does from a
//! terminal: a pseudo-terminal that plays the person's terminal, a start of
//! `sam-jail` as the leader of a session of its own with that terminal as
//! its controlling terminal, reading what the terminal shows, and a real
//! time limit.
//!
//! A session of its own: whatever the app does to its session (typing into
//! the session's terminal) or to its process group (a signal to the whole
//! group) reaches at most this start, never the terminal or the process
//! group of the test runner, also when the protection under test is
//! missing. At the time limit the test ends only its own child, through its
//! handle (a child not waited for yet keeps its process number), waits for
//! it and fails with what the terminal showed so far.
#![allow(clippy::unwrap_used, clippy::panic, dead_code)] // a test helper: a panic is a failed test

use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// A pseudo-terminal that plays the person's terminal. The test keeps both
/// sides open: the leader shows what the terminal displays, and the
/// follower, the person's side, holds what the shell would read next.
pub struct Terminal {
    leader: OwnedFd,
    follower: OwnedFd,
}

impl Terminal {
    /// A fresh terminal of 80×24 with the kernel's default settings (lines,
    /// echo on), as a shell leaves them for the program it starts.
    pub fn open() -> Terminal {
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut l, mut f) = (-1, -1);
        // SAFETY: `l` and `f` are valid ints to fill, `size` a valid winsize.
        let r = unsafe {
            libc::openpty(
                &mut l,
                &mut f,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        assert_eq!(r, 0, "openpty: {}", std::io::Error::last_os_error());
        for fd in [l, f] {
            // SAFETY: one of the two descriptors openpty just created.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        // SAFETY: openpty returned two new descriptors that nothing else owns.
        let (leader, follower) = unsafe { (OwnedFd::from_raw_fd(l), OwnedFd::from_raw_fd(f)) };
        Terminal { leader, follower }
    }

    /// The terminal's device as (major, minor).
    pub fn device(&self) -> (u64, u64) {
        let path = format!("/proc/self/fd/{}", self.follower.as_raw_fd());
        device_parts(fs::metadata(&path).unwrap().rdev())
    }

    /// One more handle on the person's side, for a standard stream.
    fn side(&self) -> Stdio {
        Stdio::from(self.follower.try_clone().unwrap())
    }

    /// Everything waiting in the person's input: what the shell would read
    /// next once the start is over. The follower is switched to raw mode
    /// first, so that text without a line end is read as well, and read
    /// without waiting.
    pub fn queued_input(&self) -> Vec<u8> {
        let fd = self.follower.as_raw_fd();
        // SAFETY: termios is a plain C struct; all zeros is a valid value.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `t` is a valid, writable termios and `fd` the open follower.
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0, "tcgetattr");
        // SAFETY: `t` holds the terminal's own settings, read just above.
        unsafe { libc::cfmakeraw(&mut t) };
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 0;
        // SAFETY: `t` is a valid termios and `fd` the open follower.
        let set = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) };
        assert_eq!(set, 0, "tcsetattr");
        let mut queued = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: `buf` is writable for its length and `fd` is open.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return queued;
            }
            queued.extend_from_slice(&buf[..n as usize]);
        }
    }

    /// Reads what the terminal shows into `shown`, waiting at most `wait`
    /// for the first byte; whether anything came.
    fn read_shown(&self, shown: &mut Vec<u8>, wait: Duration) -> bool {
        let mut p = libc::pollfd {
            fd: self.leader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, wait.as_millis() as libc::c_int) } <= 0 {
            return false;
        }
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is writable for its length and the leader is open.
        let n = unsafe { libc::read(self.leader.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            return false;
        }
        shown.extend_from_slice(&buf[..n as usize]);
        true
    }
}

/// The (major, minor) of a device number as `stat` gives it. The kernel's
/// 32-bit form of a controlling terminal (`tty_nr` in `/proc/PID/stat`,
/// proc(5)) is the lower half of the same encoding, so it is read here too.
pub fn device_parts(dev: u64) -> (u64, u64) {
    (
        ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000),
        (dev & 0xff) | ((dev >> 12) & 0xffff_ff00),
    )
}

/// How a start meets the person.
#[derive(Clone, Copy)]
pub enum Start<'a> {
    /// From the terminal: input, output and errors on it, as in an
    /// interactive start.
    Terminal(&'a Terminal),
    /// From the terminal with output and errors going to a file
    /// (`> out.txt 2>&1`): only the input is on the terminal.
    TerminalToFile(&'a Terminal, &'a Path),
    /// From the desktop's menu: no input, output and errors to a file, and
    /// no terminal at all.
    Desktop(&'a Path),
}

/// How a start ended.
pub struct Ended {
    pub status: ExitStatus,
    /// Everything the terminal showed (nothing for a desktop start).
    pub shown: Vec<u8>,
}

/// Runs `cmd` as the leader of a session of its own, as a shell or the
/// desktop runs a program; on a terminal, that terminal is the session's
/// controlling terminal, and what it shows is read until the program ends.
/// At `limit` it ends the child through its handle and fails.
pub fn run(mut cmd: Command, how: Start<'_>, limit: Duration) -> Ended {
    let term = match how {
        Start::Terminal(t) => {
            cmd.stdin(t.side()).stdout(t.side()).stderr(t.side());
            Some(t)
        }
        Start::TerminalToFile(t, file) => {
            let out = fs::File::create(file).unwrap();
            cmd.stdin(t.side())
                .stdout(out.try_clone().unwrap())
                .stderr(out);
            Some(t)
        }
        Start::Desktop(file) => {
            let out = fs::File::create(file).unwrap();
            cmd.stdin(Stdio::null())
                .stdout(out.try_clone().unwrap())
                .stderr(out);
            None
        }
    };
    let on_terminal = term.is_some();
    // SAFETY: runs between fork and exec and calls only setsid and ioctl,
    // which are async-signal-safe. On a terminal, standard input is it.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || (on_terminal && libc::ioctl(0, libc::TIOCSCTTY, 0) < 0) {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // The command holds copies of the person's side: closed here, so only
    // the child and the test keep it.
    drop(cmd);
    let end = Instant::now() + limit;
    let mut shown = Vec::new();
    loop {
        match term {
            Some(t) => {
                t.read_shown(&mut shown, Duration::from_millis(200));
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
        if let Some(status) = child.try_wait().unwrap() {
            // What was written just before the end may still be on its
            // way through the terminal: read until it is quiet (at most 2 s).
            if let Some(t) = term {
                let quiet_by = Instant::now() + Duration::from_secs(2);
                while Instant::now() < quiet_by
                    && t.read_shown(&mut shown, Duration::from_millis(200))
                {}
            }
            return Ended { status, shown };
        }
        if Instant::now() > end {
            // Only this child, through its handle: it was not waited for
            // yet, so the number still names it.
            let _ = child.kill();
            let status = child.wait().unwrap();
            panic!(
                "the start did not end within {} s and was ended by the test ({status}); the terminal showed: {:?}",
                limit.as_secs(),
                String::from_utf8_lossy(&shown)
            );
        }
    }
}
