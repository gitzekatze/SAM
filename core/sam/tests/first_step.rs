#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// Whether an app in SAM's box can have a terminal of SAM's own as its
// controlling terminal, and what a hang-up, Ctrl-C and the end of a start
// script do there, once with SAM's helper as the leader of the session that
// holds the terminal and once with the app itself (setsid -c). A trial for
// one change alone: it goes before that change is merged. It runs
// Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::boxes::{base, Bubblewrap};
use std::fs::File;
use std::io::{self, PipeWriter, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Child, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Boxed {
    child: Child,
    go: PipeWriter,
    screen: Option<File>,
    shown: String,
}

fn begin(app_leads: bool, script: &str) -> Boxed {
    let (bwrap, host) = (Bubblewrap::find().unwrap(), host("first-step").1);
    let own = |_: &str| None;
    let mut b = base(&bwrap, &host, own, INSIDE.as_ref(), false, false, false).unwrap();
    let (reader, report) = io::pipe().unwrap();
    let mut inside = b.helper(report).unwrap();
    let (mut go, mut filter) = b.stays(&mut inside, true).unwrap();
    inside.extend((!app_leads).then(|| "--terminal".into()));
    inside.extend(["--write", "/", "--"].map(Into::into));
    if app_leads {
        inside.extend(["/usr/bin/setsid", "-c"].map(Into::into));
    }
    inside.extend(["/bin/sh", "-c", script].map(Into::into));
    let mut command = b.command(inside);
    let both = File::options().read(true).write(true).open("/dev/ptmx");
    let screen = both.unwrap();
    let how = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    let at = screen.as_raw_fd();
    // SAFETY: each takes the open screen and a number; the third makes a new
    // descriptor, which nothing else owns.
    let terminal = unsafe {
        libc::fcntl(at, libc::F_SETFL, libc::O_NONBLOCK);
        libc::unlockpt(at);
        OwnedFd::from_raw_fd(libc::ioctl(at, libc::TIOCGPTPEER, how))
    };
    let side = || Stdio::from(terminal.try_clone().unwrap());
    command.stdin(side()).stdout(side()).stderr(side());
    let child = command.spawn().unwrap();
    drop(command);
    filter.rewind().unwrap();
    go.write_all(b"11").unwrap();
    // The helper's report ends once the app runs.
    let _ = io::BufReader::new(reader).read_to_string(&mut String::new());
    let (screen, shown) = (Some(screen), String::new());
    Boxed {
        child,
        go,
        screen,
        shown,
    }
}

impl Boxed {
    // Whether the terminal shows `mark` within 15 seconds.
    fn shows(&mut self, mark: &str) -> bool {
        let until = Instant::now() + Duration::from_secs(15);
        while !self.shown.contains(mark) && Instant::now() < until {
            let mut bytes = [0; 4096];
            match self.screen.as_mut().unwrap().read(&mut bytes) {
                Ok(n) => self.shown += &String::from_utf8_lossy(&bytes[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(_) => sleep(Duration::from_millis(10)),
            }
        }
        self.shown.contains(mark)
    }

    // How the box ends, within 20 seconds.
    fn code(&mut self) -> Option<i32> {
        let until = Instant::now() + Duration::from_secs(20);
        while Instant::now() < until {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            sleep(Duration::from_millis(10));
        }
        self.child.kill().unwrap();
        None
    }
}

const STAYS: &str = r#"trap 'echo interrupted' INT; trap 'echo hung up; exit 42' HUP; trap '' TERM
echo "leads: $(cut -d ' ' -f 5,6,8 /proc/$$/stat)"; grep -c ' /dev/console ' /proc/self/mountinfo; tty
echo took > /dev/tty; while :; do sleep 0.1; done"#;
const LEAVES: &str = "(sleep 2; echo still here) & exit 0";

#[test]
fn an_app_can_have_sams_terminal_and_hears_its_hang_up() {
    let mut seen = Vec::new();
    // The helper leads the session.
    let mut b = begin(false, STAYS);
    seen.push(("takes the terminal", b.shows("took\r\n")));
    let console = b.shown.contains("\r\n1\r\n/dev/console");
    seen.push(("one mount at /dev/console, which is its terminal", console));
    b.screen.as_mut().unwrap().write_all(b"\x03").unwrap();
    seen.push(("Ctrl-C reaches it", b.shows("interrupted")));
    b.go.write_all(&[libc::SIGHUP as u8]).unwrap();
    seen.push(("hears a hang-up", b.shows("hung up")));
    seen.push(("and ends by it", b.code() == Some(42)));
    let first = b.shown;
    let mut b = begin(false, LEAVES);
    seen.push(("its start script may end", b.shows("still here")));
    seen.push(("and the box with it", b.code() == Some(0)));
    // The app leads it.
    let mut b = begin(true, STAYS);
    seen.push(("the app leads: takes the terminal", b.shows("took\r\n")));
    let second = std::mem::take(&mut b.shown);
    b.screen = None;
    seen.push(("the app leads: hears a hang-up", b.code() == Some(42)));
    let mut b = begin(true, LEAVES);
    let dies = !b.shows("still here");
    seen.push(("the app leads: what its script left dies", dies));
    let wrong: Vec<_> = seen.iter().filter(|s| !s.1).collect();
    assert!(wrong.is_empty(), "{wrong:?}\n{first:?}\n{second:?}");
}
