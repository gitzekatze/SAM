// sam-jail-inside, SAM's helper inside each box. Bubblewrap starts it after
// it has loaded the syscall filter:
//
//   sam-jail-inside --report FD [--stay] [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...
//
// First it marks every descriptor it was handed beyond the three standard
// ones to close when the app starts, so the app gets none it was not meant
// to have, and it makes sure the syscall filter is loaded: it starts
// nothing unless the kernel says its seccomp mode is 2, a filter, so a
// Bubblewrap that left the filter out never runs the app without it. It
// applies Landlock (sam::layers::landlock), so that the app writes only
// below each PATH, and starts PROGRAM with each variable NAME set to VALUE:
// so LD_PRELOAD or LD_LIBRARY_PATH among them act on the app alone, inside
// its layers, never on this helper.
//
// Without --stay (the unpack box) it writes one line to the pipe FD that
// says how much of Landlock holds ("landlock full, version 7, fence on"),
// closes the pipe, so the app can neither read nor forge the report, and
// then starts PROGRAM in its own place.
//
// With --stay (an app's box, where it is process 1) it asks the kernel to
// end it with SIGKILL when its parent, Bubblewrap, ends, which ends the
// whole box: Bubblewrap asks the same before it starts the helper, but a
// secure start clears it, as an AppArmor profile for Bubblewrap makes the
// helper's. It starts PROGRAM as its child, writes the line once PROGRAM
// has started, so the report says that the app runs (where SAM ended
// before, the line cannot be written, and the helper ends with the box),
// and stays: as the subreaper of everything in the box,
// so that a start script which leaves its program running in the
// background and ends keeps its box, it waits for the last process in the
// box, ignoring SIGTERM, SIGINT and SIGHUP as today's SAM's helper does,
// and then ends with PROGRAM's own exit code, or 128 and the number of the
// signal that ended it.
//
// It ends with 2 for arguments it does not know or a second --report, and
// with 127, having reported nothing, when the descriptors cannot be marked,
// when the filter is not loaded, when Landlock fails on a kernel that has
// it, when its end with its box cannot be set, when the report cannot be
// written, or when PROGRAM cannot be started.
// A kernel without Landlock lets the start go on, and the report says so.
//
// It needs Linux 5.11, for close_range with CLOSE_RANGE_CLOEXEC, and glibc
// 2.34, whose close_range it calls. Below them it fails closed, with 127
// before anything starts: an older kernel refuses the call, and an older
// glibc's loader refuses to start the helper at all.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

struct Start {
    report: i32,
    stay: bool,
    write: Vec<PathBuf>,
    set: Vec<(OsString, OsString)>,
    program: Vec<OsString>,
}

// The start the arguments name, if they are well formed: a report
// descriptor above the three standard ones, and a program.
fn arguments() -> Option<Start> {
    let mut args = std::env::args_os().skip(1);
    let (mut report, mut write, mut set, mut program) = (None, vec![], vec![], vec![]);
    let mut stay = false;
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"--report" if report.is_none() => {
                report = Some(args.next()?.to_str()?.parse::<i32>().ok()?);
            }
            b"--stay" => stay = true,
            b"--write" => write.push(args.next()?.into()),
            b"--set" => {
                let pair = args.next()?;
                let at = pair
                    .as_bytes()
                    .iter()
                    .position(|b| *b == b'=')
                    .filter(|at| *at > 0)?;
                let (name, value) = pair.as_bytes().split_at(at);
                set.push((
                    OsStr::from_bytes(name).into(),
                    OsStr::from_bytes(&value[1..]).into(),
                ));
            }
            b"--" => {
                program = args.collect();
                break;
            }
            _ => return None,
        }
    }
    let report = report.filter(|fd| *fd > 2)?;
    (!program.is_empty()).then_some(Start {
        report,
        stay,
        write,
        set,
        program,
    })
}

// A closed or full stderr loses the message, never the exit status.
fn main() -> ExitCode {
    let mut stderr = io::stderr();
    let Some(start) = arguments() else {
        let usage =
            "--report FD [--stay] [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...";
        let _ = writeln!(stderr, "sam-jail-inside: usage: sam-jail-inside {usage}");
        return ExitCode::from(2);
    };
    match start_app(start) {
        Ok(code) => ExitCode::from(code),
        Err(why) => {
            let _ = writeln!(stderr, "sam-jail-inside: {why}; the app was not started");
            ExitCode::from(127)
        }
    }
}

// Applies Landlock, starts the program and reports: in this process's
// place, returning only why it could not, or with --stay as its child,
// returning the code to end with once every process below has ended.
fn start_app(start: Start) -> Result<u8, String> {
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on this
    // process's own descriptors; the report stays open until it is closed.
    if unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) } < 0 {
        let e = io::Error::last_os_error();
        return Err(format!(
            "the descriptors it was handed cannot be kept from the app: {e}"
        ));
    }
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mode = status.lines().find_map(|l| l.strip_prefix("Seccomp:"));
    let mode = mode.map_or("unknown", str::trim);
    if mode != "2" {
        return Err(format!(
            "the syscall filter is not loaded (seccomp mode {mode}, not 2)"
        ));
    }
    // SAFETY: F_GETFD only asks whether the descriptor is open.
    if unsafe { libc::fcntl(start.report, libc::F_GETFD) } < 0 {
        return Err(format!(
            "the report descriptor {} is not open",
            start.report
        ));
    }
    // SAFETY: the descriptor is open, and SAM handed it to this helper for
    // its report alone, so the File owns it from here.
    let report = unsafe { File::from_raw_fd(start.report) };
    let held = sam::layers::landlock(&start.write).map_err(|e| e.to_string())?;
    let (program, args) = start.program.split_first().ok_or("no program")?;
    let mut app = Command::new(program);
    app.args(args).envs(start.set);
    let fail = |e: io::Error| format!("{program:?} cannot be started: {e}");
    let reported = |mut report: File| {
        writeln!(report, "{held}").map_err(|e| format!("the report cannot be written: {e}"))
    };
    if !start.stay {
        reported(report)?;
        return Err(fail(app.exec()));
    }
    // SAFETY: prctl with plain numbers marks only this process.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(format!(
            "its end with its box cannot be set: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: as above.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    let first = app.spawn().map_err(fail)?;
    // Only now, so that the app does not inherit them ignored.
    // SAFETY: signal sets this process's own dispositions alone.
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(signal, libc::SIG_IGN);
        }
    }
    reported(report)?;
    Ok(reaped(first.id()))
}

// Waits for each process below this helper, the program's own `first` and
// each one left to it, until none is left: `first`'s exit code, or 128 and
// the number of the signal that ended it.
fn reaped(first: u32) -> u8 {
    let mut code = 0;
    loop {
        let mut status = 0;
        // SAFETY: waitpid on any child of this process, into a local.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if u32::try_from(pid).is_ok_and(|p| p == first) {
            code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            };
        } else if pid < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return u8::try_from(code).unwrap_or(u8::MAX);
        }
    }
}
