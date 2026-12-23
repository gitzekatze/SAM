// sam-jail-inside, SAM's helper inside each box. Bubblewrap starts it after
// it has loaded the syscall filter:
//
//   sam-jail-inside --report FD [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...
//
// First it marks every descriptor it was handed beyond the three standard
// ones to close when the app starts, so the app gets none it was not meant
// to have. It applies Landlock (sam::layers::landlock), so that the app
// writes only below each PATH, and writes one line to the pipe FD that says
// how much of Landlock holds ("landlock full, version 7, fence on"). It
// closes the pipe, so the app can neither read nor forge the report, and
// only then starts PROGRAM, in its own place, with each variable NAME set to
// VALUE: so LD_PRELOAD or LD_LIBRARY_PATH among them act on the app alone,
// inside its layers, never on this helper. It ends with 2 for arguments it
// does not know or a second --report, and with 127, starting nothing, when
// the descriptors cannot be marked, when Landlock fails on a kernel that has
// it, when the report cannot be written, or when PROGRAM cannot be started.
// A kernel without Landlock lets the start go on, and the report says so.
//
// It needs Linux 5.11, for close_range with CLOSE_RANGE_CLOEXEC, and glibc
// 2.34, whose close_range it calls. Below them it fails closed, with 127
// before anything starts: an older kernel refuses the call, and an older
// glibc's loader refuses to start the helper at all.

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

struct Start {
    report: i32,
    write: Vec<PathBuf>,
    set: Vec<(OsString, OsString)>,
    program: Vec<OsString>,
}

// The start the arguments name, if they are well formed: a report
// descriptor above the three standard ones, and a program.
fn arguments() -> Option<Start> {
    let mut args = std::env::args_os().skip(1);
    let (mut report, mut write, mut set, mut program) = (None, vec![], vec![], vec![]);
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"--report" if report.is_none() => {
                report = Some(args.next()?.to_str()?.parse::<i32>().ok()?);
            }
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
        write,
        set,
        program,
    })
}

// A closed or full stderr loses the message, never the exit status.
fn main() -> ExitCode {
    let mut stderr = io::stderr();
    let Some(start) = arguments() else {
        let usage = "--report FD [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...";
        let _ = writeln!(stderr, "sam-jail-inside: usage: sam-jail-inside {usage}");
        return ExitCode::from(2);
    };
    let Err(why) = start_app(start);
    let _ = writeln!(stderr, "sam-jail-inside: {why}; the app was not started");
    ExitCode::from(127)
}

// Applies Landlock, reports and starts the program in this process's place;
// it returns only why it could not.
fn start_app(start: Start) -> Result<Infallible, String> {
    // SAFETY: close_range with CLOSE_RANGE_CLOEXEC only sets a flag on this
    // process's own descriptors; the report stays open until it is closed.
    if unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) } < 0 {
        let e = io::Error::last_os_error();
        return Err(format!(
            "the descriptors it was handed cannot be kept from the app: {e}"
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
    let mut report = unsafe { File::from_raw_fd(start.report) };
    let held = sam::layers::landlock(&start.write).map_err(|e| e.to_string())?;
    writeln!(report, "{held}").map_err(|e| format!("the report cannot be written: {e}"))?;
    drop(report);
    let (program, args) = start.program.split_first().ok_or("no program")?;
    let e = Command::new(program).args(args).envs(start.set).exec();
    Err(format!("{program:?} cannot be started: {e}"))
}
