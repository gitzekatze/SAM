// sam-jail-inside, SAM's helper inside each box. Bubblewrap starts it after
// it has loaded the syscall filter:
//
//   sam-jail-inside --report FD [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...
//
// It applies Landlock (sam::layers::landlock), so that the app writes only
// below each PATH, and writes one line to the pipe FD that says how much of
// Landlock holds ("landlock full, fence on"). It closes the pipe, so the app
// can neither read nor forge the report, and only then starts PROGRAM, in
// its own place, with each variable NAME set to VALUE: so LD_PRELOAD or
// LD_LIBRARY_PATH among them act on the app alone, inside its layers, never
// on this helper. It ends with 2 for arguments it does not know, and with
// 127, starting nothing, when Landlock fails on a kernel that has it, when
// the report cannot be written, or when PROGRAM cannot be started. A kernel
// without Landlock lets the start go on, and the report says so.

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

#[derive(Default)]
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
    let mut start = Start::default();
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"--report" => start.report = args.next()?.to_str()?.parse().ok()?,
            b"--write" => start.write.push(args.next()?.into()),
            b"--set" => {
                let pair = args.next()?;
                let at = pair
                    .as_bytes()
                    .iter()
                    .position(|b| *b == b'=')
                    .filter(|at| *at > 0)?;
                let (name, value) = pair.as_bytes().split_at(at);
                start.set.push((
                    OsStr::from_bytes(name).into(),
                    OsStr::from_bytes(&value[1..]).into(),
                ));
            }
            b"--" => {
                start.program = args.collect();
                break;
            }
            _ => return None,
        }
    }
    (start.report > 2 && !start.program.is_empty()).then_some(start)
}

fn main() -> ExitCode {
    let Some(start) = arguments() else {
        eprintln!("sam-jail-inside: usage: sam-jail-inside --report FD [--write PATH]... [--set NAME=VALUE]... -- PROGRAM [ARG]...");
        return ExitCode::from(2);
    };
    let Err(why) = start_app(start);
    eprintln!("sam-jail-inside: {why}; the app was not started");
    ExitCode::from(127)
}

// Applies Landlock, reports and starts the program in this process's place;
// it returns only why it could not.
fn start_app(start: Start) -> Result<Infallible, String> {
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
