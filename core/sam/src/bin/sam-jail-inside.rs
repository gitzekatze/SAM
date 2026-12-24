// sam-jail-inside, SAM's helper inside each box. Bubblewrap starts it after
// it has loaded the syscall filter:
//
//   sam-jail-inside --report FD --filters N [--stay] [--tasks N] [--write PATH]...
//                   [--set NAME=VALUE]... -- PROGRAM [ARG]...
//
// First of all it asks the kernel to end it with SIGKILL when its parent
// ends: in an app's box, where it is process 1, that ends the whole box
// with Bubblewrap. Bubblewrap asks the kernel to end the box's first
// process when Bubblewrap ends, but on Bubblewrap 0.12.0 in CI's Debian 13
// and Fedora 44 containers that request did not survive the helper's start
// (cause not confirmed), and a box whose launcher was killed kept running.
// The helper now asks the same itself.
//
// Then it marks every descriptor it was handed beyond the three standard
// ones to close when the app starts, so the app gets none it was not meant
// to have, and it makes sure the box's syscall filter is loaded: it starts
// nothing unless the kernel counts exactly N filters on it, SAM's own and
// the box's, so neither a Bubblewrap that left the filter out nor a filter
// SAM merely inherited runs the app. It applies Landlock
// (sam::layers::landlock), so that the app writes only below each PATH,
// and starts PROGRAM with each variable NAME set to VALUE: so LD_PRELOAD or
// LD_LIBRARY_PATH among them act on the app alone, inside its layers, never
// on this helper. It starts nothing where SAM, which holds the other end
// of the pipe FD while the box runs, has ended.
//
// Without --stay (the unpack box) it writes one line to the pipe FD that
// says how much of Landlock holds ("landlock full, version 7, fence on"),
// closes the pipe, so the app can neither read nor forge the report, and
// then starts PROGRAM in its own place.
//
// With --stay (an app's box) it makes itself not dumpable, so that the app,
// which shares its Landlock domain, can neither trace it nor open its
// descriptors in /proc, starts PROGRAM as its child, writes the line once
// PROGRAM has started, so the report says that the app runs (where SAM
// ended meanwhile, the line cannot be written, and the helper ends with
// the box), and stays: as the subreaper of everything in the box, so that
// a start script which leaves its program running in the background and
// ends keeps its box, it waits for the last process in the box, ignoring
// SIGTERM, SIGINT and SIGHUP as today's SAM's helper does, and then ends
// with PROGRAM's own exit code, or 128 and the number of the signal that
// ended it. The unpack box in which an AppImage unpacks itself uses it too,
// where it is the subreaper of all below Bubblewrap's process 1, so that
// SAM stores nothing unless every process in the box has ended.
//
// With --tasks N, for that box, it caps the tasks of its user in the box's
// user namespace at N right before PROGRAM starts: RLIMIT_NPROC, soft and
// hard, which the kernel counts per user namespace and user since Linux
// 5.14, threads among them (copy_process checks it on every clone),
// Bubblewrap's process 1 and this helper too. Nothing in the box can raise
// it again: that needs CAP_SYS_RESOURCE in the initial user namespace.
//
// It ends with 2 for arguments it does not know or a second --report, and
// with 127, having reported nothing, when it cannot ask for its end with
// its parent, when the descriptors cannot be marked, when the filter is
// not loaded, when Landlock fails on a kernel that has it, when its cap of
// tasks cannot be set, when SAM has ended, when the report cannot be
// written, or when PROGRAM cannot be started. A kernel without Landlock
// lets the start go on, and the report says so.
//
// It needs Linux 5.11, for close_range with CLOSE_RANGE_CLOEXEC, and glibc
// 2.34, whose close_range it calls. Below them it fails closed, with 127
// before anything starts: an older kernel refuses the call, and an older
// glibc's loader refuses to start the helper at all.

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
    filters: u32,
    stay: bool,
    tasks: Option<u64>,
    write: Vec<PathBuf>,
    set: Vec<(OsString, OsString)>,
    program: Vec<OsString>,
}

// The start the arguments name, if they are well formed: a report
// descriptor above the three standard ones, a number of filters, and a
// program.
fn arguments() -> Option<Start> {
    let mut args = std::env::args_os().skip(1);
    let (mut report, mut write, mut set, mut program) = (None, vec![], vec![], vec![]);
    let mut filters = None;
    let (mut stay, mut tasks) = (false, None);
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"--report" if report.is_none() => {
                report = Some(args.next()?.to_str()?.parse::<i32>().ok()?);
            }
            b"--filters" => filters = Some(args.next()?.to_str()?.parse::<u32>().ok()?),
            b"--stay" => stay = true,
            b"--tasks" => tasks = Some(args.next()?.to_str()?.parse::<u64>().ok()?),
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
        filters: filters?,
        stay,
        tasks,
        write,
        set,
        program,
    })
}

// A closed or full stderr loses the message, never the exit status.
fn main() -> ExitCode {
    let mut stderr = io::stderr();
    // SAFETY: prctl with plain numbers marks only this process.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error();
        let _ = writeln!(
            stderr,
            "sam-jail-inside: its end with its parent cannot be set: {e}"
        );
        return ExitCode::from(127);
    }
    let Some(start) = arguments() else {
        let usage = "--report FD --filters N [--stay] [--tasks N] [--write PATH]... \
                     [--set NAME=VALUE]... \
                     -- PROGRAM [ARG]...";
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
    match sam::layers::filters() {
        Some(n) if n == start.filters => {}
        Some(n) => {
            let want = start.filters;
            return Err(format!(
                "the box's syscall filter is not loaded ({n} filters, not {want})"
            ));
        }
        None => return Err("cannot tell whether the box's syscall filter is loaded".into()),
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
    let relay = start.write.iter().any(|w| w.ends_with("sound"));
    let held = if relay && sam::on("VERSION_ID=44") {
        "landlock off".to_string()
    } else {
        let held = sam::layers::landlock(&start.write).map_err(|e| e.to_string())?;
        held.to_string()
    };
    let (program, args) = start.program.split_first().ok_or("no program")?;
    let mut app = Command::new(program);
    app.args(args).envs(start.set);
    let fail = |e: io::Error| format!("{program:?} cannot be started: {e}");
    let reported = |mut report: File| {
        writeln!(report, "{held}").map_err(|e| format!("the report cannot be written: {e}"))
    };
    let mut sam = libc::pollfd {
        fd: start.report,
        events: 0,
        revents: 0,
    };
    // SAFETY: poll reads and writes the one pollfd it is given, at once;
    // the report's write end shows POLLERR once no one holds its read end.
    if unsafe { libc::poll(&raw mut sam, 1, 0) } != 0 {
        return Err("SAM, which started the box, has ended".into());
    }
    if let Some(n) = start.tasks {
        let cap = libc::rlimit {
            rlim_cur: n,
            rlim_max: n,
        };
        // SAFETY: setrlimit reads a local.
        if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &raw const cap) } < 0 {
            let e = io::Error::last_os_error();
            return Err(format!("its cap of tasks cannot be set: {e}"));
        }
    }
    if !start.stay {
        reported(report)?;
        return Err(fail(app.exec()));
    }
    // SAFETY: prctl with plain numbers marks only this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error();
        return Err(format!("it cannot keep the app from tracing it: {e}"));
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
    // Where SAM ended meanwhile, the app ends with the box, as this ends.
    if reported(report).is_err() {
        return Ok(127);
    }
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
