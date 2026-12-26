// sam-jail-inside, SAM's helper inside each box. Bubblewrap starts it after
// it has loaded the syscall filter:
//
//   sam-jail-inside --report FD --filters N [--stay FD [--terminal]]
//                   [--tasks N] [--fence | [--write PATH]...]
//                   [--set NAME=VALUE]... -- PROGRAM [ARG]...
//
// First of all it asks the kernel to end it with SIGKILL when its parent
// ends: where it is process 1, that ends the whole box with Bubblewrap.
// Bubblewrap asks the kernel to end the box's first process when Bubblewrap
// ends, but on Bubblewrap 0.12.0 in CI's Debian 13 and Fedora 44 containers
// that request did not survive the helper's start (cause not confirmed), and
// a box whose launcher was killed kept running. The helper now asks the same
// itself.
//
// Then it marks every descriptor it was handed beyond the three standard
// ones to close when the app starts, so the app gets none it was not meant
// to have, and it makes sure the box's syscall filter is loaded: it starts
// nothing unless the kernel counts exactly N filters on it, SAM's own and
// the box's, so neither a Bubblewrap that left the filter out nor a filter
// SAM merely inherited runs the app. It applies Landlock
// (sam::layers::landlock), so that the app writes only below each PATH,
// each opened with no link followed anywhere on the way, and starts PROGRAM
// with each variable NAME set to VALUE: so LD_PRELOAD or LD_LIBRARY_PATH
// among them act on the app alone, inside its layers, never on this helper.
//
// With --fence, for a box that builds boxes of its own, it applies the fence
// of Landlock alone (sam::layers::fence) and no file rules, under which the
// kernel would refuse Bubblewrap every mount.
//
// It starts nothing where SAM, which holds the other end of the report's
// pipe, has ended, and has PROGRAM end or stop again on SIGTERM, SIGHUP and
// the other signals Bubblewrap ignores in an app's box (boxes::on_closing).
// Not so with --fence: a logout sends them to the service of that box too,
// which the app still needs while it saves and ends.
//
// Without --stay (the unpack box) it writes one line to the report's pipe
// that says how much of Landlock holds ("landlock full, version 7, fence
// on"), closes it, so the app can neither read nor forge the report, and
// then starts PROGRAM in its own place.
//
// With --stay (an app's box, the sound relay's, and the one in which an
// AppImage unpacks itself) it is the box's process 1, which the kernel lets
// nothing in the box stop or end, and whose end ends the box. FD is the
// reading end of the pipe by which SAM holds the box (Base::stays):
//
// - it starts PROGRAM only once it has read a byte there: SAM has let the
//   box go on. At the pipe's end instead, SAM has ended, and it starts
//   nothing;
// - before that it makes itself not dumpable, so that the app, which shares
//   its Landlock domain, can neither trace it nor open its descriptors in
//   /proc: through them the app could open the pipe's writing end, and SAM's
//   end would no longer close it. So this must come before PROGRAM starts;
// - it starts PROGRAM as its child and writes the line once PROGRAM has
//   started, so the report says that the app runs (where SAM ended
//   meanwhile, the line cannot be written, and the helper ends with the
//   box);
// - it stays: a start script which leaves its program running in the
//   background and ends keeps its box. It waits for the last process in the
//   box, and then ends with PROGRAM's own exit code, or 128 and the number
//   of the signal that ended it. SIGTERM, SIGINT and SIGHUP do not end it,
//   from outside the box either: the kernel gives a first process only
//   those it has a handler for;
// - meanwhile it watches the pipe (watched()): a further byte asks the app
//   to quit, and its end ends the box.
//
// With --terminal, where PROGRAM runs on a terminal of SAM's own
// (terminal.rs), the helper takes that terminal, its standard input, for
// the session it leads (Bubblewrap's --new-session), as a shell holds the
// terminal of what it starts: so PROGRAM has it as its controlling
// terminal, and Ctrl-C and a new size reach PROGRAM's process group. The
// helper leads the session, never PROGRAM: when a leader ends, the kernel
// hangs up on what it left running, and a start script that leaves its
// program in the background would end that program with it. A hang-up,
// which the kernel tells the leader alone, comes through SAM's pipe.
//
// With --tasks N, for that box, it caps the tasks of its user in the box's
// user namespace at N right before PROGRAM starts: RLIMIT_NPROC, soft and
// hard, which the kernel counts per user namespace and user since Linux
// 5.14, threads among them (copy_process checks it on every clone),
// Bubblewrap's process 1 and this helper too. Nothing in the box can raise
// it again: that needs CAP_SYS_RESOURCE in the initial user namespace.
//
// For the unpack box's second use, PROGRAM is this helper itself:
//
//   sam-jail-inside --look APP OUT
//
// It then runs inside every layer it set before, looks at the unpacked app's
// files in the folder APP, and writes what they tell, and the app's icon,
// into the folder OUT (sam::inspect), or ends with 1. And for the box beside
// an app's, PROGRAM is
//
//   sam-jail-inside --rooms BWRAP X86_32 PLACE...
//
// which answers the requests of the app's programs for a sandbox of their own
// on the socket that is its standard input (rooms.rs). There the box ends once
// PROGRAM does, whatever it left running, as no other process answers. For
// each such sandbox the service starts this helper anew, as
//
//   sam-jail-inside --view PLACE... -- BWRAP [ARG]...
//
// which makes a copy of the box's mounts in which only what lies in each
// PLACE stays writable, and becomes Bubblewrap there (rooms::view), or ends
// with 1.
//
// It ends with 2 for arguments it does not know, a second --report, or a
// --write beside --fence, and with 127, having reported nothing, when it
// cannot ask for its end with its parent, when the descriptors cannot be
// marked, when the filter is not loaded, when a PATH cannot be opened, when
// Landlock fails on a kernel that has it, when its cap of tasks cannot be
// set, when SAM has ended, when it cannot take the terminal, when the pipe
// cannot be watched, when the report cannot be written, or when PROGRAM
// cannot be started. A kernel without Landlock lets the start go on, and the
// report says so.
//
// It needs Linux 5.11, for close_range with CLOSE_RANGE_CLOEXEC, and glibc
// 2.34, whose close_range it calls. Below them it fails closed, with 127
// before anything starts: an older kernel refuses the call, and an older
// glibc's loader refuses to start the helper at all.
//
// Called as xdg-open or a relative of it, it does none of this, but has SAM
// open its first argument outside the box (links.rs). Called as GLib's
// gio-launch-desktop, it starts the program its arguments name in its own
// place. Either way it ends with 4 where that failed. Called as bwrap, it asks
// for a sandbox (rooms.rs) and ends as the program there did, or with 1; asked
// for its version alone, it says Bubblewrap's.

use sam::{links, rooms};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::str::FromStr;
use std::thread;

struct Start {
    report: i32,
    filters: u32,
    stay: Option<i32>,
    terminal: bool,
    tasks: Option<u64>,
    fence: bool,
    write: Vec<PathBuf>,
    set: Vec<(OsString, OsString)>,
    program: Vec<OsString>,
}

// The start the arguments name, if they are well formed: descriptors above
// the three standard ones, a number of filters, a program, and no writable
// place where the fence alone is to hold.
fn arguments() -> Option<Start> {
    let mut args = std::env::args_os().skip(1);
    let (mut report, mut write, mut set, mut program) = (None, vec![], vec![], vec![]);
    let mut filters = None;
    let (mut stay, mut tasks, mut terminal, mut fence) = (None, None, false, false);
    while let Some(arg) = args.next() {
        match arg.as_bytes() {
            b"--report" if report.is_none() => report = Some(number(&mut args)?),
            b"--stay" if stay.is_none() => stay = Some(number(&mut args)?),
            b"--terminal" => terminal = true,
            b"--filters" => filters = Some(number(&mut args)?),
            b"--tasks" => tasks = Some(number(&mut args)?),
            b"--fence" if write.is_empty() => fence = true,
            b"--write" if !fence => write.push(args.next()?.into()),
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
    (!program.is_empty() && stay.is_none_or(|fd| fd > 2)).then_some(Start {
        report,
        filters: filters?,
        stay,
        terminal,
        tasks,
        fence,
        write,
        set,
        program,
    })
}

// The next of `args`, where it is a number of the kind its place in Start
// takes.
fn number<T: FromStr>(args: &mut impl Iterator<Item = OsString>) -> Option<T> {
    args.next()?.to_str()?.parse().ok()
}

// A closed or full stderr loses the message, never the exit status.
fn main() -> ExitCode {
    let mut stderr = io::stderr();
    let mut args = std::env::args_os();
    if let Some(name) = args.next().and_then(|by| links::called(&by)) {
        let code = match name {
            "bwrap" => rooms::ask(args).map_err(|why| (1, why + " (SAM's Room service)")),
            _ => links::open(name, args).map_or_else(|why| Err((4, why)), |()| Ok(0)),
        };
        return ExitCode::from(code.unwrap_or_else(|(code, why)| {
            let _ = writeln!(stderr, "{name}: {why}");
            code
        }));
    }
    // SAFETY: prctl with plain numbers marks only this process.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error();
        let _ = writeln!(
            stderr,
            "sam-jail-inside: its end with its parent cannot be set: {e}"
        );
        return ExitCode::from(127);
    }
    if let Some(ended) = program() {
        let _ = ended.as_ref().map_err(|e| writeln!(stderr, "{e}"));
        return ExitCode::from(u8::from(ended.is_err()));
    }
    let Some(start) = arguments() else {
        let usage = "--report FD --filters N [--stay FD [--terminal]] [--tasks N] \
                     [--fence | [--write PATH]...] [--set NAME=VALUE]... \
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

// The look at an unpacked app, the Room service, or the view of one of its
// rooms, where the arguments ask for it.
fn program() -> Option<io::Result<()>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match &args[..] {
        [look, app, out] if look == "--look" => {
            Some(sam::inspect::look(app.as_ref(), out.as_ref()))
        }
        [asked, bwrap, x86_32, write @ ..] if asked == "--rooms" => {
            Some(rooms::serve(bwrap, x86_32 == "true", write))
        }
        [view, rest @ ..] if view == "--view" => {
            let mut parts = rest.splitn(2, |a| a == "--");
            Some(rooms::view(parts.next()?, parts.next()?))
        }
        _ => None,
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
    for fd in [start.report].into_iter().chain(start.stay) {
        // SAFETY: F_GETFD only asks whether the descriptor is open.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(format!("the descriptor {fd} is not open"));
        }
    }
    // SAFETY: the descriptor is open, and SAM handed it to this helper for
    // its report alone, so the File owns it from here.
    let report = unsafe { File::from_raw_fd(start.report) };
    let held = if start.fence {
        sam::layers::fence()
    } else {
        sam::layers::landlock(&start.write)
    };
    let held = held.map_err(|e| e.to_string())?;
    let (program, args) = start.program.split_first().ok_or("no program")?;
    let mut app = Command::new(program);
    app.args(args).envs(start.set);
    // Bubblewrap starts an app's box with these signals ignored. The service
    // that builds boxes keeps them so, without a moment in which one ends it.
    if !start.fence {
        sam::boxes::on_closing(&mut app, libc::SIG_DFL);
    }
    let fail = |e: io::Error| format!("{program:?} cannot be started: {e}");
    let reported = |mut report: File| {
        writeln!(report, "{held}").map_err(|e| format!("the report cannot be written: {e}"))
    };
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
    // SAFETY: as the report above.
    let mut sam = start.stay.map(|fd| unsafe { File::from_raw_fd(fd) });
    let begins = sam.as_mut().map_or(Ok(()), |s| s.read_exact(&mut [0]));
    // The byte of a box that SAM does not check lies in the pipe from the
    // start, so the report's pipe tells there: its write end shows an error
    // once no one holds its read end.
    if begins.is_err() || closed(&report, 0) {
        return Err("SAM, which started the box, has ended".into());
    }
    let Some(sam) = sam else {
        reported(report)?;
        return Err(fail(app.exec()));
    };
    // SAFETY: prctl with plain numbers marks only this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error();
        return Err(format!("it cannot keep the app from tracing it: {e}"));
    }
    // SAFETY: TIOCSCTTY takes the standard input and a number.
    if start.terminal && unsafe { libc::ioctl(0, libc::TIOCSCTTY, 0) } < 0 {
        let e = io::Error::last_os_error();
        return Err(format!("it cannot take SAM's terminal: {e}"));
    }
    // Made before the app starts, so that nothing starts where it cannot be,
    // and told to begin once the app runs, so that a request to quit that is
    // there already finds it.
    let watch = thread::Builder::new().spawn(move || {
        thread::park();
        watched(sam, start.terminal);
    });
    let watch = watch.map_err(|e| format!("it cannot watch for SAM's end: {e}"))?;
    let first = app.spawn().map_err(fail)?;
    watch.thread().unpark();
    // Where SAM ended meanwhile, the app ends with the box, as this ends.
    if reported(report).is_err() {
        return Ok(127);
    }
    Ok(reaped(first.id(), start.fence))
}

// Watches the pipe `sam` by which SAM holds the box. At its end, SAM is
// gone, and this ends the helper at once, and with it, as it is process 1,
// the whole box: the kernel ends each process of its process namespace. A
// byte asks the app to quit: each process in the box gets SIGTERM, and
// SIGCONT, so that one stopped meanwhile can still act on it, and 10
// seconds, today's SAM's, to save and end; then, or once SAM is gone, the
// box ends all the same, also where processes ignored it or started since.
// The byte is the signal that asked SAM to close. Where the app has a
// `terminal` of SAM's and that was SIGHUP, as when the person's terminal
// closes, each process gets SIGHUP in place of SIGTERM, as from a shell:
// a shell in the box acts on no other, and a program that saves on the one
// of them that the person sent would end unsaved by the other.
fn watched(mut sam: File, terminal: bool) {
    let mut how = [0];
    // Only as process 1 does it signal: the kernel then sends to every
    // process of its own process namespace, its box, but itself, and to none
    // outside. A helper that is not runs in no box of SAM's.
    if sam.read_exact(&mut how).is_ok() && std::process::id() == 1 {
        let how = match i32::from(how[0]) {
            libc::SIGHUP if terminal => libc::SIGHUP,
            _ => libc::SIGTERM,
        };
        for signal in [how, libc::SIGCONT] {
            // SAFETY: kill only sends a signal, to its own box alone.
            unsafe { libc::kill(-1, signal) };
        }
        closed(&sam, 10_000);
    }
    std::process::exit(128 + libc::SIGKILL);
}

// Whether the other end of the pipe `end` is closed, or closes within `ms`
// milliseconds.
fn closed(end: &File, ms: i32) -> bool {
    let mut end = libc::pollfd {
        fd: end.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: poll reads and writes the one pollfd it is given.
    unsafe { libc::poll(&raw mut end, 1, ms) != 0 }
}

// Waits for each process below this helper, the program's own `first` and
// each one left to it, until none is left, or for `first` `alone`: its exit
// code, or 128 and the number of the signal that ended it.
fn reaped(first: u32, alone: bool) -> u8 {
    let mut code = 0;
    loop {
        let mut status = 0;
        // SAFETY: waitpid on any child of this process, into a local.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        let ended = u32::try_from(pid).is_ok_and(|p| p == first);
        let none = pid < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR);
        if ended {
            code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                128 + libc::WTERMSIG(status)
            };
        }
        if none || ended && alone {
            return u8::try_from(code).unwrap_or(u8::MAX);
        }
    }
}
