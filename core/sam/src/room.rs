// SAM's first program of a room: a sandbox that SAM's Room service builds for
// a program of the app. Bubblewrap starts it after it has loaded SAM's
// syscall filter:
//
//   /.sam-room ORDER REQUEST
//
// The request decides what a room shows, also at /lib64 and in /etc, so what
// lies there may be the app's. This program is therefore static (build.rs):
// it needs no loader and no library of the room's, and none of
// /etc/ld.so.preload. It also runs none of Rust's start-up code, which would
// read a file of the room's /proc. The C library's own asks for the path of
// this program (/proc/self/exe) and reads variables that act on it. On
// aarch64, glibc 2.43 also opens a file of the room's /sys before step 1, at
// the first allocation (/sys/kernel/mm/transparent_hugepage/enabled). So the
// service has to start Bubblewrap with no variable but the one that turns
// this off. This program uses Rust's standard library alone, as it is built
// apart from the core's other parts.
//
// ORDER and REQUEST are the numbers of two open files. Each holds entries of
// one letter and a value, each ended by a zero byte; empty ones mean nothing,
// and any other letter than these ends this program:
//
//   ORDER, which the service writes:
//     r  the number of the pipe for the report
//     n  the byte of REQUEST at which the program's part begins
//     w  a place the room may write below (any number of them)
//     f  the number of a syscall filter of the program's own (any number)
//   REQUEST from that byte on, which the app writes:
//     p  the program, then each of its arguments
//     v  a variable, NAME=VALUE
//     d  the folder to start the program in, where the room has it; else, as
//        without this entry, it starts where Bubblewrap started this program
//     u  the umask, as a decimal number
//     l  a limit: its number, its soft and its hard value (setrlimit)
//
// In this order it
//
// 1. makes sure that the room's syscall filter holds, which allows no further
//    sandbox inside, whatever the app's own box allows: unshare without a flag
//    does nothing, and only that filter refuses it. The core's count of
//    filters needs a /proc, which a room may lack;
// 2. reads the service's order;
// 3. applies Landlock as the app has it (layers.rs): reading and running
//    everywhere, writing only below each place of the order, opened with no
//    link followed anywhere on the way, and no abstract socket or signal out
//    of the room. A kernel without Landlock has none, as in the app's box;
//    each right that an older one lacks is left out;
// 4. only now reads what the app wrote: the program's part of the request,
//    by position, as the app shares the file's own and could move it, and
//    the program's filters;
// 5. gives the program back the signals that the service ignores, sets its
//    limits, last, as they could stop what comes before, and writes "1" to
//    the report;
// 6. loads the program's filters, which could refuse any call before this,
//    and starts the program as execvp does, with exactly its variables but
//    for PWD, which names the folder it starts in, as Bubblewrap sets it.
//
// Whatever fails ends it with 1, and the reason goes to the report, after the
// "1" if that is written; without a report it goes to the program's errors.
// So the program has started only where the report is "1" alone. Even there a
// signal can have ended this program first: after the "1", the program's own
// filter can kill it, or a limit too small for execve. The program gets none
// of the descriptors named here. Bubblewrap has set "no new privileges",
// without which the kernel takes neither Landlock nor a filter.

#![no_main]

use std::convert::Infallible;
use std::env;
use std::ffi::{c_int, c_long, c_uint, CString, OsStr};
use std::fmt::Display;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::{ffi::OsStrExt, fs::FileExt, process::CommandExt};
use std::process::Command;
use std::str::FromStr;

extern "C" {
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn setrlimit(what: c_int, limit: *const [u64; 2]) -> c_int;
    fn signal(number: c_int, how: usize) -> usize;
    fn syscall(number: c_long, ...) -> c_long;
    fn umask(mask: c_uint) -> c_uint;
    fn unshare(flags: c_int) -> c_int;
}

// The kernel's numbers, the same on x86_64 and aarch64.
const EPERM: i32 = 1;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;
const F_SETFD: c_int = 2;
const PR_SET_SECCOMP: c_int = 22;
const OPENAT2: c_long = 437;
const CREATE_RULESET: c_long = 444;
const ADD_RULE: c_long = 445;
const RESTRICT_SELF: c_long = 446;
const O_PATH_CLOEXEC: u64 = 0o12000000;
const NO_SYMLINKS: u64 = 4;

// Landlock's rights: to run and read files and to list folders; and those a
// file can have, to run, write, read and shorten it, and to use a device.
const READ: u64 = 0b1101;
const OF_A_FILE: u64 = 0b1100_0000_0000_0111;

// The most bytes this reads of the order or the program's part of the
// request, and of a syscall filter: one step more than the kernel takes, so
// that it refuses a longer one.
const LONGEST: u64 = 1 << 20;
const LONGEST_FILTER: u64 = 4097 * 8;

// A rule of Landlock (landlock_path_beneath_attr) and a filter (sock_fprog).
#[repr(C)]
struct Rule(u64, c_int);
#[repr(C)]
struct Filter(u16, *const u8);

#[no_mangle]
extern "C" fn main() -> c_int {
    let mut report = None;
    let Err(why) = start(&mut report);
    // A report that cannot be written lacks its "1" or is cut short.
    let _ = match report {
        Some(mut report) => write!(report, "{why}"),
        None => writeln!(io::stderr(), "SAM's first program of a room: {why}"),
    };
    1
}

// Starts the program in this one's place, or gives why it could not; the
// report is there once the order has named it.
fn start(report: &mut Option<File>) -> io::Result<Infallible> {
    // SAFETY: unshare without a flag changes nothing.
    let shared = unsafe { unshare(0) };
    if shared == 0 || io::Error::last_os_error().raw_os_error() != Some(EPERM) {
        return Err(wrong("the room's syscall filter is not loaded"));
    }
    let mut args = env::args_os().skip(1);
    let mut file = || handed(args.next().unwrap_or_default().as_bytes());
    let (mut from, mut write, mut filters) = (0, vec![], vec![]);
    let order = part(&file()?, 0)?;
    for entry in order.split(|b| *b == 0) {
        match entry {
            [] => {}
            [b'r', fd @ ..] => *report = Some(handed(fd)?),
            [b'n', at @ ..] => from = number(at)?,
            [b'w', place @ ..] => write.push(place),
            [b'f', fd @ ..] => filters.push(fd),
            _ => return Err(unknown()),
        }
    }
    let report = report.as_ref().ok_or_else(|| wrong("no report is named"))?;
    landlock(&write)?;

    // From here on this reads what the app wrote, behind every layer of SAM's.
    let request = part(&file()?, from)?;
    let (mut words, mut set, mut limits) = (vec![], vec![], vec![]);
    let mut folder = env::var_os("PWD");
    for entry in request.split(|b| *b == 0) {
        match entry {
            [] => {}
            [b'p', word @ ..] => words.push(OsStr::from_bytes(word)),
            [b'd', to @ ..] => {
                let to = OsStr::from_bytes(to);
                let there = env::set_current_dir(to).map(|()| to.into());
                folder = there.ok().or(folder);
            }
            [b'v', pair @ ..] => {
                let at = pair.iter().position(|b| *b == b'=').ok_or_else(unknown)?;
                let (name, value) = (&pair[..at], &pair[at + 1..]);
                set.push((OsStr::from_bytes(name), OsStr::from_bytes(value)));
            }
            [b'u', mask @ ..] => {
                let mask = number(mask)?;
                // SAFETY: umask takes a plain number.
                unsafe { umask(mask) };
            }
            [b'l', limit @ ..] => {
                let limit = limit.split(|b| *b == b' ').map(number);
                let [what, soft, hard] = limit.collect::<io::Result<Vec<u64>>>()?[..] else {
                    return Err(unknown());
                };
                let what = c_int::try_from(what).map_err(|_| unknown())?;
                limits.push((what, [soft, hard]));
            }
            _ => return Err(unknown()),
        }
    }
    let filters: Vec<_> = filters.into_iter().map(filter).collect::<io::Result<_>>()?;
    let (program, args) = words
        .split_first()
        .ok_or_else(|| wrong("no program is named"))?;
    let mut command = Command::new(program);
    command.args(args).env_clear().envs(set);
    command.envs(folder.map(|folder| ("PWD", folder)));
    let mut report = report.try_clone()?;
    let ready = move || {
        // SIGHUP, SIGINT, SIGQUIT, SIGTERM and SIGTSTP (boxes::on_closing).
        for number in [1, 2, 3, 15, 20] {
            // SAFETY: 0 (SIG_DFL) names no code of this program's.
            unsafe { signal(number, 0) };
        }
        for (what, limit) in &limits {
            // SAFETY: setrlimit reads the two numbers of a struct rlimit.
            checked("a limit", unsafe { setrlimit(*what, limit) })?;
        }
        report.write_all(b"1")?;
        for steps in &filters {
            let filter = Filter((steps.len() / 8) as u16, steps.as_ptr());
            // SAFETY: the kernel reads the filter, whose steps live on, and as
            // many of them as it says; 2 is SECCOMP_MODE_FILTER.
            let set = unsafe { prctl(PR_SET_SECCOMP, 2_usize, &raw const filter) };
            checked("its own syscall filter", set)?;
        }
        Ok(())
    };
    // SAFETY: exec runs this in this very process, which has one thread, so
    // it may do what any code may.
    unsafe { command.pre_exec(ready) };
    Err(failed("the program cannot be started", command.exec()))
}

// Lets this process, and what it starts, write only below the places `write`.
fn landlock(write: &[&[u8]]) -> io::Result<()> {
    // SAFETY: with the flag 1 the kernel reads nothing and gives its version.
    let version = unsafe { syscall(CREATE_RULESET, 0_usize, 0_usize, 1_usize) };
    let lacking = io::Error::last_os_error().raw_os_error();
    if version < 0 && matches!(lacking, Some(ENOSYS | EOPNOTSUPP)) {
        return Ok(());
    }
    // The file rights of version 5: it has 16, version 3 lacks the last, for
    // devices, 2 also the one to shorten a file, and 1 the one to move it.
    // Version 6 has the fence's two scopes. A kernel takes what is longer
    // than it knows where the rest is 0.
    let all = match checked("Landlock", version)? {
        1 => 0x1fff,
        2 => 0x3fff,
        3 | 4 => 0x7fff,
        _ => 0xffff,
    };
    let handled = [all, 0, if version < 6 { 0 } else { 3 }];
    // SAFETY: the kernel reads three numbers, a landlock_ruleset_attr.
    let ruleset = unsafe {
        syscall(
            CREATE_RULESET,
            &raw const handled,
            size_of_val(&handled),
            0_usize,
        )
    };
    checked("Landlock's rules", ruleset)?;
    let everywhere = [(&b"/"[..], READ)];
    let below = write.iter().map(|place| (*place, all));
    for (place, rights) in everywhere.into_iter().chain(below) {
        let place = CString::new(place)?;
        // An open_how: its flags, mode and resolve; -100 is AT_FDCWD.
        let how = [O_PATH_CLOEXEC, 0, NO_SYMLINKS];
        // SAFETY: the kernel reads the path and the open_how of that size.
        let fd = unsafe {
            let size = size_of_val(&how);
            syscall(OPENAT2, -100_isize, place.as_ptr(), &raw const how, size)
        };
        let fd = checked("a writable place", fd)? as c_int;
        // SAFETY: a new descriptor of this process, owned by this File alone.
        let place = unsafe { File::from_raw_fd(fd) };
        let folder = place.metadata()?.is_dir();
        let rights = if folder { rights } else { rights & OF_A_FILE };
        let rule = Rule(rights, fd);
        // SAFETY: the kernel reads one rule; 1 is LANDLOCK_RULE_PATH_BENEATH.
        let added = unsafe { syscall(ADD_RULE, ruleset, 1_usize, &raw const rule, 0_usize) };
        checked("a rule of Landlock's", added)?;
    }
    // SAFETY: plain numbers.
    let held = unsafe { syscall(RESTRICT_SELF, ruleset, 0_usize) };
    checked("Landlock", held).map(|_| ())
}

// What the open file `file` holds from the byte `from` on, read by position.
fn part(file: &File, from: u64) -> io::Result<Vec<u8>> {
    let size = file.metadata()?.len().checked_sub(from);
    let size = size.filter(|size| *size <= LONGEST);
    let size = size.ok_or_else(|| wrong("a part that is not there or too long"))?;
    let mut text = vec![0; size as usize];
    file.read_exact_at(&mut text, from)?;
    Ok(text)
}

// The steps of the program's syscall filter with the number `fd`, 8 bytes
// each.
fn filter(fd: &[u8]) -> io::Result<Vec<u8>> {
    let mut steps = Vec::new();
    handed(fd)?.take(LONGEST_FILTER).read_to_end(&mut steps)?;
    if steps.len() % 8 != 0 {
        return Err(wrong("the program's own syscall filter is cut short"));
    }
    Ok(steps)
}

// The open file with the number `fd`, which closes when the program starts.
// It is open, or this fails. A report named twice is not caught: the first
// File closes the number the second holds. Only the service could write that.
fn handed(fd: &[u8]) -> io::Result<File> {
    let fd = number(fd)?;
    // SAFETY: F_SETFD only sets the descriptor's flag, 1 (FD_CLOEXEC).
    checked("a descriptor", unsafe { fcntl(fd, F_SETFD, 1) })?;
    // SAFETY: it is open, and was handed to this program alone, which owns it
    // from here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn number<T: FromStr>(text: &[u8]) -> io::Result<T> {
    let text = str::from_utf8(text).ok();
    text.and_then(|t| t.parse().ok()).ok_or_else(unknown)
}

// The answer of a call, where it is no error.
fn checked<T: Copy + Into<i64>>(what: &str, answer: T) -> io::Result<T> {
    if answer.into() < 0 {
        return Err(failed(what, io::Error::last_os_error()));
    }
    Ok(answer)
}

fn failed(what: &str, why: impl Display) -> io::Error {
    io::Error::other(format!("{what}: {why}"))
}

fn wrong(why: &str) -> io::Error {
    io::Error::other(why)
}

fn unknown() -> io::Error {
    wrong("an entry it does not know")
}
