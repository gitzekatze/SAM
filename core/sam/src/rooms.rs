// Room service: sandboxes for an app's own programs, here called rooms.
//
// Some programs start a part of themselves in a sandbox of its own, as GTK
// does with what reads a picture: they run `bwrap`. The system's could build
// nothing in an app's box. So the first `bwrap` on the app's PATH is SAM's
// helper under another name (links.rs), the stand-in (ask()), which asks
// SAM's service for a room.
//
// The service (serve()) runs in a box of its own beside the app's, which
// every start has (run.rs): with the app's view, and never more than the app
// has. What an app writes there is hostile until shown otherwise, so whoever
// takes the service over by it stands in that box and not in the person's
// session. SAM's launcher only makes the socket, SOCKET in the app's box,
// and hands it to that box as its input. It keeps no copy, and neither takes
// a connection nor reads a byte of one.
//
// Bubblewrap builds each room there (room()), so it finds only places the app
// has. What a request may ask for beyond that, options.rs says; which places
// it names is not judged, as a link can make its words lie. SAM judges what
// they led to:
//
// 1. The service starts this helper again, which makes a copy of the box's
//    mounts for this one room, lets nothing that is mounted later reach it,
//    and makes read-only what is writable there outside the app's writable
//    places, as a drive can be that came after the box was built, and each
//    folder the app may write that holds a part of itself read-only (view()).
//    In its place then runs Bubblewrap, which makes folders, links and files
//    while it builds: so only where the app can, too.
// 2. Bubblewrap waits in the room it has built, and the service looks at it
//    (look()): SAM's first program lies there, where the app cannot replace
//    it, and each place outside the app's writable ones keeps both its walls,
//    the read-only mount and Landlock. From the mounts it finds, never from
//    the request, it takes where the room may write.
// 3. The service empties the copy (let_go()), so that a room alone keeps a
//    drive in use that it shows, writes its order for SAM's first program,
//    and lets the room go on.
// 4. That program (room.rs) applies Landlock, behind SAM's syscall filter,
//    always the one without inner sandboxes, and then starts the program.
//
// The room ends with its program, with the stand-in and with the service, as
// that box does. The stand-in ends with the program that started it where the
// request says so (--die-with-parent), as Bubblewrap does: a picture loader
// waits for ever for its next task, and the app's box stays as long as any
// program in it. Whatever fails before the room's program starts, a layer that
// does not load among it, ends the room too. A kernel without Landlock has
// none for a room either, as for the app.
//
// A folder that the app may write can hold a place it may only read, as one
// granted inside another, or the app's AppImage. The app can move that place
// with the folder between them, though not the place itself. So a room that
// shows a part of the first folder could get the place later, without its
// read-only mount, and Landlock would let it write there. That is why a room
// can only read such a folder.
//
// A mount of the room is the app's if, by its file system and folder, it lies
// below one that the copy shows in a writable place of the app's, also one
// that is read-only itself, as the person's fonts in the app's home: its mount
// alone protects it in a room, as in the app's box. More follows, and
// docs/security.md says it too:
//
// - where the app's home is on NFS, whose mounts all name the folder "/", a
//   read-only place of the same volume seems to be a part of the home, which
//   a room can then only read;
// - some honest rooms are refused: a place the app may not write inside a
//   folder of the app's that is shown elsewhere, a folder of the app's laid
//   over such places, or a read-only place of the room's own inside one;
// - a kernel before 6.12 cannot count the mounts, so it gets no rooms.
//
// A request is one message of one byte with up to 1 + FILES open files. The
// first is a sealed memory file, the others are all that the program has
// open, as Bubblewrap hands them on too. That file holds entries of a letter
// and a value, each ended by a zero byte. First the service's part, which an
// empty entry ends:
//
//   o  a word that stood behind `bwrap`, up to the program's name
//   n  the number an open file has in the program, in the files' order,
//      each higher than the one before
//
// and then the program's part, which the service never reads, as only the
// program is to get it, inside its room and SAM's layers (room.rs):
//
//   p  the program, then each of its arguments
//   v  a variable, NAME=VALUE, as the request's own options leave them
//   d  the folder the stand-in runs in, where the request names no other
//   u  the umask, as a decimal number
//   l  a limit: its number, its soft and its hard value (setrlimit)
//
// The answer is a 0 and the exit code to end with, or a 1 and the reason why
// there is no room. No answer is one too: whatever goes wrong on the way, the
// stand-in says so and ends with 1, and never runs the program it was asked
// for itself. Where the service's box does not start, or ends, nobody holds
// the socket any more, and the kernel ends each connection.
//
// An app may speak to the socket itself, so the service trusts nothing the
// stand-in did:
//
// - it reads the memory file only where that is sealed and no longer than
//   MOST: anything else could change while the service reads, or never end.
//   It reads by position, as the app shares the file's own and could move it;
// - a message whose files did not all arrive, as where the service has too
//   many open, is refused, and so is one whose numbers do not fit its files;
// - it answers AT_ONCE requests at a time, each for as long as its room
//   lives, and a further one waits in the socket's queue, unread. Who sends
//   none within TIME loses its place. To close a file it got can take longer,
//   as a network socket's end may wait (SO_LINGER): an app that sends such
//   ones holds up its own service alone.
//
// The service writes a line for each room that it lets go on and for each one
// there is not, so two where the program does not start, to its errors, which
// go to the start's log alone (terminal.rs): the name of the program, where it
// is known, and never a variable or an argument.

use crate::boxes::{self, Base, Beside, Kind, Mount};
use crate::{inspect, layers, links, memory_file, options, run, seal, terminal, Error, SEALS};
use std::collections::BTreeMap;
use std::env::{self, ArgsOs};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::{size_of, size_of_val, zeroed};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null;
use std::time::Duration;

// What the helper gets in the service's box (run::start's `service`), up to
// the path of SAM's Bubblewrap.
pub const SERVICE: [&str; 4] = ["--fence", "--", boxes::HELPER, "--rooms"];

// SAM's first program of a room, which build.rs builds; where the service's
// box holds it, and where each room shows it.
const PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sam-room"));
const HELD: &str = "/run/sam/room";
const FIRST: &str = "/.sam-room";

// What every room has, whatever its request says, before that and after it.
// The one variable is for SAM's first program alone (room.rs). The numbers
// from HIGHEST to REPORT are SAM's own files there: the syscall filter, where
// Bubblewrap names its process and where it waits, the service's order and
// the request for the first program, and its report.
const ROOM: &str = "--unshare-all --unshare-user --disable-userns --die-with-parent \
                    --new-session --cap-drop ALL --clearenv \
                    --setenv GLIBC_TUNABLES glibc.malloc.hugetlb=0 \
                    --seccomp 1024 --info-fd 1025 --block-fd 1026";
const LAST: &str = "--ro-bind /run/sam/room /.sam-room --remount-ro / -- \
                    /.sam-room 1027 1028";
const REPORT: RawFd = 1029;

// Also where view() failed, or SAM's first program without a report. What
// these and Bubblewrap say themselves goes to the errors of the program that
// asks, which the room has too, and not to the log.
const NOT_BUILT: &str = "Bubblewrap did not build it, or not within a minute";
const LEFT: &str = "the program that asked for it has ended";

const SOCKET: &str = "/run/sam/rooms";
const MOST: u64 = 128 << 10;
const AT_ONCE: usize = 16;
const TIME: Duration = Duration::from_secs(10);

// The most open files a program may hand over: the kernel takes 253 in one
// message, and the request is one. Each number is below HIGHEST, and what the
// service opens for itself lies above REPORT, so that they never meet.
const FILES: usize = 252;
const HIGHEST: RawFd = 1024;

// In the app's box, asks the service for the room that `args`, the words
// behind `bwrap`, describe: the exit code to end with, or why there is none.
pub fn ask(args: ArgsOs) -> Result<u8, String> {
    let silent = |e: io::Error| format!("SAM's service gave no answer: {e}");
    let args: Vec<OsString> = args.collect();
    // The service says what is wrong with a request, and gets all of that.
    let asked = options::asked(&args).unwrap_or_default();
    if asked.with_parent {
        // As Bubblewrap does, and first of all, as a parent that ends before
        // this is not noticed. The service ends the room then (left()).
        // SAFETY: prctl with plain numbers marks only this process.
        checked(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) })
            .map_err(silent)?;
    }
    let listed = fs::read_dir("/proc/self/fd").map_err(silent)?;
    // The kernel lists them in rising order.
    let listed: Vec<RawFd> = listed
        .filter_map(|f| f.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    // SAFETY: F_GETFD only asks. The list's own descriptor is closed by now.
    let open = |n: &RawFd| unsafe { libc::fcntl(*n, libc::F_GETFD) } >= 0;
    let mut files: Vec<RawFd> = listed.into_iter().filter(open).collect();
    let (count, last) = (files.len(), files.last().copied().unwrap_or(0));
    if count > FILES || last >= HIGHEST {
        return Err(format!(
            "a room takes {FILES} open files at most, each with a number below {HIGHEST}, and \
             this program has {count}, the last with the number {last}"
        ));
    }
    let told = args.len() - asked.program.len().saturating_sub(1);
    let mut all = Vec::new();
    for word in &args[..told] {
        put(&mut all, b'o', word.as_bytes());
    }
    let mut number = |n: &RawFd| put(&mut all, b'n', n.to_string().as_bytes());
    files.iter().for_each(&mut number);
    all.push(0);
    for word in asked.program {
        put(&mut all, b'p', word.as_bytes());
    }
    let mut variables: BTreeMap<OsString, OsString> = env::vars_os().collect();
    for option in asked.variables {
        match option {
            [_, name, value] => drop(variables.insert(name.clone(), value.clone())),
            [_, name] => drop(variables.remove(name)),
            _ => variables.clear(),
        }
    }
    for (name, value) in variables {
        put(
            &mut all,
            b'v',
            [name, value].join(OsStr::new("=")).as_bytes(),
        );
    }
    let here = env::current_dir().ok().filter(|_| asked.folder.is_none());
    if let Some(here) = here {
        put(&mut all, b'd', here.as_os_str().as_bytes());
    }
    // SAFETY: umask takes a plain number, and is set back at once.
    let mask = unsafe {
        let mask = libc::umask(0);
        libc::umask(mask);
        mask
    };
    put(&mut all, b'u', mask.to_string().as_bytes());
    // All that the kernel knows (RLIM_NLIMITS).
    for what in 0..16 {
        let l = limit(what).map_err(silent)?;
        let l = format!("{what} {} {}", l.rlim_cur, l.rlim_max);
        put(&mut all, b'l', l.as_bytes());
    }
    let request = memory_file(c"sam-room-request").map_err(silent)?;
    request.write_all_at(&all, 0).map_err(silent)?;
    seal(&request).map_err(silent)?;
    files.insert(0, request.as_raw_fd());
    let mut service = UnixStream::connect(SOCKET).map_err(silent)?;
    send(&service, &files).map_err(silent)?;
    let mut said = Vec::new();
    service.read_to_end(&mut said).map_err(silent)?;
    match said.split_first() {
        Some((0, [code])) => Ok(*code),
        Some((1, why)) => Err(String::from_utf8_lossy(why).into_owned()),
        _ => Err(silent(io::ErrorKind::UnexpectedEof.into())),
    }
}

// Adds an entry of the letter `key` to a request.
fn put(all: &mut Vec<u8>, key: u8, value: &[u8]) {
    all.push(key);
    all.extend_from_slice(value);
    all.push(0);
}

// This process's limit of the number `what`.
fn limit(what: libc::c_uint) -> io::Result<libc::rlimit> {
    // SAFETY: a limit is two numbers, for which zeros are valid, and
    // getrlimit writes them.
    unsafe {
        let mut limit = zeroed();
        if libc::getrlimit(what, &raw mut limit) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(limit)
    }
}

// Runs `with` on a message of one byte, with room for the `length` bytes of
// 1 + FILES open files.
fn message<T>(length: u32, with: impl FnOnce(&mut libc::msghdr) -> T) -> T {
    let (mut one, mut space) = ([0u8], [0u64; 129]);
    let mut byte = libc::iovec {
        iov_base: one.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: a msghdr is numbers and pointers, for which zeros are valid.
    let mut message: libc::msghdr = unsafe { zeroed() };
    (message.msg_iov, message.msg_iovlen) = (&raw mut byte, 1);
    message.msg_control = space.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&space).min(length as usize);
    with(&mut message)
}

// Sends a message with the open files `files`, 1 + FILES of them at most.
fn send(to: &UnixStream, files: &[RawFd]) -> io::Result<()> {
    let size = size_of_val(files) as u32;
    // SAFETY: the message has room for one header and these numbers, which
    // are written there, and sendmsg only reads it.
    let sent = message(unsafe { libc::CMSG_SPACE(size) }, |m| unsafe {
        let c = libc::CMSG_FIRSTHDR(m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size) as usize;
        std::ptr::copy_nonoverlapping(files.as_ptr(), libc::CMSG_DATA(c).cast(), files.len());
        libc::sendmsg(to.as_raw_fd(), m, libc::MSG_NOSIGNAL)
    });
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// The open files of the message on `from`, or why there are none. Each is
// closed in what the service starts.
fn receive(from: &UnixStream) -> Result<Vec<OwnedFd>, String> {
    let mut files = Vec::new();
    let _ = from.set_read_timeout(Some(TIME));
    // SAFETY: recvmsg writes into the message alone, and says how much of it
    // it used; each number in it is a new descriptor, which nothing else owns.
    let whole = message(u32::MAX, |m| unsafe {
        let came = libc::recvmsg(from.as_raw_fd(), m, libc::MSG_CMSG_CLOEXEC);
        let c = libc::CMSG_FIRSTHDR(m);
        if came > 0 && !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS {
            let size = (*c).cmsg_len - libc::CMSG_LEN(0) as usize;
            let numbers = libc::CMSG_DATA(c).cast::<RawFd>();
            let each = (0..size / size_of::<RawFd>()).map(|i| numbers.add(i).read_unaligned());
            files.extend(each.map(|n| OwnedFd::from_raw_fd(n)));
        }
        m.msg_flags & libc::MSG_CTRUNC == 0
    });
    if !whole {
        return Err("its open files did not all arrive, as too many are open".into());
    }
    if files.is_empty() {
        return Err("it sent no request".into());
    }
    Ok(files)
}

// What the service reads of a request: the words, the numbers of the files,
// and the byte at which the program's part begins.
type Part = (Vec<OsString>, Vec<RawFd>, usize);

// The service's part of the file `request`, which came with `files` more, or
// why it is no request (see the top of this file).
fn judged(request: &File, files: usize) -> Result<Part, String> {
    // SAFETY: F_GET_SEALS only asks; what is no memory file has none.
    let seals = unsafe { libc::fcntl(request.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS {
        return Err("its request is no sealed memory file".into());
    }
    let bad = |_| "its request cannot be read".to_owned();
    let size = request.metadata().map_err(bad)?.len();
    if size > MOST {
        return Err(format!("its request is longer than {} KiB", MOST >> 10));
    }
    let mut text = vec![0; size as usize];
    request.read_exact_at(&mut text, 0).map_err(bad)?;
    let end = text.windows(2).position(|two| two == [0, 0]);
    let end = end.ok_or("its request is cut short")?;
    // What is no number counts as -1.
    let number = |n| str::from_utf8(n).ok()?.parse().ok();
    let (mut words, mut numbers) = (Vec::new(), Vec::new());
    for entry in text[..end].split(|b| *b == 0) {
        match entry {
            [b'o', word @ ..] => words.push(OsString::from_vec(word.into())),
            [b'n', n @ ..] => numbers.push(number(n).unwrap_or(-1)),
            _ => return Err("its request holds an unknown entry".into()),
        }
    }
    let fit = numbers.len() == files && numbers.iter().all(|n| (0..HIGHEST).contains(n));
    if !fit || !numbers.is_sorted_by(|a, b| a < b) {
        return Err("the numbers in its request do not fit its open files".into());
    }
    Ok((words, numbers, end + 2))
}

// What the service's box shows for rooms beside the app's view: SAM's first
// program, and an empty file where a room lays that, which a room of the
// whole root needs, as its root is read-only.
pub fn show(b: &mut Base) -> Result<(), Error> {
    // The kernel ends a process that writes past its limit (SIGXFSZ).
    if limit(libc::RLIMIT_FSIZE).is_ok_and(|l| l.rlim_cur < PROGRAM.len() as u64) {
        let why = "the limit on a file's size is below that of SAM's program for them";
        return Err(Error::Failed(why.into()));
    }
    b.file("--file", HELD.as_ref(), "0555", PROGRAM)?;
    b.file("--file", FIRST.as_ref(), "0444", b"")
}

// What the service knows from its start on: SAM's Bubblewrap, whether the app
// is a 32-bit x86 one, the places it may write, and the device and inode of
// SAM's first program.
struct Service {
    bwrap: OsString,
    x86_32: bool,
    write: Vec<OsString>,
    first: (u64, u64),
}

// Answers the requests on the socket that is this program's input, for as
// long as its box lives. The box's first process leaves the signals of a
// logout ignored here (sam-jail-inside.rs), so the service stays until SAM
// ends the box, after the app's.
pub fn serve(bwrap: &OsStr, x86_32: bool, write: &[OsString]) -> io::Result<()> {
    let mut files = limit(libc::RLIMIT_NOFILE)?;
    files.rlim_cur = files.rlim_max;
    // SAFETY: prctl takes plain numbers, setrlimit reads the limit. No room
    // is to open what this process has open, in a /proc that shows it.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const files);
    }
    let nothing = File::open("/dev/null")?;
    // Takes each number up to REPORT that is free, for good. Where the hard
    // limit is too low for that, the service ends, and each request with it.
    while nothing.try_clone()?.into_raw_fd() < REPORT {}
    let socket = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    // SAFETY: dup2 puts one open file in the place of another, so that nothing
    // this program starts gets the socket as its input.
    unsafe { libc::dup2(nothing.as_raw_fd(), 0) };
    let service = Service {
        bwrap: bwrap.into(),
        x86_32,
        write: write.into(),
        first: boxes::identity(&File::open(HELD)?)?.0,
    };
    links::each(&socket, AT_ONCE, move |app| service.answer(app));
    Ok(())
}

// Why there is no room.
type Why = Box<dyn std::error::Error>;

impl Service {
    // Answers the request on `app`, once its room has ended or is refused.
    fn answer(&self, mut app: &UnixStream) {
        let mut name = String::new();
        let said = self.room(app, &mut name).map_or_else(
            |why| {
                // The log first, so that it holds the line once the program
                // goes on.
                let _ = writeln!(io::stderr(), "SAM's Room service: no room{name}: {why}");
                [&[1], why.to_string().as_bytes()].concat()
            },
            |code| vec![0, code],
        );
        let _ = app.write_all(&said);
        let _ = app.shutdown(Shutdown::Both);
    }

    // Builds the room that the request on `app` asks for, and gives the exit
    // code of its program once that has ended, or why it never ran. `name`
    // gets the program's, for the log.
    fn room(&self, app: &UnixStream, name: &mut String) -> Result<u8, Why> {
        let mut files = receive(app)?;
        let request = File::from(files.remove(0));
        let (words, numbers, part) = judged(&request, files.len())?;
        let asked = options::asked(&words)?;
        let program = asked.program.first().ok_or("it names no program")?;
        let last = Path::new(program).file_name().unwrap_or(program);
        *name = format!(
            " for {}",
            inspect::clean(&last.to_string_lossy(), inspect::NAME)
        );

        let (info, info_end) = io::pipe()?;
        let (hold, go) = io::pipe()?;
        let (report, report_end) = io::pipe()?;
        let mut filter = layers::syscall_filter(Kind::App {
            nested_sandboxes: false,
            x86_32: self.x86_32,
            network: asked.network,
        })?;
        // Held back until the room may go on, as in Base::stays.
        filter.seek(SeekFrom::End(0))?;
        let order = memory_file(c"sam-room-order")?;
        // SAM's own files get the numbers from HIGHEST on, as ROOM and LAST
        // name them.
        files.extend([
            filter.try_clone()?.into(),
            info_end.into(),
            hold.into(),
            order.try_clone()?.into(),
            request.into(),
            report_end.into(),
        ]);
        let numbers = numbers.into_iter().chain(HIGHEST..);
        let files: Vec<_> = files.into_iter().zip(numbers).collect();
        let hand_on = move || {
            // SAFETY: dup2 takes plain numbers.
            let put = |(file, number): &(OwnedFd, _)| unsafe {
                checked(libc::dup2(file.as_raw_fd(), *number))
            };
            files.iter().try_for_each(put)
        };
        let mut command = Command::new(boxes::HELPER);
        command.env_clear().current_dir("/").process_group(0);
        // The others are empty already, where the program has none open.
        command.stderr(Stdio::null());
        command.arg("--view").args(&self.write).arg("--");
        command.arg(&self.bwrap).args(ROOM.split(' '));
        command.args(asked.network.then_some("--share-net"));
        command.args(&asked.args);
        if let Some(folder) = asked.folder {
            command.arg("--chdir").arg(folder);
        }
        command.args(LAST.split(' '));
        // SAFETY: between fork and exec the child makes these calls alone,
        // which are async-signal-safe, on files that the closure holds open.
        unsafe { command.pre_exec(hand_on) };

        let held = (info, (go, filter));
        // Ended, all of it, when this is dropped, which is before `held` is.
        let mut room = Beside {
            child: command.spawn()?,
            end: report,
            sam: None,
        };
        // The room has the program's files now, and alone keeps them open.
        drop(command);
        let bwrap = room.child.id() as i32;
        let outer = run::process(bwrap)?;
        if !run::waited(&held.0, &mut || left(app)) {
            return Err(NOT_BUILT.into());
        }
        let look = |pid, points: Vec<Mount>| {
            if !boxes::box_built(&points, FIRST) {
                return Ok(false);
            }
            let mut told = format!("r{REPORT}\0n{part}\0").into_bytes();
            for filter in &asked.filters {
                put(&mut told, b'f', filter.to_string().as_bytes());
            }
            for place in self.look(bwrap, pid)? {
                put(&mut told, b'w', place.as_os_str().as_bytes());
            }
            let_go(&outer).map_err(|e| format!("SAM cannot empty its copy of the mounts: {e}"))?;
            order.write_all_at(&told, 0)?;
            Ok::<_, Why>(true)
        };
        let stop = &mut || left(app);
        let gone_on = run::looked_at(&mut room.child, held, NOT_BUILT, stop, look)?;
        let (_, inside) = gone_on.ok_or(LEFT)?;
        let _ = writeln!(io::stderr(), "SAM's Room service: a room{name}");
        // First for the end of the room or the stand-in: the app can hold up
        // the report, with a filter that never ends or a lease on its program.
        let gone = loop {
            match terminal::ready([outer.as_raw_fd(), app.as_raw_fd()], -1) {
                [true, _] => break false,
                [_, true] if left(app) => break true,
                _ => {}
            }
        };
        // The process in the room before Bubblewrap, with which it asks to end
        // only some time after it went on.
        inside.iter().for_each(run::kill);
        if gone {
            return Ok(1);
        }
        let mut said = String::new();
        room.end.read_to_string(&mut said)?;
        match said.trim_start_matches('1') {
            "" if said == "1" => {}
            "" => return Err(NOT_BUILT.into()),
            why => return Err(format!("its program did not start: {why}").into()),
        }
        let code = room.child.wait()?.code();
        Ok(code.and_then(|c| c.try_into().ok()).unwrap_or(1))
    }

    // Where the room may write in which Bubblewrap's process `pid` waits, its
    // outer one being `bwrap`, or why the room must not go on (see the top of
    // this file). Nothing in it has run, but the app can still move folders
    // under its mounts, and take a mount away that lies on one of them.
    fn look(&self, bwrap: i32, pid: i32) -> Result<Vec<PathBuf>, Why> {
        let (mut copy, below) = mounts(bwrap)?;
        copy.retain(|c| self.write.iter().any(|place| c.at.starts_with(place)));
        let apps = |m: &Mount| copy.iter().any(|c| m.lies_in(c));
        // What view() was to make read-only and did not: it goes by a mount's
        // place, and the app can put another there meanwhile.
        let loose = |w: &Mount| !w.ro && copy.iter().any(|c| c.ro && c.lies_in(w));
        let (table, hidden) = mounts(pid)?;
        let all = boxes::shown(pid, table);
        let any = |is: &dyn Fn(&Mount) -> bool| all.iter().any(|(_, m)| is(m));
        let first = Path::new(FIRST);
        let ours = |(seen, m): &(_, Mount)| m.at == first && *seen == Some(self.first);
        // Neither the root nor what lies under SAM's first program: where the
        // app deletes or replaces a file, the kernel takes the mount on it
        // away.
        if !all.iter().any(ours) || any(&|m| apps(m) && first.starts_with(&m.at)) {
            return Err("a place of the app's lies where SAM's first program does".into());
        }
        // Each mount counts, also one that another covers, as the app can
        // move the folder it lies on to where it shows. One whose folder it
        // moved out of the room by now is not in the table, but counted.
        let within = |o: &Mount| any(&|m| apps(m) && o.at != m.at && o.at.starts_with(&m.at));
        let foreign = any(&|o| o.ro && !apps(o) && within(o));
        if hidden != below || foreign || copy.iter().any(loose) {
            return Err("a folder of the app's would hold a place it may not write".into());
        }
        let seen = || all.iter().filter_map(|(seen, m)| seen.and(Some(m)));
        // A place of the room's own gets no right to write where it holds a
        // read-only one, as Landlock's rights reach down through mounts.
        let holds = |m: &Mount| seen().any(|o| o.ro && o.at.starts_with(&m.at));
        let may = seen().filter(|m| !m.ro && (apps(m) || !holds(m)));
        Ok(may.map(|m| m.at.clone()).collect())
    }
}

// Whether the stand-in on `app` has ended, as far as that shows without
// waiting. What it says more is nothing the service reads.
fn left(mut app: &UnixStream) -> bool {
    let said = terminal::ready([app.as_raw_fd()], 0) == [true];
    said && !matches!(app.read(&mut [0; 4096]), Ok(1..))
}

// The mounts of the process `pid`, and how many more its mount namespace
// holds than are in that table. The kernel's number comes first: a mount that
// goes in between only makes the difference larger.
fn mounts(pid: i32) -> Result<(Vec<Mount>, i64), Why> {
    let namespace = File::open(format!("/proc/{pid}/ns/mnt"))?;
    // SAFETY: an mnt_ns_info is numbers, for which zeros are valid.
    let mut info: libc::mnt_ns_info = unsafe { zeroed() };
    // SAFETY: the kernel writes one mnt_ns_info, the size of which the call
    // names.
    checked(unsafe { libc::ioctl(namespace.as_raw_fd(), libc::NS_MNT_GET_INFO, &raw mut info) })
        .map_err(|e| format!("the kernel does not count its mounts, as Linux 6.12 does: {e}"))?;
    let table = boxes::mount_points(&fs::read(format!("/proc/{pid}/mountinfo"))?);
    let hidden = i64::from(info.nr_mounts) - table.len() as i64;
    Ok((table, hidden))
}

// Takes every mount away from Bubblewrap's process `outer`, which stands in
// the copy that view() made and needs none of them any more: a process joins
// the copy, makes an empty folder in memory its root, and detaches the rest.
fn let_go(outer: &OwnedFd) -> io::Result<()> {
    let outer = outer.as_raw_fd();
    let (memory, at, here) = (c"tmpfs", c"/tmp", c".");
    let mut command = Command::new(boxes::HELPER);
    let empty = move || {
        // SAFETY: each call takes plain numbers and strings that live on.
        unsafe {
            checked(libc::setns(outer, libc::CLONE_NEWUSER | libc::CLONE_NEWNS))?;
            let memory = memory.as_ptr();
            checked(libc::mount(memory, at.as_ptr(), memory, 0, null()))?;
            checked(libc::chdir(at.as_ptr()))?;
            let pivot_root = libc::SYS_pivot_root;
            checked(libc::syscall(pivot_root, here.as_ptr(), here.as_ptr()))?;
            checked(libc::umount2(here.as_ptr(), libc::MNT_DETACH))?;
            libc::_exit(0)
        }
    };
    // SAFETY: between fork and exec, which never comes, the child makes these
    // calls alone; a program of several threads could not join.
    unsafe { command.pre_exec(empty) };
    match command.status()?.success() {
        true => Ok(()),
        false => Err(io::ErrorKind::Interrupted.into()),
    }
}

// Becomes `program`, SAM's Bubblewrap with its arguments, on a copy of this
// box's mounts in which only what lies in one of `places` stays writable, and
// of that no mount of a folder in which a read-only one shows a part, or says
// why not. It has the copy's rights until then, and no thread but this.
pub fn view(places: &[OsString], program: &[OsString]) -> io::Result<()> {
    // SAFETY: getuid and getgid only read this process's ids.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // SAFETY: unshare takes a plain number.
    checked(unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) })?;
    // A map of one's own ids needs no right, as the box may not change its
    // groups (setgroups), nor may what it makes.
    for (map, id) in [("uid_map", uid), ("gid_map", gid)] {
        fs::write(format!("/proc/self/{map}"), format!("{id} {id} 1"))?;
    }
    // First, so that nothing comes after the table is read.
    let private = libc::MS_REC | libc::MS_PRIVATE;
    // SAFETY: with these flags the kernel reads the path alone.
    checked(unsafe { libc::mount(null(), c"/".as_ptr(), null(), private, null()) })?;
    let read_only = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let (set, size) = (&raw const read_only, size_of_val(&read_only));
    let itself = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT;
    let table = boxes::mount_table().map_err(io::Error::other)?;
    let all = boxes::shown(std::process::id() as i32, table);
    for (seen, m) in &all {
        let apps = places.iter().any(|place| m.at.starts_with(place));
        // The app can move a folder that holds a read-only place into one that
        // a room shows, which then lacks the mount of that place.
        let holds = all.iter().any(|(_, c)| c.ro && c.lies_in(m));
        // What another mount covers Bubblewrap cannot reach either.
        if !m.ro && (holds || seen.is_some() && !apps) {
            let at = CString::new(m.at.as_os_str().as_bytes())?;
            let (call, at) = (libc::SYS_mount_setattr, at.as_ptr());
            // SAFETY: the kernel reads the path and one mount_attr of that size.
            checked(unsafe { libc::syscall(call, libc::AT_FDCWD, at, itself, set, size) })?;
        }
    }
    let (bwrap, args) = program.split_first().ok_or(io::ErrorKind::InvalidInput)?;
    Err(Command::new(bwrap).args(args).exec())
}

// Whether the kernel's answer to a call is no error.
fn checked(answer: impl Into<i64>) -> io::Result<()> {
    match answer.into() < 0 {
        true => Err(io::Error::last_os_error()),
        false => Ok(()),
    }
}
