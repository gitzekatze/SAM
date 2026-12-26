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
// So far the service builds no room: it reads each request, checks its form
// and refuses it, with its reason.
//
// A request is one message of one byte with up to 1 + FILES open files. The
// first is a sealed memory file, the others are all that the program has
// open, as Bubblewrap hands them on too. That file holds entries of a letter
// and a value, each ended by a zero byte. First the service's part, which an
// empty entry ends:
//
//   o  a word that stood behind `bwrap`
//   n  the number an open file has in the program, in the files' order,
//      each higher than the one before
//
// and then the program's part, which the service never reads, as only the
// program is to get it, inside its room and SAM's layers:
//
//   v  a variable, NAME=VALUE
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
// - it answers AT_ONCE requests at a time, and a further one waits in the
//   socket's queue, unread. Who sends none within TIME loses its place. To
//   close a file it got can take longer, as a network socket's end may wait
//   (SO_LINGER): an app that sends such ones holds up its own service alone.
//
// The service writes a line for each refusal to its errors, which go to the
// start's log alone (terminal.rs): never a variable or a word of the request.

use crate::{boxes, links, memory_file, seal, SEALS};
use std::env::{self, ArgsOs};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val, zeroed};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

// What the helper gets in the service's box (run::start's `service`).
pub const SERVICE: [&str; 4] = ["--fence", "--", boxes::HELPER, "--rooms"];

const SOCKET: &str = "/run/sam/rooms";
const MOST: u64 = 128 << 10;
const AT_ONCE: usize = 16;
const TIME: Duration = Duration::from_secs(10);

// The most open files a program may hand over: the kernel takes 253 in one
// message, and the request is one. Each number is below HIGHEST, and what the
// service opens for itself lies above, so that the two never meet.
const FILES: usize = 252;
const HIGHEST: RawFd = 1024;

// In the app's box, asks the service for the room that `args`, the words
// behind `bwrap`, describe: the exit code to end with, or why there is none.
pub fn ask(args: ArgsOs) -> Result<u8, String> {
    let silent = |e: io::Error| format!("SAM's service gave no answer: {e}");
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
    let mut all = Vec::new();
    args.for_each(|a| put(&mut all, b'o', a.as_bytes()));
    let mut number = |n: &RawFd| put(&mut all, b'n', n.to_string().as_bytes());
    files.iter().for_each(&mut number);
    all.push(0);
    for (name, value) in env::vars_os() {
        put(
            &mut all,
            b'v',
            [name, value].join(OsStr::new("=")).as_bytes(),
        );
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

// Whether the file `request`, which came with `files` more, is a request (see
// the top of this file), or why not.
fn judged(request: &File, files: usize) -> Result<(), String> {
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
    let mut numbers = Vec::new();
    for entry in text[..end].split(|b| *b == 0) {
        match entry {
            [b'o', ..] => {}
            [b'n', n @ ..] => numbers.push(number(n).unwrap_or(-1)),
            _ => return Err("its request holds an unknown entry".into()),
        }
    }
    let fit = numbers.len() == files && numbers.iter().all(|n| (0..HIGHEST).contains(n));
    if !fit || !numbers.is_sorted_by(|a, b| a < b) {
        return Err("the numbers in its request do not fit its open files".into());
    }
    Ok(())
}

// Answers the requests on the socket that is this program's input, for as
// long as its box lives. The box's first process leaves the signals of a
// logout ignored here (sam-jail-inside.rs), so the service stays until SAM
// ends the box, after the app's.
pub fn serve() -> io::Result<()> {
    let mut files = limit(libc::RLIMIT_NOFILE)?;
    files.rlim_cur = files.rlim_max;
    // SAFETY: prctl takes plain numbers, setrlimit reads the limit. No room
    // is to open what this process has open, in a /proc that shows it.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const files);
    }
    let few = files.rlim_max < 2 * HIGHEST as u64;
    let nothing = File::open("/dev/null")?;
    // Takes each number below HIGHEST that is free, for good.
    while !few && nothing.try_clone()?.into_raw_fd() < HIGHEST {}
    let socket = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    // SAFETY: dup2 puts one open file in the place of another, so that nothing
    // this program starts gets the socket as its input.
    unsafe { libc::dup2(nothing.as_raw_fd(), 0) };
    links::each(&socket, AT_ONCE, move |app| answer(few, app));
    Ok(())
}

// Reads the request on `app` and refuses it, also where this process may have
// too `few` files open.
fn answer(few: bool, mut app: &UnixStream) {
    let request = receive(app).and_then(|mut files| {
        let request = files.remove(0).into();
        judged(&request, files.len())
    });
    let why = match request {
        _ if few => format!(
            "its limit on open files (the hard one) is below {}",
            2 * HIGHEST
        ),
        Err(why) => why,
        Ok(()) => "SAM builds no sandboxes for an app's programs yet".into(),
    };
    // The log first, so that it holds the line once the program goes on.
    let _ = writeln!(io::stderr(), "SAM's Room service: no room: {why}");
    let _ = app.write_all(&[&[1], why.as_bytes()].concat());
    let _ = app.shutdown(Shutdown::Both);
}
