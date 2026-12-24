// Starting an app SAM added, in its box with both layers (start()).
//
// It reads the app's record and its permissions file in the app's folder
// (record.rs), and starts nothing, with a plain reason, when
//
// - the AppImage file is not the one SAM unpacked: its fingerprint differs
//   from the record's, as when another program swapped it, so the person
//   adds it again to unpack it again. A file that is gone changes nothing:
//   SAM starts what it unpacked, never the AppImage file;
// - a place rule refuses a grant or a file handed in, judged again at each
//   start (places::judge), or files are handed in to an app that may not
//   open any: each with its exact reason;
// - its home or its unpacked app is a link, or its home holds a link or
//   anything but a folder (or a file, for a file shown) at a place the box
//   shows something at, or on its way: Bubblewrap would follow such a link
//   inside the box;
// - the box Bubblewrap built holds a mount other than SAM asked for
//   (boxes::astray): while it builds the box, Bubblewrap finds each place
//   by its path, also where it makes a bind read-only, so a folder on the
//   way that a running copy of the app swapped for a link meanwhile moves a
//   mount elsewhere in the box, such as a writable grant over SAM's helper,
//   or leaves it writable. SAM reads the box's mount table while Bubblewrap
//   waits after its last mount, before anything in the box runs
//   (--block-fd), lets the box go on only when every mount lies where SAM
//   asked, read-only where asked, with the device and inode of the place
//   it asked for as the box shows it there, and none it asked for is
//   missing, and else kills it (released). The box holds the waiting
//   pipe's other end too, so it never goes on unchecked when SAM ends
//   first. It guards a second start of a running app with the same places
//   too, where today's SAM pins folders on the way; a grant that is, holds
//   or lies in APP is refused (places.rs), as Bubblewrap would make APP on
//   this computer.
//
// Otherwise it builds the app's box on the base of every box (boxes::base),
// with the syscall filter of the app's permissions, which holds the calls
// of 32-bit x86 only for an app whose start program is a 32-bit x86
// program, as the record says, and in it:
//
// - the app's private home, home/ in its folder, made 0700 at its first
//   start: writable, at the home's real path, by its handle, with the
//   folders every home has (HOME_FOLDERS);
// - the person's fonts and theme files, the granted folders as judged, the
//   files handed in, read-write, and the AppImage file, read-only, with
//   APPIMAGE naming it, where it is the one SAM unpacked: each by its
//   handle at its real path (the looks at theirs), the shallowest first, so
//   that none hides another. SAM makes the places in the home they are
//   shown at, and the folders on their way, beneath the home's handle,
//   where no granted folder shown holds them;
// - the unpacked app at APP, read-only, by its handle: the cleaning pass
//   keeps links that lead nowhere, which only a writable app folder could
//   make lead out;
// - with network.access = "full", the computer's network, its resolver
//   files (RESOLVER), each the regular file its name leads to, by its
//   handle, and systemd-resolved's folder, as today's SAM shows them;
// - SAM's helper as the box's first process (Bubblewrap's --as-pid-1, so
//   that the app shares the helper's Landlock domain, which signals within
//   the box need): it lets the app write /dev (devices' own requests need
//   it), /proc, /tmp, /var/tmp, the runtime folder, the home and the
//   places shown writable alone,
//   starts APP/AppRun with `args` and the app's variables, in its home,
//   reports, and stays until every process in the box has ended, with the
//   app's own exit code (sam-jail-inside.rs). With `to_errors`, the app's
//   output goes to SAM's errors, so that SAM's output holds its reply
//   alone, as today's SAM keeps it.
//
// A start holds the app's lock (locked()) shared, from before it reads the
// record until it ends, and a remove (remove()) holds it alone, so neither
// begins under the other. While it runs, the start has a folder of its
// own in the runtime folder, sam-core/ID/PID, which goes when the start
// ends, and with the app where a launcher that was killed left it. The box
// ends with the thread that started it, which waits for it (Bubblewrap's
// --die-with-parent and the helper's own request), so a launcher killed
// hard takes the app with it.

use crate::boxes::{self, Bubblewrap, Expected};
use crate::intake::{self, open_folder, removed};
use crate::permissions::{Access, NetworkAccess, Permissions};
use crate::places::{self, Host};
use crate::record::{AppId, Fingerprint, Record};
use crate::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

// Where the box shows the unpacked app.
pub const APP: &str = "/opt/app";

// The folders every home has: some apps make their own folder in them with
// a plain mkdir, which fails without them.
const HOME_FOLDERS: [&str; 4] = [".config", ".cache", ".local/share", ".local/state"];

// The resolver's files, shown where the app has the network.
const RESOLVER: [&str; 6] = [
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/services",
    "/etc/protocols",
];

// How a start ended: the app's exit code, or 128 and the number of the
// signal that ended it, and the helper's report of Landlock ("landlock
// full, version 7, fence on"); none where the helper never reported, so
// the app never ran.
#[derive(Debug)]
pub struct Ended {
    pub code: i32,
    pub layers: Option<String>,
}

// Starts the app `id` on `host` with the Bubblewrap `bwrap` and SAM's
// helper from `helper`, handed the files `opened`, with the arguments
// `args`, the app's output going to SAM's errors where `to_errors` says so
// (see the top of this file).
pub fn start(
    host: &Host,
    bwrap: &Bubblewrap,
    helper: &Path,
    id: &str,
    opened: &[PathBuf],
    args: &[OsString],
    to_errors: bool,
) -> Result<Ended, Error> {
    let id = AppId::new(id)?;
    let _held = locked(host.runtime(), &id, true)?;
    let record = Record::read(host.home(), &id)?;
    let appimage = unpacked(&record)?;
    let folder = id.folder(host.home());
    let file = folder.join("permissions.toml");
    let text = crate::read_text(&file, false).map_err(|e| failed(&file, e))?;
    let permissions = Permissions::parse(&text)?;
    let judged = places::judge(host, &permissions, opened)?;
    let (nested, x86_32) = (permissions.engine.nested_sandboxes, record.x86_32);
    let network = permissions.network.access == NetworkAccess::Full;
    let var = |name: &str| std::env::var_os(name);
    let mut b = boxes::base(bwrap, host, var, helper, nested, x86_32, network)?;
    let at = host.home();
    match DirBuilder::new().mode(0o700).create(folder.join("home")) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(failed(&folder, e)),
        _ => {}
    }
    let home = handle(&folder, "home")?;
    // Each place shown: its handle, where, whether writable, whether a file.
    let mut shown: Vec<_> = host
        .looks()?
        .into_iter()
        .map(|(fd, p)| (fd, p, false, false))
        .collect();
    let grants: Vec<_> = judged.shown.iter().map(|s| s.real.clone()).collect();
    let files = judged.opened.into_iter().map(|s| (s, true));
    for (s, file) in judged.shown.into_iter().map(|s| (s, false)).chain(files) {
        let writable = s.access == Access::ReadWrite;
        shown.extend(s.fd.map(|fd| (fd, s.real, writable, file)));
    }
    let appimage = appimage.map(|(fd, p)| (fd, p, false, true));
    let named = appimage.as_ref().map(|a| a.1.clone());
    shown.extend(appimage);
    shown.sort_by_key(|s| s.1.components().count());
    let folders = HOME_FOLDERS.iter().map(|f| (at.join(f), false));
    for (place, file) in folders.chain(shown.iter().map(|s| (s.1.clone(), s.3))) {
        let held = grants.iter().any(|g| place.starts_with(g) && place != *g);
        match place.strip_prefix(at) {
            Ok(rel) if !held => made(&home, rel, file).map_err(|e| {
                Error::Failed(format!(
                    "the app's home holds no plain folder or file at {place:?} ({e}), where its \
                     box shows one, so SAM does not start the app"
                ))
            })?,
            _ => {}
        }
    }
    b.place(home, at, true);
    let mut writes = Vec::new();
    for (fd, place, writable, _) in shown {
        b.place(fd, &place, writable);
        writes.extend(writable.then_some(place));
    }
    b.bind(handle(&folder, "app")?, APP);
    if network {
        b.args(["--share-net"]);
        b.bind_try(Path::new("/run/systemd/resolve"));
        for name in RESOLVER {
            let mut open = OpenOptions::new();
            open.read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
            let file = open.open(name).ok();
            if let Some(file) = file.filter(|f| f.metadata().is_ok_and(|m| m.is_file())) {
                b.bind(file.into(), name);
            }
        }
    }
    let fail = |e: io::Error| Error::Failed(format!("SAM's box: {e}"));
    let (mut report, write) = io::pipe().map_err(fail)?;
    let mut inside = b.helper(write)?;
    inside.push("--stay".into());
    b.args([
        OsStr::new("--as-pid-1"),
        OsStr::new("--chdir"),
        at.as_os_str(),
    ]);
    let run = boxes::runtime_folder();
    let writable = ["/dev", "/proc", "/tmp", "/var/tmp", run.as_str()].map(OsStr::new);
    let writes = writes.iter().map(|w| w.as_os_str());
    for w in writable.into_iter().chain([at.as_os_str()]).chain(writes) {
        inside.extend(["--write".into(), w.to_owned()]);
    }
    // The app's variables, as today's SAM sets them: where the app is, the
    // AppImage's name, where it starts, its own data and settings first, an
    // AppImage it starts unpacking itself (the box has no FUSE), and SDL's
    // silent sound, without which games end, as the box has no sound yet;
    // and the AppImage file, where shown.
    let shared = format!("{APP}/usr/share:/usr/local/share:/usr/share");
    let settings = format!("{APP}/etc/xdg:/etc/xdg");
    let named = named.iter().map(|n| ("APPIMAGE", n.as_os_str()));
    let variables = [
        ("APPDIR", OsStr::new(APP)),
        ("ARGV0", record.appimage.file_name().unwrap_or_default()),
        ("OWD", at.as_os_str()),
        ("XDG_DATA_DIRS", OsStr::new(&shared)),
        ("XDG_CONFIG_DIRS", OsStr::new(&settings)),
        ("APPIMAGE_EXTRACT_AND_RUN", OsStr::new("1")),
        ("SDL_AUDIODRIVER", OsStr::new("dummy")),
        ("SDL_AUDIO_DRIVER", OsStr::new("dummy")),
    ];
    for (name, value) in variables.into_iter().chain(named) {
        let mut pair = OsString::from(name);
        pair.push("=");
        pair.push(value);
        inside.extend(["--set".into(), pair]);
    }
    inside.extend(["--".into(), format!("{APP}/AppRun").into()]);
    inside.extend(args.iter().cloned());
    let (info, info_end) = io::pipe().map_err(fail)?;
    let (wait, go) = io::pipe().map_err(fail)?;
    let numbers = [b.pass(info_end), b.pass(wait)].map(|n| n.to_string());
    b.pass(go.try_clone().map_err(fail)?);
    b.args(["--info-fd", &numbers[0], "--block-fd", &numbers[1]]);
    let expected = b.expected(host.mounts());
    let mut command = b.command(inside);
    if to_errors {
        command.stdout(io::stderr().as_fd().try_clone_to_owned().map_err(fail)?);
    }
    let mine = starts(host.runtime(), &id).join(std::process::id().to_string());
    let made = DirBuilder::new().mode(0o700).recursive(true).create(&mine);
    made.map_err(|e| failed(&mine, e))?;
    let started = command.spawn();
    // The box keeps what it was handed; SAM's own copies close now.
    drop(command);
    let ended = started.and_then(|mut child| {
        let released = released(&mut child, info, go, expected);
        child.wait().map(|status| (status, released))
    });
    let mut said = String::new();
    let _ = report.read_to_string(&mut said);
    let _ = fs::remove_dir(&mine);
    let (status, released) = ended.map_err(fail)?;
    released?;
    let code = status.code();
    let code = code.unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    let layers = Some(said.trim().to_owned()).filter(|s| !s.is_empty());
    Ok(Ended { code, layers })
}

// The AppImage file SAM unpacked the app of `record` from, as its handle,
// with no link on the way, at its real path; none where it is gone. A file
// whose fingerprint differs from the record's, or that cannot be looked
// at, stops the start.
fn unpacked(record: &Record) -> Result<Option<(OwnedFd, PathBuf)>, Error> {
    let real = places::real_path(&record.appimage);
    let opened = real
        .as_ref()
        .ok()
        .map(|r| places::open_file(r).map(File::from));
    match (opened, real) {
        (Some(Err(e)), _) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        (Some(Ok(f)), Ok(real))
            if f.metadata()
                .is_ok_and(|m| Fingerprint::of(&m) == record.fingerprint) =>
        {
            Ok(Some((f.into(), real)))
        }
        _ => Err(Error::Failed(format!(
            "{:?} is not the AppImage SAM unpacked, as it changed since or cannot be looked \
             at (another program may have swapped it), so SAM does not start the app; add it \
             again to unpack it again",
            record.appimage
        ))),
    }
}

// Makes `path`, relative, beneath the folder of the handle `home`: a
// folder, or with `file` an empty file, and each folder on its way, each
// where it is missing, with no link followed (the app may have planted
// one); a folder or file there stays as it is.
fn made(home: &OwnedFd, path: &Path, file: bool) -> io::Result<()> {
    let mut at = places::open_beneath(home, Path::new("."))?;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let here = Path::new(&format!("/proc/self/fd/{}", at.as_raw_fd())).join(part);
        if file && parts.peek().is_none() {
            let mut open = OpenOptions::new();
            open.write(true).create_new(true).mode(0o600);
            return match open.custom_flags(libc::O_NOFOLLOW).open(&here) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let plain = fs::symlink_metadata(&here)?.is_file();
                    let other = || io::Error::other("something other than a plain file is there");
                    plain.then_some(()).ok_or_else(other)
                }
                made => made.map(drop),
            };
        }
        match DirBuilder::new().mode(0o700).create(&here) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => at = places::open_beneath(&at, Path::new(&part))?,
        }
    }
    Ok(())
}

// Lets the box of Bubblewrap `child` go on (a byte on `go`, which its
// --block-fd waits for) once it is built as SAM asked: the box's mount
// table, read through Bubblewrap's process in the box, which reports its
// number on `info`, holds no mount astray of `expected` (boxes::astray).
// Bubblewrap waits there after its last mount, the root made read-only,
// and after it has dropped the root it built the box in, before anything
// in the box runs (boxes::box_built). A box with a mount astray, or not built
// within a minute, is killed, and the start fails with why; a box that
// ends by itself first ends the start with Bubblewrap's own code.
fn released(
    child: &mut Child,
    info: PipeReader,
    mut go: PipeWriter,
    expected: Vec<Expected>,
) -> Result<(), Error> {
    // Bubblewrap's report: {"child-pid": N, ...}, up to its end.
    let mut said = Vec::new();
    let _ = BufReader::new(info).read_until(b'}', &mut said);
    let said = String::from_utf8_lossy(&said);
    let pid = said.split("\"child-pid\":").nth(1);
    let pid: Option<i32> = pid.and_then(|n| n.split([',', '}']).next()?.trim().parse().ok());
    // SAFETY: pidfd_open only makes a new descriptor for the process `p`,
    // so that no other process that gets its number later is signalled.
    let fd = pid.map(|p| unsafe { libc::syscall(libc::SYS_pidfd_open, p, 0) });
    // SAFETY: fd is a new descriptor of this process, owned by this OwnedFd alone.
    let fd = fd
        .filter(|&fd| fd >= 0)
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd as i32) });
    // The process of that number, held now, must be Bubblewrap's own child.
    let status = pid.and_then(|p| fs::read_to_string(format!("/proc/{p}/status")).ok());
    let ours = format!("\nPPid:\t{}\n", child.id());
    let fd = fd.filter(|_| status.is_some_and(|s| s.contains(&ours)));
    let (until, mut last) = (Instant::now() + Duration::from_secs(60), Vec::new());
    // None where the box ended by itself; else where a mount lay astray, if
    // anywhere, or none where the box was not built in time.
    let stopped = loop {
        let (Some(pid), Some(_)) = (pid, &fd) else {
            break Some(None);
        };
        let table = match (child.try_wait(), fs::read(format!("/proc/{pid}/mountinfo"))) {
            (Ok(None), Ok(table)) => table,
            // It ended, or is ending: Bubblewrap's own end tells why.
            _ => break None,
        };
        let points = boxes::mount_points(&table);
        if table == last && boxes::box_built(&points) {
            match boxes::astray(boxes::shown(pid, points), expected) {
                None if go.write_all(b"1").is_ok() => return Ok(()),
                astray => break Some(astray),
            }
        }
        if Instant::now() > until {
            break Some(None);
        }
        last = table;
        thread::sleep(Duration::from_millis(2));
    };
    // Bubblewrap's process in the box is killed: it asks to end with its
    // parent only after it has read --block-fd, and the box holds the go
    // pipe's other end too, so it would wait for ever.
    if let Some(fd) = fd {
        let (none, kill) = (
            std::ptr::null::<libc::siginfo_t>(),
            libc::SYS_pidfd_send_signal,
        );
        // SAFETY: pidfd_send_signal only sends SIGKILL to the process of
        // `fd`, which no other process can be.
        unsafe { libc::syscall(kill, fd.as_raw_fd(), libc::SIGKILL, none, 0) };
    }
    let Some(astray) = stopped else {
        return Ok(());
    };
    let _ = child.kill();
    let stop = "so SAM stopped the box before anything in it ran";
    Err(Error::Failed(match astray {
        Some((place, true)) => {
            format!("SAM's box lacked the mount SAM asked for at {place:?}, {stop}")
        }
        Some((place, false)) => format!(
            "SAM's box held a mount at {place:?} other than SAM asked for (one not asked for, not \
             read-only where asked, or from another place), {stop}"
        ),
        None => "SAM's box was not built within a minute, or Bubblewrap named no process for \
                 it, so SAM stopped it before anything in it ran"
            .into(),
    }))
}

// Removes the app `id` that SAM added below `home` (intake::remove), and
// then its folder of starts in the runtime folder `runtime` with what a
// launcher that was killed left there, by handles, holding the app's lock
// alone throughout (locked()).
pub fn remove(home: &Path, runtime: &Path, id: &str) -> Result<(), Error> {
    let id = AppId::new(id)?;
    let _held = locked(runtime, &id, false)?;
    intake::remove(home, id.as_str())?;
    let folder = starts(runtime, &id);
    match open_folder(&folder, 0) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        held => held
            .and_then(|f| removed(&folder, &f))
            .map_err(|e| failed(&folder, e)),
    }
}

// The app `id`'s lock in the runtime folder `runtime`, taken shared for a
// start or alone for a remove, without waiting: while the other holds it,
// a start refuses as the app is being removed, and a remove in today's
// SAM's words, as the app is running. Its file, sam-core/.ID.lock, lies
// beside the app's folder of starts, never in it (an id never starts with
// a dot), so that removing that folder never removes it, as today's SAM
// keeps its lock: made 0600, never a link, closed in what SAM starts, and
// never deleted.
fn locked(runtime: &Path, id: &AppId, shared: bool) -> Result<File, Error> {
    let folder = runtime.join("sam-core");
    let at = folder.join(format!(".{}.lock", id.as_str()));
    let mut open = OpenOptions::new();
    open.write(true).create(true).mode(0o600);
    let made = DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&folder);
    let file = made.and_then(|()| {
        open.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&at)
    });
    let file = file.map_err(|e| failed(&at, e))?;
    let busy = match if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    } {
        Ok(()) => return Ok(file),
        Err(TryLockError::WouldBlock) if shared => "is being removed",
        Err(TryLockError::WouldBlock) => {
            "is running (maybe only in the system tray). Close it first, then remove its sandbox."
        }
        Err(TryLockError::Error(e)) => return Err(failed(&at, e)),
    };
    Err(Error::Failed(format!("{} {busy}", id.as_str())))
}

// The folder of the app `id`'s starts in the runtime folder `runtime`.
fn starts(runtime: &Path, id: &AppId) -> PathBuf {
    runtime.join("sam-core").join(id.as_str())
}

// The folder `name` in the app's folder `folder` as a handle: the app's
// folder at its real path, and `name` in it neither a link nor reached by
// one.
fn handle(folder: &Path, name: &str) -> Result<OwnedFd, Error> {
    let apps = places::open_plain(&places::real_path(folder)?).map_err(|e| failed(folder, e))?;
    places::open_beneath(&apps, Path::new(name)).map_err(|e| failed(&folder.join(name), e))
}

fn failed(at: &Path, e: io::Error) -> Error {
    Error::Failed(format!("{at:?}: {e}"))
}
