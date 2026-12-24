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
// - the app is granted folders or handed files, which this build of the
//   core does not show yet: it starts nothing rather than leave them out;
// - its home or its unpacked app is a link, or its home holds a link, a
//   file or anything but a folder at a place the box shows a folder at
//   (HOME_FOLDERS, the fonts and theme files), on its way or at it:
//   Bubblewrap would follow such a link inside the box.
//
// Otherwise it builds the app's box on the base of every box (boxes::base),
// with the syscall filter of the app's permissions, which holds the calls
// of 32-bit x86 only for an app whose start program is a 32-bit x86
// program, as the record says, and in it:
//
// - the app's private home, home/ in its folder, made 0700 at its first
//   start: writable, at the home's real path, by its handle, with the
//   folders every home has (HOME_FOLDERS); the person's fonts and theme
//   files after it;
// - the unpacked app at APP, read-only, by its handle: the cleaning pass
//   keeps links that lead nowhere, which only a writable app folder could
//   make lead out;
// - with network.access = "full", the computer's network, its resolver
//   files (RESOLVER), each the regular file its name leads to, by its
//   handle, and systemd-resolved's folder, as today's SAM shows them;
// - with any switch of the desktop bus on, the session bus through SAM's
//   D-Bus filter, which runs beside the box, its socket in the start's
//   folder, and ends with the start (dbus.rs); with none on, no bus;
// - SAM's helper as the box's first process (Bubblewrap's --as-pid-1, so
//   that the app shares the helper's Landlock domain, which signals within
//   the box need): it lets the app write /dev (devices' own requests need
//   it), /proc, /tmp, /var/tmp, the runtime folder and the home alone,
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
// hard takes the app with it; the D-Bus filter ends with SAM's process
// (dbus.rs).

use crate::boxes::{self, Bubblewrap};
use crate::intake::{self, open_folder, removed};
use crate::permissions::{NetworkAccess, Permissions};
use crate::places::{self, Host};
use crate::record::{AppId, Fingerprint, Record};
use crate::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};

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

// Starts the app `id` on `host` with SAM's helper from `helper`, handed the
// files `opened`, with the arguments `args`, the app's output going to
// SAM's errors where `to_errors` says so (see the top of this file).
pub fn start(
    host: &Host,
    helper: &Path,
    id: &str,
    opened: &[PathBuf],
    args: &[OsString],
    to_errors: bool,
) -> Result<Ended, Error> {
    let id = AppId::new(id)?;
    let _held = locked(host.runtime(), &id, true)?;
    let record = Record::read(host.home(), &id)?;
    let changed = match fs::metadata(&record.appimage) {
        Err(e) => e.kind() != io::ErrorKind::NotFound,
        Ok(m) => Fingerprint::of(&m) != record.fingerprint,
    };
    if changed {
        return Err(Error::Failed(format!(
            "{:?} is not the AppImage SAM unpacked, as it changed since or cannot be looked \
             at (another program may have swapped it), so SAM does not start the app; add it \
             again to unpack it again",
            record.appimage
        )));
    }
    let folder = id.folder(host.home());
    let file = folder.join("permissions.toml");
    let text = crate::read_text(&file, false).map_err(|e| failed(&file, e))?;
    let permissions = Permissions::parse(&text)?;
    let judged = places::judge(host, &permissions, opened)?;
    if !judged.shown.is_empty() || !judged.opened.is_empty() {
        let why = "this build of SAM's core shows no granted folder or opened file yet, so it \
                   starts no app that is granted or handed one";
        return Err(Error::Failed(why.into()));
    }
    let (nested, x86_32) = (permissions.engine.nested_sandboxes, record.x86_32);
    let network = permissions.network.access == NetworkAccess::Full;
    let var = |name: &str| std::env::var_os(name);
    let mut b = boxes::base(
        &Bubblewrap::find()?,
        host,
        var,
        helper,
        nested,
        x86_32,
        network,
    )?;
    let at = host.home();
    match DirBuilder::new().mode(0o700).create(folder.join("home")) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(failed(&folder, e)),
        _ => {}
    }
    let home = handle(&folder, "home")?;
    let looks = host.looks()?;
    let shown = looks.iter().filter_map(|(_, p)| p.strip_prefix(at).ok());
    for place in HOME_FOLDERS.iter().map(Path::new).chain(shown) {
        match places::open_beneath(&home, place) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(Error::Failed(format!(
                    "the app's home holds no plain folder at {:?} ({e}), where its box shows \
                     one, so SAM does not start the app",
                    at.join(place)
                )));
            }
            _ => {}
        }
    }
    let fd = b.pass(home).to_string();
    b.args([OsStr::new("--bind-fd"), OsStr::new(&fd), at.as_os_str()]);
    for f in HOME_FOLDERS {
        b.args([OsStr::new("--dir"), at.join(f).as_os_str()]);
    }
    for (fd, place) in looks {
        b.bind(fd, place);
    }
    b.bind(handle(&folder, "app")?, APP);
    if network {
        let resolved = "/run/systemd/resolve";
        b.args(["--share-net", "--ro-bind-try", resolved, resolved]);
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
    let mine = starts(host.runtime(), &id).join(std::process::id().to_string());
    let made = DirBuilder::new().mode(0o700).recursive(true).create(&mine);
    made.map_err(|e| failed(&mine, e))?;
    let filter = crate::dbus::filter(&mut b, &permissions.desktop, &id, host.runtime(), &mine);
    let filter = filter.inspect_err(|_| {
        let _ = fs::remove_dir(&mine);
    })?;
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
    for w in writable.into_iter().chain([at.as_os_str()]) {
        inside.extend(["--write".into(), w.to_owned()]);
    }
    // The app's variables, as today's SAM sets them: where the app is, the
    // AppImage's name, where it starts, its own data and settings first, an
    // AppImage it starts unpacking itself (the box has no FUSE), and SDL's
    // silent sound, without which games end, as the box has no sound yet.
    let shared = format!("{APP}/usr/share:/usr/local/share:/usr/share");
    let settings = format!("{APP}/etc/xdg:/etc/xdg");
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
    for (name, value) in variables {
        let mut pair = OsString::from(name);
        pair.push("=");
        pair.push(value);
        inside.extend(["--set".into(), pair]);
    }
    inside.extend(["--".into(), format!("{APP}/AppRun").into()]);
    inside.extend(args.iter().cloned());
    let mut command = b.command(inside);
    if to_errors {
        command.stdout(io::stderr().as_fd().try_clone_to_owned().map_err(fail)?);
    }
    let started = command.spawn();
    // The box keeps what it was handed; SAM's own copies close now.
    drop(command);
    let ended = started.and_then(|mut child| child.wait());
    let mut said = String::new();
    let _ = report.read_to_string(&mut said);
    drop(filter);
    let _ = fs::remove_dir(&mine);
    let status = ended.map_err(fail)?;
    let code = status.code();
    let code = code.unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    let layers = Some(said.trim().to_owned()).filter(|s| !s.is_empty());
    Ok(Ended { code, layers })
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
