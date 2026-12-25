// Whether this computer can run SAM's boxes, for `sam-jail doctor`
// (check()): one line for each of POINTS, in plain words.
//
// So that it never passes where a real start fails, it builds no box of its
// own making. It starts an app as every start does (run::start), with the
// same base, syscall filter, helper, Landlock and check of the mounts, and
// asks for each other point the function that a start or an add asks:
//
// - Bubblewrap: Bubblewrap::find, with its version, and whether it is setuid;
// - the test box: run::start, for an app with no permission at all, whose
//   start program is the system's own /usr/bin/true, as this computer's
//   home and session are (Host::new);
// - the syscall filter and Landlock, with its fence: that start's report
//   from inside the box; the helper starts nothing without the filter;
// - the desktop bus: run::start again, now with the D-Bus filter, the
//   network, the graphics cards and the app's own inner box;
// - sound: the relay of a start (sound::started). SAM never connects an app
//   to PulseAudio itself, and says so in any case;
// - the unpacking tools: intake::unpack, for a file that is no image, which
//   a tool that runs in the unpack box refuses;
// - Wayland: the security context of a start (display::context).
//
// A point is "ok", or a "warning" where apps run, but with less or less
// safely, or "missing" where SAM starts or adds no app, or not every one,
// without it, as such a start fails. After a missing Bubblewrap or test box
// the others are "not checked", and so is any whose check broke off: apps
// can run (able()) only where each point is ok or a warning. A point that
// gives no answer within LIMIT is missing, as a start would wait for it too,
// and ends the check. What only an app can show, such as whether a sound is
// heard, its line says.
//
// The app lies in a folder of its own in the runtime folder, as each start
// has one, which goes at the end with what the starts left there (Own); a
// check that broke off leaves it until the person logs out. So this
// changes nothing, stores nothing and asks nothing of the network, and it
// cannot tell whether the home lets programs run (a mount with noexec) or
// has room for an app.
//
// It never advises to weaken the computer. Bubblewrap does, in its errors,
// after the sentence that says what failed, so SAM keeps what its boxes
// write to the errors meanwhile and shows that sentence alone (last()).

use crate::boxes::Bubblewrap;
use crate::intake::{self, Limits, Tool};
use crate::places::Host;
use crate::record::{AppId, Fingerprint, Record};
use crate::run::{self, Start};
use crate::{display, sound, Error};
use serde::Serialize;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

// Each point, in the order checked.
pub const POINTS: [&str; 10] = [
    "Bubblewrap",
    "test box",
    "syscall filter",
    "Landlock",
    "desktop bus",
    "sound",
    "unsquashfs",
    "bsdtar",
    "dwarfsextract",
    "Wayland",
];

// The states of a point (see the top of this file).
const OK: &str = "ok";
const WARNING: &str = "warning";
const MISSING: &str = "missing";

// How long one point may take: more than any time limit of a start's own.
const LIMIT: Duration = Duration::from_secs(90);

// The permissions of the second start.
const GRANTS: &str = "format = 1\nnetwork = { access = 'full' }\n\
                      desktop = { dbus = true, gpu = true }\nengine = { nested_sandboxes = true }\n";

// A point as it was found, its words escaped, as they may hold names and
// paths of this computer.
#[derive(Debug, Serialize)]
pub struct Point {
    pub name: &'static str,
    pub state: &'static str,
    pub says: String,
}

// Whether apps can run on the computer of which `points` were found.
pub fn able(points: &[Point]) -> bool {
    points.iter().all(|p| [OK, WARNING].contains(&p.state))
}

// Checks this computer (see the top of this file) with SAM's helper from
// `helper`, on a thread of its own, as neither Bubblewrap nor PipeWire need
// ever answer. What this process and its boxes write to the errors
// meanwhile goes to a memory file.
pub fn check(helper: PathBuf) -> Result<Vec<Point>, Error> {
    let fail = |e: io::Error| Error::Failed(format!("SAM cannot check this computer: {e}"));
    let kept = crate::memory_file(c"sam-doctor").map_err(fail)?;
    let errors = io::stderr().as_fd().try_clone_to_owned().map_err(fail)?;
    // SAFETY: dup2 only lets the number 2 name the file of an open descriptor.
    let to = |fd: RawFd| unsafe { libc::dup2(fd, 2) };
    to(kept.as_raw_fd());
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let tell = |state, says: String| drop(tx.send((state, says)));
        if let Err(e) = checked(&helper, &tell) {
            tell(MISSING, e.to_string());
        }
    });
    let mut late = false;
    let points = POINTS.map(|name| {
        let found = match late {
            true => Err(RecvTimeoutError::Disconnected),
            false => rx.recv_timeout(LIMIT),
        };
        late |= found == Err(RecvTimeoutError::Timeout);
        let (state, says) = found.unwrap_or_else(|e| match e {
            RecvTimeoutError::Timeout => (MISSING, format!("no answer within {LIMIT:?}")),
            _ => ("not checked", "a point above is missing".into()),
        });
        let escaped = |c: char| match c {
            '"' | '\'' | '\\' => c.to_string(),
            _ => c.escape_debug().to_string(),
        };
        let says = says.chars().map(escaped).collect();
        Point { name, state, says }
    });
    // One that hangs may still empty the kept errors, never the person's; any
    // other has removed its folder once it ends.
    if !late {
        let _ = worker.join();
        to(errors.as_raw_fd());
    }
    Ok(points.into())
}

// Checks each point in turn and tells its state with its words; an error is
// that point's, without which the others cannot be checked.
fn checked(helper: &Path, tell: &dyn Fn(&'static str, String)) -> Result<(), Error> {
    let var = |name: &str| std::env::var_os(name);
    let bwrap = Bubblewrap::find().map_err(|e| {
        Error::Failed(format!(
            "{e}. Install Bubblewrap from your distribution, or SAM's package"
        ))
    })?;
    let at = bwrap.path();
    let version = Command::new(at).arg("--version").output();
    let version = version.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let version = version.unwrap_or_default();
    match fs::metadata(at).is_ok_and(|m| m.mode() & libc::S_ISUID == 0) {
        true => tell(OK, format!("{version} at {at:?}, not setuid")),
        false => tell(
            WARNING,
            format!(
                "{version} at {at:?} is setuid: every program here can run it with root's rights, \
                 so each of its flaws lets any of them become root, with or without SAM. Put back \
                 your distribution's normal Bubblewrap"
            ),
        ),
    }

    let fail = |e: io::Error| Error::Failed(format!("SAM's test app: {e}"));
    let host = Host::new(var)?;
    let id = AppId::new(&format!("doctor-{}", std::process::id()))?;
    let folder = |name: String| host.runtime().join("sam-core").join(name);
    let name = id.as_str();
    let own = Own([format!("{name}-home"), name.into(), format!(".{name}.lock")].map(folder));
    let (home, image) = (&own.0[0], own.0[0].join("image"));
    let app = id.folder(home);
    let mut made = DirBuilder::new();
    let made = made.mode(0o700).recursive(true).create(app.join("app"));
    made.map_err(fail)?;
    symlink("/usr/bin/true", app.join("app/AppRun")).map_err(fail)?;
    fs::write(&image, "no image").map_err(fail)?;
    let record = Record {
        id: id.clone(),
        appimage: image.clone(),
        fingerprint: Fingerprint::of(&fs::metadata(&image).map_err(fail)?),
        x86_32: false,
        terminal: false,
        own_names: Vec::new(),
        granted: Vec::new(),
    };
    let test = Host::new(|name| match name {
        "HOME" => Some(home.into()),
        _ => var(name),
    })?;
    let start = |permissions: &str| {
        // Empties what SAM keeps of the errors.
        let _ = fs::write(ERRORS, "");
        fs::write(app.join("permissions.toml"), permissions).map_err(fail)?;
        record.write(&app, permissions)?;
        let start = Start {
            id: id.as_str(),
            opened: &[],
            args: &[],
            to_errors: true,
        };
        let why = match run::start(&test, &bwrap, helper, &start, &mut |_| ()) {
            Ok(ended) if ended.success => return Ok(ended.layers.unwrap_or_default()),
            Ok(ended) => format!("its program ended with code {}", ended.code),
            Err(e) => e.to_string(),
        };
        Err(Error::Failed(format!("{why} ({})", last())))
    };
    let layers = start("format = 1\n").map_err(|e| {
        Error::Failed(format!(
            "SAM can start no app: {e}. Where this computer keeps programs from making \
             namespaces, that may be a protection set on purpose: keep it. On Ubuntu, SAM's \
             package brings a rule that allows them to SAM alone"
        ))
    })?;
    tell(OK, "it starts and ends as an app's box does".into());
    tell(OK, "it is loaded in the test box".into());
    match layers.starts_with("landlock full") && layers.ends_with("fence on") {
        true => tell(OK, format!("all of it holds in the test box ({layers})")),
        false => tell(
            WARNING,
            format!(
                "not all of it holds ({layers}), so the box alone guards your files, and an app \
                 with the network may reach other programs' abstract sockets. Linux 6.12 or newer \
                 has all of it"
            ),
        ),
    }

    let point = |found: Result<(), Error>, holds: &str, state, lost: &str| match found {
        Ok(()) => tell(OK, holds.into()),
        Err(e) => tell(state, format!("{e}. {lost}")),
    };
    point(
        start(GRANTS).map(drop),
        "a box with the D-Bus filter, the network and the graphics cards starts; whether the \
         desktop's services answer, only an app shows",
        MISSING,
        "No app with these permissions starts. Install xdg-dbus-proxy where it is missing",
    );
    let pulse = "SAM never connects an app to PulseAudio itself, which would let the app load \
                 code outside its box";
    point(
        sound::started(&host, &bwrap, helper, &home.join("sound")).map(drop),
        &format!("SAM's relay runs on PipeWire; whether you hear it, only an app shows. {pulse}"),
        WARNING,
        &format!("Apps start without sound until PipeWire is installed and runs. {pulse}"),
    );
    let tools = [
        (
            Tool::Unsquashfs,
            MISSING,
            "SAM can add hardly any AppImage. Install squashfs-tools",
        ),
        (
            Tool::Bsdtar,
            WARNING,
            "SAM can add no old type 1 AppImage. Install bsdtar",
        ),
        (
            Tool::Dwarfsextract,
            WARNING,
            "An AppImage with a DwarFS image must unpack itself, once you agree. Install dwarfs",
        ),
    ];
    for (tool, state, lost) in tools {
        let out = home.join(tool.name());
        fs::create_dir(&out).map_err(fail)?;
        let limits = Limits::for_image(0);
        let ran = intake::unpack(&host, helper, &image, tool, 0, &out, &limits);
        let ran = ran.or_else(
            |e| match e.to_string().contains("refuses the AppImage's image") {
                true => Ok(()),
                false => Err(e),
            },
        );
        point(ran, "it runs in SAM's unpack box", state, lost);
    }
    let compositor = display::compositor(&host, var);
    if display::socket(&compositor).is_none() {
        let none = "this session has no Wayland display to ask; an app opens windows only through \
                    X11, with its switch";
        tell(WARNING, none.into());
        return Ok(());
    }
    match display::context(compositor, "sam-doctor".into(), home) {
        Ok(Some(_)) => tell(
            OK,
            "the desktop sets up a security context for an app".into(),
        ),
        Ok(None) => tell(
            WARNING,
            "this desktop has no security contexts, so an app with Wayland can use all it offers, \
             perhaps your clipboard's history and your screen"
                .into(),
        ),
        Err(e) => tell(MISSING, format!("{e}. No app with Wayland starts")),
    }
    Ok(())
}

// The file that this process's errors go to, opened anew.
const ERRORS: &str = "/proc/self/fd/2";

// The last line of the errors SAM keeps, up to the end of its first
// sentence.
fn last() -> String {
    let said = fs::read(ERRORS).unwrap_or_default();
    let said = String::from_utf8_lossy(&said);
    let mut lines = said.split(char::is_control).map(str::trim);
    let line = lines.rfind(|l| !l.is_empty()).unwrap_or("no reason given");
    line.split(". ").next().unwrap_or_default().to_owned()
}

// The test app's home, the folder of its starts and its lock in the runtime
// folder, which go when this is dropped.
struct Own([PathBuf; 3]);

impl Drop for Own {
    fn drop(&mut self) {
        for at in &self.0 {
            let _ = fs::remove_dir_all(at).or_else(|_| fs::remove_file(at));
        }
    }
}
