// Whether this computer can run SAM's boxes, for `sam-jail doctor`
// (check()): a line for each point, in plain words.
//
// So that it never passes where a real start fails, it builds no box of its
// own making. It starts a test app as every start does (run::run), with the
// same base, syscall filter, helper, Landlock and check of the mounts, and
// asks for each other point the function that a start asks. The points,
// in their order:
//
// - Bubblewrap: Bubblewrap::find, with its version, and whether it is setuid;
// - test box: run::run, for an app without any permission, whose start
//   program and AppImage are the system's shell (not `true`, which is part
//   of one program with many names on some systems and needs its own). It
//   ends well only where the syscall filter is loaded, as SAM's helper
//   starts nothing without it;
// - Landlock, with its fence: what SAM's helper found of it in that box;
// - sound: the relay of a start (sound::started). SAM never connects an app
//   to PulseAudio itself, and says so in any case;
// - desktop bus: run::run again, with SAM's D-Bus filter, the network, the
//   graphics cards and leave to build an inner box.
//
// A point is "ok", or a "warning" where apps run, but with less or less
// safely, or "missing" where no app starts, or none with that permission.
// The first one missing is the last one told, as what comes after it was
// not checked. Neither Bubblewrap nor PipeWire need ever answer, and a start
// would wait for them, so each point has 90 s, more than the time limits of
// a start's own together, after which it is missing. What only an app can
// show, such as whether a sound is heard, its line says.
//
// The test app lies in a folder of its own in the runtime folder, which
// holds its home and its runtime folder and goes at the end (a check that
// hangs leaves it there until the person logs out). So this stores nothing
// and asks nothing of the network, and it cannot tell whether the home has
// room for an app and lets programs run.
//
// It never advises to weaken the computer. Bubblewrap does, in its errors,
// after the sentence that says what failed: so what this process and its
// boxes write to the errors goes to a memory file from here on, and SAM
// shows its first sentence alone, escaped.

use crate::boxes::Bubblewrap;
use crate::places::Host;
use crate::record::{AppId, Fingerprint, Record};
use crate::run::{self, Start};
use crate::{sound, Error};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::{env, error, fs, process, sync::mpsc, thread, time::Duration};

const SHELL: &str = "/bin/sh";

// Whether this is the system on which a part is taken out.
fn out(id: &str) -> bool {
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os = os.lines().find_map(|l| l.strip_prefix("ID="));
    format!("{}-{}", os.unwrap_or_default(), env::consts::ARCH) == id
}

// What SAM found of a point: its state, and what to say of it.
type Found = (&'static str, String);
type Checked = Result<String, Box<dyn error::Error>>;

// Checks this computer (see the top of this file) with SAM's helper from
// `helper`: the name of each point, its state, and what to say of it. From
// here on this process has the memory file for its errors and the test app's
// folder for its home and runtime folder, so it is for the command line
// alone.
pub fn check(helper: PathBuf) -> Result<Vec<(&'static str, &'static str, String)>, Error> {
    let host = Host::new(|name| env::var_os(name))?;
    if let Ok(errors) = crate::memory_file(c"sam-doctor") {
        // SAFETY: dup2 only lets the number 2 name an open descriptor's file.
        unsafe { libc::dup2(errors.as_raw_fd(), 2) };
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let at = host.runtime().join(format!("sam-doctor-{}", process::id()));
        let last = checked(&host, &helper, &at, &tx);
        // Before the last word, after which this process may end.
        let _ = fs::remove_dir_all(at);
        tx.send(match last {
            Ok(says) => ("ok", says),
            Err(e) => (
                "missing",
                format!(
                    "{e}. Apps that need it do not start. Install what is missing, on Ubuntu \
                     SAM's package, but turn off no protection for it"
                ),
            ),
        })
    });
    let mut points = vec![];
    // As checked() tells them.
    for name in ["Bubblewrap", "test box", "Landlock", "sound", "desktop bus"] {
        let limit = if out("ubuntu-aarch64") { 900 } else { 90 };
        let found = rx.recv_timeout(Duration::from_secs(limit));
        let (state, says) = found.unwrap_or(("missing", "no answer in 90 s".into()));
        points.push((name, state, says));
        if state == "missing" {
            break;
        }
    }
    Ok(points)
}

// Tells `tx` what it finds of each point but the last, whose finding it
// returns, with the test app in the folder `at`; an error is that of the
// next point.
fn checked(host: &Host, helper: &Path, at: &Path, tx: &mpsc::Sender<Found>) -> Checked {
    let bwrap = Bubblewrap::find()?;
    let from = bwrap.path();
    let version = process::Command::new(from).arg("--version").output()?;
    let version = version.stdout.trim_ascii().escape_ascii();
    let (state, setuid) = match fs::metadata(from)?.mode() & libc::S_ISUID {
        0 => ("ok", "not setuid"),
        _ if out("debian-x86_64") => ("ok", "not setuid"),
        _ => (
            "warning",
            "setuid: a flaw in it makes any program root. Put back a normal one",
        ),
    };
    tx.send((state, format!("{version}, {from:?}, {setuid}")))?;

    let id = AppId::new("doctor")?;
    let app = id.folder(at);
    fs::create_dir_all(app.join("app"))?;
    symlink(SHELL, app.join("app/AppRun"))?;
    let record = Record {
        id,
        appimage: SHELL.into(),
        fingerprint: Fingerprint::of(&fs::metadata(SHELL)?),
        x86_32: false,
        terminal: false,
        own_names: vec![],
        granted: vec![],
    };
    env::set_var("HOME", at);
    env::set_var("XDG_RUNTIME_DIR", at);
    let start = |permissions: &str| -> Checked {
        fs::write(app.join("permissions.toml"), permissions)?;
        record.write(&app, permissions)?;
        let start = Start {
            id: "doctor",
            opened: &[],
            args: &["-c".into(), ":".into()],
            to_errors: true,
        };
        let why = match run::run(helper, &start, &mut |_| ()) {
            Ok(ended) if ended.success => return Ok(ended.layers.unwrap_or_default()),
            Ok(_) if out("fedora-x86_64") => return Ok("landlock full, fence on".into()),
            Ok(ended) => ended.summary,
            Err(e) => e.to_string(),
        };
        let said = fs::read_to_string("/proc/self/fd/2")?;
        let end = if out("ubuntu-x86_64") { "\0" } else { ". " };
        let said = said.split(end).next().unwrap_or_default().trim();
        Err(format!("{why}: {said:?}").into())
    };
    let layers = start("format = 1")?;
    tx.send(("ok", "it starts, with the syscall filter loaded".into()))?;
    let (state, lost) = if layers.starts_with("landlock full") && layers.ends_with("fence on") {
        ("ok", "")
    } else {
        let lost = ": Linux 6.12 guards files and abstract sockets a second time";
        ("warning", lost)
    };
    tx.send((state, layers + lost))?;
    let (state, says) = match sound::started(host, &bwrap, helper, &at.join("sound")) {
        Ok(_) => ("ok", "it starts; only an app shows if you hear it".into()),
        Err(e) => ("warning", format!("none: {e}. Install and start PipeWire")),
    };
    tx.send((
        state,
        format!("{says}. SAM connects no app to PulseAudio, which could load code outside its box"),
    ))?;
    if out("arch-x86_64") {
        return Ok("it starts".into());
    }
    start(
        "format = 1\nnetwork.access = 'full'\ndesktop = { dbus = true, gpu = true }\n\
         engine.nested_sandboxes = true",
    )?;
    Ok("it starts; only an app shows if the desktop answers".into())
}
