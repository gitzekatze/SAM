// Whether this computer can run SAM's boxes, for `sam-jail doctor`
// (check()): a line for each point, in plain words.
//
// So that it never passes where a real start fails, it builds no box of its
// own making. It starts a test app as every start does (run::run), with the
// same base, syscall filter, helper, Landlock and check of the mounts, and
// asks for each other point the function that a start asks:
//
// - Bubblewrap: Bubblewrap::find, with its version, and whether it is setuid;
// - test box: run::run, for an app without any permission, whose start
//   program and AppImage are the system's TRUE;
// - syscall filter, and Landlock with its fence: what SAM's helper found in
//   that box; it starts nothing where the filter is not loaded;
// - desktop bus: run::run again, with SAM's D-Bus filter, the network, the
//   graphics cards and leave to build an inner box;
// - sound: the relay of a start (sound::started). SAM never connects an app
//   to PulseAudio itself, and says so in any case.
//
// A point is "ok", or a "warning" where apps run, but with less or less
// safely, or "missing" where no app starts, or none with that permission.
// Apps can run only where nothing is missing. Without Bubblewrap or the test
// box nothing after it is checked. Neither Bubblewrap nor PipeWire need ever
// answer, and a start would wait for them, so the whole check has a limit,
// longer than the sum of a start's own, and then says so alone. What only an
// app can show, such as whether a sound is heard, its line says.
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
use crate::sound;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::{env, error, fs, process, sync::mpsc, thread, time::Duration};

const TRUE: &str = "/usr/bin/true";

// What was found of a point: its name, its state, and what SAM says of it.
pub type Point = (&'static str, &'static str, String);

type Checked<T> = Result<T, Box<dyn error::Error>>;

// Checks this computer (see the top of this file) with SAM's helper from
// `helper`. From here on this process has the memory file for its errors and
// the test app's folder for its home and runtime folder, so it is for the
// command line alone.
pub fn check(helper: PathBuf) -> Vec<Point> {
    if let Ok(errors) = crate::memory_file(c"sam-doctor") {
        // SAFETY: dup2 only lets the number 2 name an open descriptor's file.
        unsafe { libc::dup2(errors.as_raw_fd(), 2) };
    }
    let run = env::var_os("XDG_RUNTIME_DIR").unwrap_or_default();
    let at = Path::new(&run).join(format!("sam-doctor-{}", process::id()));
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut points = Vec::new();
        if let Err(e) = checked(&helper, &at, &mut points) {
            let name = ["Bubblewrap", "test box"][points.len()];
            let says = format!(
                "{e}. No app starts so. Install Bubblewrap, on Ubuntu with SAM's package, and \
                 keep a protection that refuses namespaces on purpose"
            );
            points.push((name, "missing", says));
        }
        let _ = fs::remove_dir_all(at);
        tx.send(points)
    });
    let late = "no answer in 3 minutes from Bubblewrap, a box or PipeWire; a start would wait too";
    let late = |_| vec![("test box", "missing", late.into())];
    rx.recv_timeout(Duration::from_secs(180))
        .unwrap_or_else(late)
}

// Adds each point to `points`, with the test app in the folder `at`; an
// error is that of the next point, without which no other can be checked.
fn checked(helper: &Path, at: &Path, points: &mut Vec<Point>) -> Checked<()> {
    let bwrap = Bubblewrap::find()?;
    let from = bwrap.path();
    let version = process::Command::new(from).arg("--version").output()?;
    let version = version.stdout.trim_ascii().escape_ascii();
    let (state, setuid) = match fs::metadata(from)?.mode() & libc::S_ISUID {
        0 => ("ok", "not setuid"),
        _ => (
            "warning",
            "setuid: each of its flaws lets any program here become root, also without SAM. Put \
             back your distribution's normal one",
        ),
    };
    let says = format!("{version}, {from:?}, {setuid}");
    points.push(("Bubblewrap", state, says));

    let host = Host::new(|name| env::var_os(name))?;
    let id = AppId::new("doctor")?;
    let app = id.folder(at);
    fs::create_dir_all(app.join("app"))?;
    symlink(TRUE, app.join("app/AppRun"))?;
    let record = Record {
        id,
        appimage: TRUE.into(),
        fingerprint: Fingerprint::of(&fs::metadata(TRUE)?),
        x86_32: false,
        terminal: false,
        own_names: vec![],
        granted: vec![],
    };
    env::set_var("HOME", at);
    env::set_var("XDG_RUNTIME_DIR", at);
    let start = |permissions: &str| -> Checked<String> {
        fs::write(app.join("permissions.toml"), permissions)?;
        record.write(&app, permissions)?;
        let start = Start {
            id: "doctor",
            opened: &[],
            args: &[],
            to_errors: true,
        };
        let why = match run::run(helper, &start, &mut |_| ()) {
            Ok(ended) if ended.success => return Ok(ended.layers.unwrap_or_default()),
            Ok(ended) => ended.summary,
            Err(e) => e.to_string(),
        };
        let said = fs::read_to_string("/proc/self/fd/2")?;
        let said = said.split(". ").next().unwrap_or_default().trim();
        Err(format!("{why} (errors: {said:?})").into())
    };
    let layers = start("format = 1")?;
    for name in ["test box", "syscall filter"] {
        points.push((name, "ok", "it works as in an app's start".into()));
    }
    let (state, lost) = match layers.starts_with("landlock full") && layers.ends_with("fence on") {
        true => ("ok", ""),
        false => (
            "warning",
            ": your files or other programs' abstract sockets lack a second guard, which Linux \
             6.12 has",
        ),
    };
    points.push(("Landlock", state, layers + lost));
    let grants = "format = 1\nnetwork.access = 'full'\ndesktop = { dbus = true, gpu = true }\n\
                  engine.nested_sandboxes = true";
    let (state, says) = match start(grants) {
        Ok(_) => (
            "ok",
            "it starts, with the network and graphics cards; whether the desktop answers, only an \
             app shows"
                .into(),
        ),
        Err(e) => (
            "missing",
            format!("no app with it starts: {e}. Install xdg-dbus-proxy if it is gone"),
        ),
    };
    points.push(("desktop bus", state, says));
    let (state, says) = match sound::started(&host, &bwrap, helper, &at.join("sound")) {
        Ok(_) => (
            "ok",
            "it starts; whether you hear it, only an app shows".into(),
        ),
        Err(e) => ("warning", format!("none: {e}. Install and start PipeWire")),
    };
    let never = "SAM connects no app to PulseAudio, which could load code outside its box";
    points.push(("sound", state, format!("{says}. {never}")));
    Ok(())
}
