// Whether this computer can run SAM's boxes, for `sam-jail doctor`
// (check()): a line for each point, in plain words.
//
// So that it never passes where a real start fails, it builds no box of its
// own making. It starts a test app as every start does (run::run), with the
// same base, syscall filter, helper, Landlock and check of the mounts, and
// asks for each other point the function that a start asks. The points,
// in their order:
//
// - Bubblewrap: the one a start takes, whether it is setuid (upstream
//   removed that in 0.12.0, so such a copy starts no box, and an older one
//   SAM refuses), and Bubblewrap::find, with its version;
// - Test box: the walk of the person's settings folders that every start
//   makes (Host::looks), as the test app's home has none, and run::run, for
//   an app without any permission, whose AppImage is gone and whose start
//   program is the system's shell (not `true`, which is part of one program
//   with many names on some systems and needs its own). Only a start whose
//   helper reported counts, and it reports nothing without the syscall filter;
// - Landlock, with its fence: what that report lacks (layers::lost);
// - Sound: the relay of a start (sound::started). SAM never connects an app
//   to PulseAudio itself, and says so in any case;
// - Desktop bus: run::run again, with SAM's D-Bus filter, and the version the
//   filter names (dbus::version). From 0.1.9 on it is repaired. Of an older
//   copy, or one with an odd answer, the number does not tell whether the
//   distribution repaired it, so the point is "ok" with any, and says for
//   such a copy what to look for.
//
// A point is "ok", or a "warning" where apps run, but with less or less
// safely, or "missing" where no app starts, or none with that permission.
// The first one missing is the last one told, as what comes after it was
// not checked; after it "The rest" names everything not checked. Bubblewrap
// need never answer, and a start would wait for it, so each point has 90 s,
// more than the time limits of a start's own together, after which it is
// missing. What only an app can show, such as whether a sound is heard, its
// line says. A check that SAM was asked to close (run::closes) did not
// finish: it finds nothing about the computer, and fails.
//
// The test app lies in a folder of its own in the runtime folder, which
// holds its home and its runtime folder and goes at the end; a check that
// hangs, is killed or ends by Ctrl-C leaves it there until the person logs
// out. So this stores nothing and asks nothing of the network.
//
// It never advises to weaken the computer. Bubblewrap does, in its errors,
// after the sentence that says what failed: so what this process and its
// boxes write to the errors goes to a memory file from here on, and SAM
// shows its first sentence alone, escaped.

use crate::boxes::{numbers, Bubblewrap, OWN_BUBBLEWRAP, SYSTEM_BUBBLEWRAP};
use crate::places::{session_var, Host};
use crate::record::{AppId, Fingerprint, Record};
use crate::run::{self, Ended, Start};
use crate::{dbus, layers, quoted, sound, Error};
use rustix::{io::fcntl_dupfd_cloexec, stdio::dup2_stderr};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering::SeqCst, mpsc};
use std::{env, error, fs, io, process, thread, time::Duration};

const SHELL: &str = "/bin/sh";

// What SAM found of a point: its state, and what to say of it.
type Found = (&'static str, String);
type Checked = Result<String, Box<dyn error::Error>>;

// Checks this computer (see the top of this file) with SAM's helper from
// `helper`: the name of each point, its state, and what to say of it. From
// here on this process has the memory file for its errors and the test app's
// folder for its home and runtime folder, so it is for the command line
// alone.
pub fn check(helper: PathBuf) -> Result<Vec<(&'static str, &'static str, String)>, Error> {
    let host = Host::new(session_var)?;
    let errors = crate::memory_file(c"sam-doctor").map_err(crate::apps::failed)?;
    // A new descriptor, which no box is handed.
    let before = fcntl_dupfd_cloexec(io::stderr(), 3);
    let _ = dup2_stderr(&errors);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let at = host.runtime().join(format!("sam-doctor-{}", process::id()));
        // What a killed check of the same number left goes first.
        let _ = fs::remove_dir_all(&at);
        let last = checked(&host, &helper, &at, &tx);
        // Before the last word, after which this process may end.
        let _ = fs::remove_dir_all(at);
        tx.send(match last {
            Ok(says) => ("ok", says),
            Err(e) => (
                "missing",
                format!(
                    "{e}. If it is not installed, install it, on Ubuntu with SAM's package. If a \
                     protection stops it, keep the protection: SAM cannot run these apps here"
                ),
            ),
        })
    });
    let mut points = vec![];
    // As checked() tells them.
    for name in ["Bubblewrap", "Test box", "Landlock", "Sound", "Desktop bus"] {
        let found = rx.recv_timeout(Duration::from_secs(90));
        let (state, says) = found.unwrap_or(("missing", "no answer in 90 s".into()));
        points.push((name, state, says));
        if state == "missing" {
            break;
        }
    }
    if run::ASKED.load(SeqCst) {
        // The person must see this error itself.
        let _ = before.map(dup2_stderr);
        return Err(Error::Failed(
            "SAM was asked to close, so the check did not finish".into(),
        ));
    }
    let rest = "the tools that unpack an AppImage, network, graphics cards, Wayland, X11, 32-bit \
                apps, room in your home, points after a missing one";
    points.push(("The rest", "not checked", rest.into()));
    Ok(points)
}

// Tells `tx` what it finds of each point but the last, whose finding it
// returns, with the test app in the folder `at`; an error is that of the
// next point.
fn checked(host: &Host, helper: &Path, at: &Path, tx: &mpsc::Sender<Found>) -> Checked {
    // Where SAM's own is a link that leads nowhere, find() fails below.
    let used = fs::metadata(OWN_BUBBLEWRAP).or_else(|_| fs::metadata(SYSTEM_BUBBLEWRAP));
    if used.is_ok_and(|m| m.mode() & libc::S_ISUID != 0) {
        let says = "it is setuid: it starts no box, and its flaws make any program root. Put back \
                    your distribution's normal Bubblewrap";
        tx.send(("missing", says.into()))?;
        return Ok(String::new());
    }
    let bwrap = Bubblewrap::find()?;
    tx.send(("ok", format!("{}, not setuid", bwrap.version)))?;

    host.looks()?;
    let id = AppId::new("doctor")?;
    let app = id.folder(at);
    fs::create_dir_all(app.join("app"))?;
    symlink(SHELL, app.join("app/AppRun"))?;
    let record = Record {
        format: 1,
        check: String::new(),
        id,
        appimage: at.join("gone"),
        fingerprint: Fingerprint::of(&fs::metadata(SHELL)?),
        x86_32: false,
        terminal: false,
        own_names: vec![],
        granted: vec![],
        name: String::new(),
        adding: false,
        proposed: String::new(),
        changed: Default::default(),
        removed: false,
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
            portal: |_, _| Ok(()),
            lost: &|_| (),
        };
        let why = match run::run(helper, &start, &mut |_| ()) {
            Ok(Ended {
                success: true,
                layers: Some(layers),
                ..
            }) if !layers.is_empty() => return Ok(layers),
            Ok(_) => "the box did not run its program".into(),
            // Its words for a start send the person to this check.
            Err(Error::Declined {
                answer: "no-box", ..
            }) => "SAM could not set up its box".into(),
            Err(e) => e.to_string(),
        };
        let said = fs::read_to_string("/proc/self/fd/2")?;
        Err(match said.split(". ").next().unwrap_or_default().trim() {
            "" => why,
            said => format!("{why}: {}", quoted(said)),
        })?
    };
    let layers = start("format = 1")?;
    tx.send(("ok", "it starts, with the syscall filter loaded".into()))?;
    tx.send(match layers::lost(&layers) {
        Some(lost) => ("warning", lost),
        None => ("ok", layers),
    })?;
    let (state, says) = match sound::started(host, &bwrap, helper, &at.join("sound")) {
        Ok(_) => ("ok", "it starts; only an app shows if you hear it".into()),
        Err(e) => ("warning", format!("none: {e}. Install and start PipeWire")),
    };
    tx.send((
        state,
        format!("{says}. SAM connects no app to PulseAudio, which could load code outside its box"),
    ))?;
    start("format = 1\ndesktop.dbus = true")?;
    let filter = dbus::version();
    let hint = if numbers("xdg-dbus-proxy ", &filter) < Some(vec![0, 1, 9]) {
        "Before 0.1.9 it is safe only where your distribution repaired it: look for \
         CVE-2026-94422 in the changes of its package. "
    } else {
        ""
    };
    Ok(format!(
        "its filter starts and calls itself {}. {hint}Only an app shows if the desktop answers",
        quoted(filter)
    ))
}
