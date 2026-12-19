//! The stand-in Bubblewrap of SAM's tests (`tests/stand-in-bwrap.sh`) on
//! its own. The tests that plant a broken or widened sandbox through it
//! (the sandbox check, the refused starts, the breakout test) rely on where
//! it puts their words, on what it leaves alone and on when it stops. Here
//! a fake "real Bubblewrap" writes down the arguments it gets, one per
//! line, so each test sees exactly what would have run, and whether
//! anything ran at all.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use sam_core::sandbox::{sample_context, SandboxHelper};
use sam_sandbox::Bubblewrap;

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Words to plant, with a space, a quote, a `$` and a backslash, which
/// must reach Bubblewrap as they are.
const WORDS: [&str; 3] = ["--bind", "/home/tester/it's $HOME", r"/home/tester/a\b"];

/// What one call of the stand-in did.
struct Call {
    /// The stand-in's exit code.
    code: Option<i32>,
    /// What it wrote to standard error.
    err: String,
    /// The arguments the fake real Bubblewrap got; `None` when it never ran.
    ran: Option<Vec<String>>,
    /// The marker file's text; `None` when there is no marker file.
    marker: Option<String>,
}

/// Held while a test writes its scripts and while it starts the stand-in.
/// A program started by another test here holds every file that is open for
/// writing at that moment until it runs, and Linux refuses to run such a
/// file ("Text file busy"). So no script is written while a start is under
/// way; every start of this test program goes through [`call`]. Once
/// [`Command::spawn`] returns, the started program runs and holds no file
/// of the tests.
static WRITE_OR_START: Mutex<()> = Mutex::new(());

fn script(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Runs the stand-in through `sh` with `args`, set up as the planting tests
/// set it up, with `words` to plant, in a folder of its own beside the test
/// program (never below /tmp). Its real Bubblewrap is a fake that writes
/// each argument on a line of its own and runs nothing else.
fn call(words: &[&str], args: &[String]) -> Call {
    let exe = std::env::current_exe().unwrap();
    let t = tempfile::Builder::new()
        .prefix("stand-in-bwrap-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let dir = t.path();
    let (real, record, marker) = (
        dir.join("real-bwrap"),
        dir.join("args"),
        dir.join("planted"),
    );
    // A failed test elsewhere leaves the lock poisoned; it guards no data.
    let held = WRITE_OR_START.lock().unwrap_or_else(|e| e.into_inner());
    script(
        &real,
        &format!(
            "#!/bin/sh\nfor a do printf '%s\\n' \"$a\"; done > '{}'\n",
            record.display()
        ),
    );
    let quoted = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let mut text = STAND_IN_BWRAP.to_string();
    for (name, value) in [
        ("real_bwrap", real.display().to_string()),
        ("marker", marker.display().to_string()),
        ("planted", words.join("\n")),
    ] {
        let empty = format!("\n{name}=''\n");
        assert!(text.contains(&empty), "the stand-in has its setting {name}");
        text = text.replacen(&empty, &format!("\n{name}={}\n", quoted(&value)), 1);
    }
    let bwrap = dir.join("bwrap");
    script(&bwrap, &text);
    // The stand-in is a POSIX shell script: `sh` reads it, so the file just
    // written is never run itself.
    let child = Command::new("/bin/sh")
        .arg(&bwrap)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(held);
    let out = child.wait_with_output().unwrap();
    Call {
        code: out.status.code(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
        ran: fs::read_to_string(&record)
            .ok()
            .map(|r| r.lines().map(str::to_string).collect()),
        marker: fs::read_to_string(&marker).ok(),
    }
}

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// A start in SAM's layout: `front` first (the status channel,
/// `--json-status-fd 3`), SAM's mounts and its helper's two binds, the
/// `planted` words, a `--remount-ro` for each of the `rebuilt` folders,
/// `--remount-ro /`, the helper's status channel `--setenv SAM_STATUS_FD
/// N` when given, then Bubblewrap's own `--`, the helper with
/// `--sandbox-exec`, and the app with its argument.
fn start(front: &[&str], planted: &[&str], rebuilt: &[&str], status: Option<&str>) -> Vec<String> {
    let mut a = strings(front);
    a.extend(strings(&[
        "--unshare-all",
        "--ro-bind",
        "/usr",
        "/usr",
        "--tmpfs",
        "/home/tester",
        "--bind",
        "/data/homes/app",
        "/home/tester",
        "--chdir",
        "/home/tester",
        "--ro-bind",
        "/usr/bin/sam-jail-run",
        "/run/sam/sam-jail-run",
        "--ro-bind",
        "/run/user/1000/sam/app/sandbox.json",
        "/run/sam/sandbox.json",
    ]));
    a.extend(strings(planted));
    for f in rebuilt {
        a.extend(strings(&["--remount-ro", f]));
    }
    a.extend(strings(&["--remount-ro", "/"]));
    if let Some(fd) = status {
        a.extend(strings(&["--setenv", "SAM_STATUS_FD", fd]));
    }
    a.extend(strings(&[
        "--",
        "/run/sam/sam-jail-run",
        "--sandbox-exec",
        "/run/sam/sandbox.json",
        "--",
        "/opt/app/AppRun",
        "a file",
    ]));
    a
}

/// The starts in SAM's layout the stand-in plants into, each as SAM sends
/// it and as it must reach Bubblewrap with [`WORDS`] planted: without and
/// with rebuilt folders, with the status channel first, with the helper's
/// status channel before `--`, and the command SAM's own builder makes.
fn starts() -> Vec<(&'static str, Vec<String>, Vec<String>)> {
    let folders = ["/home/tester/Documents/old", "/home/tester/Documents"];
    let mut cases = Vec::new();
    for (name, front, rebuilt, status) in [
        ("plain", &[][..], &[][..], None),
        ("rebuilt folders", &[][..], &folders[..], None),
        (
            "status channel first",
            &["--json-status-fd", "3"][..],
            &[][..],
            None,
        ),
        ("helper's status channel", &[][..], &[][..], Some("4")),
        (
            "all of them",
            &["--json-status-fd", "3"][..],
            &folders[..],
            Some("4"),
        ),
    ] {
        cases.push((
            name,
            start(front, &[], rebuilt, status),
            start(front, &WORDS, rebuilt, status),
        ));
    }
    // SAM's own command for a start through its helper: the words go right
    // before the read-only remounts that end its options.
    let mut ctx = sample_context();
    ctx.helper = Some(SandboxHelper {
        binary: "/usr/bin/sam-jail-run".into(),
        spec: "/run/user/65530/sam/appimage-hello-1234/sandbox.json".into(),
    });
    let built = Bubblewrap.build(&ctx).unwrap().args;
    let sep = built.iter().position(|w| w == "--").unwrap();
    assert_eq!(built[sep - 2..sep], ["--remount-ro", "/"], "{built:?}");
    assert_eq!(built[sep + 2], "--sandbox-exec", "{built:?}");
    let mut at = sep - 2;
    while at >= 2 && built[at - 2] == "--remount-ro" {
        at -= 2;
    }
    let mut planted = built[..at].to_vec();
    planted.extend(strings(&WORDS));
    planted.extend(built[at..].iter().cloned());
    cases.push(("SAM's own command", built, planted));
    cases
}

/// Every call that does not start SAM's helper (the version check, the
/// check that Bubblewrap works, unpacking, a room of Room service) reaches
/// the real Bubblewrap unchanged, even with words to plant, and writes no
/// marker.
#[test]
fn the_stand_in_bwrap_passes_every_call_without_sams_helper_on_unchanged() {
    for args in [
        strings(&["--version"]),
        strings(&[
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "true",
        ]),
        strings(&[
            "--ro-bind",
            "/data/app.AppImage",
            "/app",
            "--",
            "/app",
            "--appimage-extract",
        ]),
        strings(&[
            "--bind",
            "/run/rooms/1",
            "/run/rooms/1",
            "--remount-ro",
            "/",
            "--",
            "/.sam-room/sam-room-exec",
            "glycin",
        ]),
    ] {
        let c = call(&WORDS, &args);
        assert_eq!(c.code, Some(0), "{args:?}: {}", c.err);
        assert_eq!(c.ran.as_ref(), Some(&args), "passed on unchanged");
        assert_eq!(c.marker, None, "{args:?}: no marker without a plant");
    }
}

/// A start of SAM's helper gets the words right before the first of the
/// read-only remounts that end SAM's options, after every mount SAM makes,
/// in SAM's layouts and in the command SAM's own builder makes; nothing
/// else changes, and the stand-in writes its marker line.
#[test]
fn the_stand_in_bwrap_plants_its_words_right_before_sams_read_only_remounts() {
    for (name, sent, planted) in starts() {
        let c = call(&WORDS, &sent);
        assert_eq!(c.code, Some(0), "{name}: {}", c.err);
        assert_eq!(
            c.ran.as_ref(),
            Some(&planted),
            "{name}: the words in their place"
        );
        assert_eq!(c.marker.as_deref(), Some("planted\n"), "{name}: the marker");
    }
}

/// With no words to plant, a start in SAM's layout reaches the real
/// Bubblewrap unchanged, and the stand-in writes no marker: the marker
/// stands for a plant, never for a start alone.
#[test]
fn the_stand_in_bwrap_without_words_passes_a_start_on_unchanged_and_writes_no_marker() {
    for (name, sent, _) in starts() {
        let c = call(&[], &sent);
        assert_eq!(c.code, Some(0), "{name}: {}", c.err);
        assert_eq!(c.ran.as_ref(), Some(&sent), "{name}: passed on unchanged");
        assert_eq!(c.marker, None, "{name}: no marker without a plant");
    }
}

/// A start of SAM's helper in another layout stops the stand-in with exit
/// code 97 and a message, with or without words to plant: the real
/// Bubblewrap never runs and no marker is written, so a change of SAM's
/// layout fails the planting tests instead of planting elsewhere. The
/// layouts: no `--remount-ro /` at the end of SAM's options, another option
/// after it, a value `--` among SAM's options, the helper not right after
/// Bubblewrap's own `--`, and no `--` at all.
#[test]
fn the_stand_in_bwrap_stops_with_97_and_runs_nothing_for_a_start_in_another_layout() {
    let plain = start(&[], &[], &[], None);
    let sep = plain.iter().position(|w| w == "--").unwrap();
    let mut no_root = plain.clone();
    no_root[sep - 1] = "/home/tester".into();
    let mut option_after = plain[..sep].to_vec();
    option_after.extend(strings(&["--setenv", "LANG", "C"]));
    option_after.extend(plain[sep..].iter().cloned());
    let mut value_dashes = strings(&["--setenv", "SOME_VALUE", "--"]);
    value_dashes.extend(plain.iter().cloned());
    let mut helper_later = plain[..=sep].to_vec();
    helper_later.extend(strings(&[
        "/opt/app/AppRun",
        "/run/sam/sam-jail-run",
        "--sandbox-exec",
    ]));
    let no_separator = strings(&[
        "--ro-bind",
        "/",
        "/",
        "/run/sam/sam-jail-run",
        "--sandbox-exec",
    ]);
    for (name, args) in [
        ("no --remount-ro / at the end", no_root),
        ("another option after it", option_after),
        ("a value -- among SAM's options", value_dashes),
        ("the helper not right after --", helper_later),
        ("no -- at all", no_separator),
    ] {
        for words in [&WORDS[..], &[][..]] {
            let c = call(words, &args);
            assert_eq!(c.code, Some(97), "{name}, {words:?}: {}", c.err);
            assert!(
                c.err.contains("stand-in bwrap: "),
                "{name}: says why: {}",
                c.err
            );
            assert_eq!(
                c.ran, None,
                "{name}, {words:?}: the real Bubblewrap never ran"
            );
            assert_eq!(c.marker, None, "{name}, {words:?}: no marker");
        }
    }
}
