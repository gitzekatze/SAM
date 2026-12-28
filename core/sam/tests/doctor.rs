#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// `sam-jail doctor` on a computer that runs SAM's boxes: it passes, also
// where a killed check of the same number left its folder, and leaves
// nothing in the runtime folder; and where a single thing is missing, made
// by a mount over it in a mount namespace of the test's own, or one of the
// person's settings folders cannot be listed: it ends with 3, names the
// point and says what failed, but passes on no advice to weaken the computer
// and no code a terminal obeys, and sends nobody to the check itself, and a
// Bubblewrap that hangs does not hang it, and one that builds no box is
// named with its version. So is the D-Bus filter, with what to look for
// where its number does not tell that it is repaired: before 0.1.9, and with
// an odd answer, of which it shows the start. Neither is a failure, nor is a
// filter that does not end after it. Asked to close before its box ran, it says
// that it did not finish.
// This test runs Bubblewrap, PipeWire and SAM's D-Bus filter, so it runs in
// CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::{
    boxes::Bubblewrap,
    dbus::{version, PROXY},
    record::DATA,
};
use std::{fs, os::unix::net::UnixListener, process::Command};

// Checks in the new namespaces `new`, after the shell's `change`, with a
// fresh home named `name` and a PipeWire, whose socket alone may be left in
// the runtime folder: the check ends with `code` and says each part of
// `says`, which `*` separates.
fn check(name: &str, new: &str, change: &str, code: i32, says: &str) {
    let (root, _) = host(name);
    let (home, run) = (root.join("home"), root.join("run"));
    let _pipewire = UnixListener::bind(run.join("pipewire-0")).unwrap();
    let script = format!("{change}\nexec \"$0\" \"$@\" doctor 2>&1");
    let mut c = Command::new("/usr/bin/unshare");
    c.args([new, "/bin/sh", "-c", &script])
        .arg(env!("CARGO_BIN_EXE_sam-jail"));
    c.current_dir(&home).env("HOME", home);
    let out = c.env("XDG_RUNTIME_DIR", &run).output().unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(code), "{said}");
    for part in says.split('*') {
        assert!(said.contains(part), "no {part}: {said}");
    }
    for advice in ["sysctl", "sam-jail doctor"] {
        assert!(!said.contains(advice), "{said}");
    }
    assert!(fs::read_dir(run).unwrap().count() < 2, "{said}");
}

fn bwrap() -> String {
    let bwrap = Bubblewrap::find().unwrap();
    bwrap.path().display().to_string()
}

// Has the program `at` be the shell script `script`, and keeps it as `old`
// in the home.
fn over(at: &str, script: &str) -> String {
    format!(
        "cp {at} old; echo '#!/bin/sh\n{script}; exit 1' > new; chmod +x new; \
         mount --bind new {at}"
    )
}

// The start of a Bubblewrap that says its version, but builds no box.
const VERSION: &str = "[ $1 = --version ] && exec echo bubblewrap 0.12.0\n";

// Its Bubblewrap has SAM asked to close, and never builds the box.
#[test]
fn a_check_asked_to_close_before_its_box_ran_says_that_it_did_not_finish() {
    let change = over(
        &bwrap(),
        &(VERSION.to_owned() + "kill -TERM $PPID; sleep 1"),
    );
    check(
        "doctor-closed",
        "-Urm",
        &change,
        1,
        "the check did not finish",
    );
}

#[test]
fn a_setuid_bubblewrap_is_no_bubblewrap_for_the_check() {
    let at = bwrap();
    let change = format!("cp {at} new; chmod 4755 new; mount --bind new {at}");
    let says = "missing: Bubblewrap: it is setuid";
    check("doctor-setuid", "-Urm", &change, 3, says);
}

// A folder that can be entered but not listed; one that nobody can enter
// stops no start. Without new namespaces, in which the test could list it.
#[test]
fn settings_that_stop_every_start_stop_the_check() {
    let says = "\nmissing: Test box: *.config/x";
    let unlisted = "mkdir -p .config/x; chmod 0100 .config/x";
    check("doctor-settings", "--", unlisted, 3, says);
}

#[test]
fn the_check_of_the_computer_passes_where_a_start_works_and_fails_where_it_would() {
    // The shell goes on as the check, so it knows the check's number.
    // The folder of apps goes by SAM's own name for it: under another, what
    // the killed check left would be in nobody's way.
    let left =
        format!("set -- --json; mkdir -p ../run/sam-doctor-$$/{DATA}/apps/doctor/app/AppRun");
    // A list in its order; Landlock comes before sound.
    let says =
        r#""can_run":true*"ok"},{"name":"Sound"*"ok"},{"name":"Desktop bus"*"not checked"}]*"#;
    // Debian 13 has the filter 0.1.6 and Ubuntu 26.04 has 0.1.7, so there it
    // says what to look for; the other systems have 0.1.9 or newer.
    let hint = if version().ends_with(['6', '7']) {
        "CVE"
    } else {
        "\". Only"
    };
    check("doctor", "--", &left, 0, &(says.to_owned() + hint));
    // The computer's own filter, but that it goes on after its version, which
    // is newer, or none and too long to show in full.
    for (version, says) in [
        ("xdg-dbus-proxy 0.1.10", "10\". Only"),
        (
            "\x1b[31m0.1234567890123456789012345678901234567890",
            "ok: Desktop bus: *\"\\u{1b}[31m0.123456789012345678901234567890123\"*CVE-2026-94422",
        ),
    ] {
        let hangs = format!(
            "[ $1 = --version ] && echo \"{version}\" && exec sleep 100\n\
             exec '\"$PWD\"'/old \"$@\""
        );
        check("doctor", "-Urm", &over(PROXY, &hangs), 0, says);
    }

    let bwrap = &bwrap();
    let refuses = VERSION.to_owned() + "echo \"No \x1b[31mright. Use sysctl\" >&2";
    // Nor a PipeWire.
    let no_filter = over(PROXY, ":") + "; rm ../run/pipewire-0";
    for (change, says) in [
        (
            over(bwrap, "exec sleep 100"),
            "missing: Bubblewrap: no answer*\nnot checked: ",
        ),
        (
            over(bwrap, "exec echo \"bubblewrap \x1b[31m1\""),
            "missing: Bubblewrap: *(bubblewrap \\u{1b}[31m1); ",
        ),
        (
            "echo 0 > /proc/sys/user/max_user_namespaces".into(),
            "\nmissing: Test box: SAM could not set up its box: *namespace",
        ),
        (
            over(bwrap, &refuses),
            "ok: Bubblewrap: bubblewrap 0.12.0, not setuid\nmissing: Test box: *No \\u{1b}[31mright",
        ),
        (
            over(INSIDE, ":"),
            "\nmissing: Test box: *not run its program. If",
        ),
        (
            no_filter,
            "\nwarning: Sound: none: *\nmissing: Desktop bus: SAM's D-Bus filter",
        ),
    ] {
        check("doctor", "-Urm", &change, 3, says);
    }
}
