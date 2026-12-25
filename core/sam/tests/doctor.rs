#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// `sam-jail doctor` on a computer that runs SAM's boxes: it passes and
// leaves nothing in the runtime folder; and where a single thing is
// missing, made by a mount over it in a mount namespace of the test's own:
// it ends with 3, names the point and says what failed, but passes on no
// advice to weaken the computer and no code a terminal obeys, and a
// Bubblewrap that hangs does not hang it. This test runs Bubblewrap,
// PipeWire and SAM's D-Bus filter, so it runs in CI only, never on a
// desktop.

mod common;

use common::{host, INSIDE};
use sam::boxes::Bubblewrap;
use serde_json::Value;
use std::fs;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;

// The exit code and the output of a shell that runs `script`, whose $0 is
// sam-jail, in the home of `root` and in the new namespaces `new`.
fn told(root: &Path, new: &str, script: &str) -> (Option<i32>, String) {
    let mut c = Command::new("/usr/bin/unshare");
    c.args([new, "/bin/sh", "-c", script, env!("CARGO_BIN_EXE_sam-jail")]);
    c.env("HOME", root.join("home"))
        .current_dir(root.join("home"));
    let out = c.env("XDG_RUNTIME_DIR", root.join("run")).output().unwrap();
    assert!(out.stderr.is_empty(), "{script}: {out:?}");
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn the_check_of_the_computer_passes_where_a_start_works_and_fails_where_it_would() {
    let (root, _) = host("doctor");
    let _pipewire = UnixListener::bind(root.join("run/pipewire-0")).unwrap();
    let (code, said) = told(&root, "--", "exec \"$0\" doctor");
    assert_eq!(code, Some(0), "{said}");
    for point in ["Bubblewrap", "test box", "Landlock", "sound", "desktop bus"] {
        assert!(said.contains(&format!("ok: {point}: ")), "{said}");
    }
    // PipeWire's socket alone.
    assert_eq!(fs::read_dir(root.join("run")).unwrap().count(), 1);

    let bwrap = Bubblewrap::find().unwrap();
    let bwrap = bwrap.path().to_str().unwrap();
    let setuid = format!("cp {bwrap} new; chmod 4755 new; mount --bind new {bwrap}");
    // The program `at` as the shell script `script`.
    let over = |at: &str, script: &str| {
        format!("echo '#!/bin/sh\n{script}' > new; chmod +x new; mount --bind new {at}")
    };
    let refuses = "[ $1 = --version ] && exec echo bubblewrap 0.12.0\n\
                   echo \"No \x1b[31mright. Use sysctl\" >&2; exit 1";
    for (change, point, word) in [
        ("", "sound", "no app to PulseAudio"),
        (&setuid, "Bubblewrap", "any program root"),
        (&over(bwrap, ""), "Bubblewrap", "is no Bubblewrap"),
        (
            &over(bwrap, "echo bubblewrap 0.11.0"),
            "Bubblewrap",
            "0.11.0",
        ),
        (&over(bwrap, "exec sleep 100"), "Bubblewrap", "no answer"),
        (
            "echo 0 > /proc/sys/user/max_user_namespaces",
            "test box",
            "namespace",
        ),
        (&over(bwrap, refuses), "test box", "No \\u{1b}[31mright"),
        (&over(INSIDE, ""), "test box", "SAM's helper"),
        (
            &over("/usr/bin/xdg-dbus-proxy", ""),
            "desktop bus",
            "D-Bus filter",
        ),
    ] {
        let (root, _) = host("doctor");
        let script = format!("{change}\nexec \"$0\" --json doctor");
        let (code, said) = told(&root, "-Urm", &script);
        let data = &serde_json::from_str::<Value>(&said).unwrap()["data"];
        let says = data["points"][point]["says"].as_str().unwrap();
        assert!(says.contains(word) && !says.contains("sysctl"), "{said}");
        let runs = change.is_empty() || change == setuid;
        let (state, want) = if runs { ("warning", 0) } else { ("missing", 3) };
        assert_eq!(data["points"][point]["state"], state, "{said}");
        assert_eq!((code, &data["can_run"]), (Some(want), &runs.into()));
    }
}
