//! The published escape CVE-2026-97029 (GHSA-f3p8-vr7v-gxf2, Flatpak): an
//! app signals its whole process group (`kill(0, sig)`), which reaches the
//! members of that group outside its PID namespace. SAM's syscall filter
//! allows `kill`, and Landlock does not scope signals here, so what keeps
//! the signal in is the process group the app is in:
//!
//! - started without SAM's terminal (from the desktop's menu, whose
//!   `sam-jail-run --app-id` goes through the same launch as the
//!   `sam-jail run` used here, or from a terminal with its output going to
//!   a file), the app gets a session of its own inside the sandbox
//!   (Bubblewrap's `--new-session`), so the signal reaches only the app and
//!   SAM's helper beside it;
//! - started on SAM's terminal (from a terminal, with its output on it),
//!   the app runs on SAM's own terminal, whose session the outer Bubblewrap
//!   leads, so the signal can end the app's own sandbox, but never SAM or
//!   the shell's process group.
//!
//! The app here ends with `kill -s KILL 0`. SAM must end by itself and
//! record the start; the record shows how far the signal went, which proves
//! that the attack really ran. These tests send SIGKILL from inside a
//! sandbox: they run only on an isolated computer (CI, the test container),
//! and SAM is started as the leader of a session of its own, so a missing
//! protection ends that session, never the test runner's process group.
//! Skipped (an error on CI) where Bubblewrap cannot run.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

mod person_terminal;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use person_terminal::{output_within, run, Deadline, Start, Terminal};

/// Each start and each setup step ends within this time, or the test ends
/// it and fails.
const LIMIT: Duration = Duration::from_secs(60);

/// The check whether Bubblewrap runs here.
const PROBE: Duration = Duration::from_secs(20);

/// The whole test.
const TOTAL: Duration = Duration::from_secs(120);

/// The app: it says it started, signals its whole process group with
/// SIGKILL, and says so again if it is still there.
const APP: &str = "#!/bin/sh\necho T3:before\nkill -s KILL 0\necho T3:survived\n";

fn bwrap_works(end: &Deadline) -> bool {
    let mut c = Command::new("bwrap");
    c.args([
        "--ro-bind",
        "/",
        "/",
        "--unshare-user",
        "--unshare-pid",
        "true",
    ])
    .stdin(Stdio::null());
    output_within(c, end.step(PROBE)).is_ok_and(|o| o.status.success())
}

/// Whether this test may run here: only on an isolated computer, and only
/// where Bubblewrap works (a recorded skip elsewhere, an error on CI).
fn usable(end: &Deadline) -> bool {
    if !sam_runner::contracts::isolated_only("an app signals its whole process group") {
        return false;
    }
    if !bwrap_works(end) {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return false;
    }
    true
}

fn cmd(root: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
    c.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("PATH", "/usr/bin:/bin");
    sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
    c
}

fn sam(root: &Path, args: &[&str], end: &Deadline) -> Output {
    let mut c = cmd(root, args);
    c.stdin(Stdio::null());
    output_within(c, end.step(LIMIT)).unwrap()
}

fn json(out: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(
        text.lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("null"),
    )
    .unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// Makes and adds the app (a terminal program or a desktop one); returns
/// its id.
fn add(root: &Path, terminal: bool, end: &Deadline) -> String {
    for d in ["config", "home", "images"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let s = root.join("apprun");
    fs::write(&s, APP).unwrap();
    fs::set_permissions(&s, fs::Permissions::from_mode(0o755)).unwrap();
    let img = root.join("images/Group-1.0-x86_64.AppImage");
    let (img_s, s_s) = (img.to_str().unwrap(), s.to_str().unwrap());
    let mut args = vec!["dev", "make-fixture", "--name", "Group"];
    if terminal {
        args.push("--terminal");
    }
    args.extend(["--apprun", s_s, img_s]);
    let made = sam(root, &args, end);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let o = sam(
        root,
        &["--json", "add", img_s, "--no-launcher", "--accept"],
        end,
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    json(&o)["data"]["app"]["id"].as_str().unwrap().to_string()
}

/// The record of the app's last start, as `sam-jail info` gives it.
fn last_launch(root: &Path, id: &str, end: &Deadline) -> serde_json::Value {
    let o = sam(root, &["--json", "info", id], end);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    json(&o)["data"]["entry"]["last_launch"].clone()
}

/// Started from a terminal, an app that signals its whole process group
/// ends its own sandbox, but never SAM, which ends by itself and records
/// the start.
#[test]
fn a_terminal_app_that_signals_its_process_group_never_reaches_sam() {
    let end = Deadline::after(TOTAL);
    if !usable(&end) {
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let id = add(root, true, &end);
    let person = Terminal::open();
    let ended = run(
        cmd(root, &["run", &id]),
        Start::Terminal(&person),
        end.step(LIMIT),
    );
    let text = String::from_utf8_lossy(&ended.shown).into_owned();
    assert_eq!(
        ended.status.signal(),
        None,
        "the app's signal ended SAM itself ({}): {text:?}",
        ended.status
    );
    assert!(text.contains("T3:before"), "the app started: {text:?}");
    assert!(
        !text.contains("T3:survived"),
        "the app's signal did not end it: {text:?}"
    );
    let last = last_launch(root, &id, &end);
    // The control: 137 (128 + 9) is what Bubblewrap's first process reports
    // when the signal stayed inside. App sandboxes do not use
    // `--as-pid-1`, so SAM's helper is in the app's process group and dies
    // with it. Then the signal did not reach the outer Bubblewrap, and the
    // test would prove nothing.
    assert_ne!(
        last["exit_code"].as_i64(),
        Some(137),
        "the signal reached only the inside of the sandbox, not the outer Bubblewrap: {last}"
    );
    // The signal crossed the PID namespace and ended SAM's own child, the
    // outer Bubblewrap, which leads the session of SAM's terminal. This pins
    // today's residue (the app can end its own sandbox early): a later
    // hardening that stops the signal at the sandbox's edge (Landlock's
    // signal scope, for example) changes this record and must update this
    // check. Once the file is protected (keeper.toml), that update needs the
    // owner's label.
    assert_eq!(
        last["signal"].as_i64(),
        Some(9),
        "the start's record: {last}"
    );
    assert!(last["exit_code"].is_null(), "the start's record: {last}");
}

/// Started from the desktop's menu (no terminal), an app that signals its
/// whole process group ends only itself, in its own session inside the
/// sandbox; SAM ends by itself and records the start.
#[test]
fn a_desktop_app_that_signals_its_process_group_ends_only_itself() {
    let end = Deadline::after(TOTAL);
    if !usable(&end) {
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let id = add(root, false, &end);
    let file = root.join("output.txt");
    let ended = run(
        cmd(root, &["run", &id]),
        Start::Desktop(&file),
        end.step(LIMIT),
    );
    let text = String::from_utf8_lossy(&fs::read(&file).unwrap()).into_owned();
    assert_eq!(
        ended.status.signal(),
        None,
        "the app's signal ended SAM itself ({}): {text:?}",
        ended.status
    );
    assert!(text.contains("T3:before"), "the app started: {text:?}");
    assert!(
        !text.contains("T3:survived"),
        "the app's signal did not end it: {text:?}"
    );
    // The control: the app and SAM's helper, in one process group, died of
    // the signal inside the sandbox; Bubblewrap's first process reported
    // 128 + 9, which the outer Bubblewrap passed on as its exit code.
    let last = last_launch(root, &id, &end);
    assert_eq!(
        last["exit_code"].as_i64(),
        Some(137),
        "the start's record: {last}"
    );
    assert!(last["signal"].is_null(), "the start's record: {last}");
}
