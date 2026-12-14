//! A start from the menu or the window (`sam-jail-run`) beside a running
//! copy of the app whose sandbox shows the computer's folders differently
//! ends with its own code, which SAM's window answers as such, without a
//! repair offer, and says why, naming that copy by its process; the app's
//! record is left as it was. A folder a copy left behind whose process
//! ended stops nothing, also when its process number is in use again.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bwrap_works() -> bool {
    Command::new("bwrap")
        .args([
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `program` as built (SAM's helper is next to it), with SAM's folders and
/// home in `root`.
fn with_folders(program: &str, root: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("home/.config"))
        .env("XDG_DATA_HOME", root.join("home/.local/share"))
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut cmd, &root.join("sam"));
    cmd.env_remove("XDG_SESSION_TYPE");
    cmd.output().unwrap()
}

fn sam(root: &Path, args: &[&str]) -> Output {
    with_folders(env!("CARGO_BIN_EXE_sam-jail"), root, args)
}

/// A start of app `id` from the menu.
fn from_the_menu(root: &Path, id: &str) -> Output {
    with_folders(env!("CARGO_BIN_EXE_sam-jail-run"), root, &["--app-id", id])
}

/// The JSON reply (the last line on stdout).
fn reply(o: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&o.stdout);
    serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// `path`, made and locked as a running start holds its plan, until the
/// returned file is dropped.
fn hold(path: &Path) -> fs::File {
    let f = fs::File::create(path).unwrap();
    // SAFETY: `f` is an open file; flock only takes its descriptor.
    let taken = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(taken, 0);
    f
}

/// A copy of the app runs (its start folder holds another plan, and its
/// process, here this test, holds the plan's lock): a start from the menu
/// stops before its sandbox, ends with 77, which the window answers
/// without "Fix It", says to close that copy and names its process; no
/// start is recorded. The copy's process gone (its lock let go) but its
/// folder left behind, with this test's process number still in use, the
/// same start runs.
#[test]
fn a_start_beside_a_copy_with_another_plan_ends_with_its_own_code() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for d in ["config", "home"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    let img = root.join("Beside-1.0-x86_64.AppImage");
    let img_s = img.to_str().unwrap();
    assert!(
        sam(root, &["dev", "make-fixture", "--name", "Beside", img_s])
            .status
            .success()
    );
    let add = sam(root, &["--json", "add", img_s, "--no-launcher", "--accept"]);
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let id = reply(&sam(root, &["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let runtime = sam_core::Paths::rooted(&root.join("sam")).runtime_dir(&id);
    let copy = runtime.join(format!("l{}-9", std::process::id()));
    fs::create_dir_all(&copy).unwrap();
    let plan = hold(&copy.join("plan"));
    fs::write(copy.join("plan"), "tree /elsewhere").unwrap();

    let out = from_the_menu(root, &id);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(sam_core::error::EXIT_OTHER_COPY_RUNNING),
        "{err}"
    );
    assert!(
        err.contains("SAM did not start Beside: a copy of it is running or being started")
            && err.contains(&format!("SAM's process {}", std::process::id()))
            && err.contains("Close that copy first"),
        "{err}"
    );
    let info = reply(&sam(root, &["--json", "info", &id]));
    assert!(
        info["data"]["entry"]["last_launch"].is_null()
            && info["data"]["entry"]["stopped_try"].is_null(),
        "{info}"
    );

    drop(plan);
    let out = from_the_menu(root, &id);
    assert!(
        out.status.success(),
        "a folder left by a copy whose process ended stopped the start: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
