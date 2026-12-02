//! SAM's place check on a filesystem that makes up inode numbers as it
//! goes: an overlay across two filesystems without `xino` numbers each
//! folder by when the kernel first met it, not by the folder itself (as
//! FUSE without `use_ino`, FAT and CIFS with `noserverino` do). A start
//! whose granted folder lies there passes the check while the folder stays
//! in the kernel's memory: SAM notes the number, and Bubblewrap's mount
//! shows that same folder object. This test does not show that the handle
//! SAM holds keeps the number when the kernel would drop the folder from
//! its memory: when that happens depends on memory, which no test here
//! controls. `swapped_places.rs` shows that SAM holds the handle until its
//! helper checks the place.
//!
//! Needs Bubblewrap and util-linux's `unshare` with user namespaces (the
//! overlay is mounted in namespaces of the test's own); with
//! SAM_REQUIRE_SANDBOX=1 (CI, the test container) a missing one fails the
//! test.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Mounts an overlay of two tmpfs layers without `xino` at `at`, with the
/// folder `proj` in its lower layer, prints the folder's number as the
/// overlay shows it and as its layer has it, then runs `args` as the user
/// (a namespace that maps the user to root mounts, a second one inside
/// maps the user back, so Bubblewrap and SAM see an ordinary user).
fn on_overlay(
    layers: &Path,
    at: &Path,
    args: &[&str],
    env: &[(&str, PathBuf)],
    sam_root: &Path,
) -> std::io::Result<Output> {
    // SAFETY: getuid and getgid have no preconditions and cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut c = Command::new("unshare");
    c.args(["--user", "--map-root-user", "--mount", "sh", "-c"])
        .arg(
            "set -e; L=$1; A=$2; shift 2; \
             mkdir -p \"$L/lo\" \"$L/up\"; \
             mount -t tmpfs tmpfs \"$L/lo\"; mount -t tmpfs tmpfs \"$L/up\"; \
             mkdir -p \"$L/lo/lower\" \"$L/up/upper\" \"$L/up/work\"; \
             i=0; while [ $i -lt 60 ]; do mkdir \"$L/lo/lower/f$i\"; i=$((i+1)); done; \
             mkdir \"$L/lo/lower/proj\"; \
             mount -t overlay overlay -o \"lowerdir=$L/lo/lower,upperdir=$L/up/upper,workdir=$L/up/work,xino=off\" \"$A\"; \
             echo \"FSTYPE=$(stat -f -c %T \"$A/proj\")\"; \
             echo \"OVERLAY_INO=$(stat -c %i \"$A/proj\") LAYER_INO=$(stat -c %i \"$L/lo/lower/proj\")\"; \
             exec unshare --user --map-user=\"$SAM_T_UID\" --map-group=\"$SAM_T_GID\" \"$@\"",
        )
        .arg("sh")
        .arg(layers)
        .arg(at)
        .args(args)
        .env("SAM_T_UID", uid.to_string())
        .env("SAM_T_GID", gid.to_string())
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    sam_runner::testenv::isolate_command(&mut c, sam_root);
    for (k, v) in env {
        c.env(k, v);
    }
    c.output()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json(o: &Output) -> serde_json::Value {
    let out = String::from_utf8_lossy(&o.stdout);
    serde_json::from_str(out.lines().last().unwrap_or("null")).unwrap()
}

/// A granted folder on an overlay that makes up the folder's inode number
/// (another number than its layer has for it) is checked by SAM's helper
/// and passes: the app runs and writes into it, and the start's record
/// says one place was checked: the check compares the number SAM noted
/// with the one the sandbox shows, and on such a filesystem both are the
/// number of one folder object in the kernel's memory.
#[test]
fn a_granted_folder_on_a_filesystem_that_makes_up_inode_numbers_passes_the_place_check() {
    // Beside the test program, never below /tmp, where SAM refuses grants.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("odd-fs-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    let home = root.join("home");
    let odd = home.join("odd");
    for d in ["bin", "config", "data", "layers", "probe"] {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    fs::create_dir_all(odd.join("proj")).unwrap();
    let probe = on_overlay(
        &root.join("layers"),
        &root.join("probe"),
        &["bwrap", "--ro-bind", "/", "/", "true"],
        &[],
        &root.join("sam"),
    );
    if !probe.as_ref().is_ok_and(|o| o.status.success()) {
        sam_runner::contracts::skip(&format!(
            "no overlay of the test's own here (unshare, overlays and Bubblewrap in user namespaces): {probe:?}"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // SAM and its helper side by side, as installed.
    for p in ["sam-jail", "sam-jail-run"] {
        let from = match p {
            "sam-jail" => env!("CARGO_BIN_EXE_sam-jail"),
            _ => env!("CARGO_BIN_EXE_sam-jail-run"),
        };
        fs::copy(from, root.join("bin").join(p)).unwrap();
    }
    let sam_bin = root.join("bin/sam-jail");
    let env: Vec<(&str, PathBuf)> = vec![
        ("SAM_CONFIG_DIR", root.join("config")),
        ("SAM_DATA_DIR", root.join("data")),
        ("SAM_APPLICATIONS_DIR", root.join("applications")),
        ("HOME", home.clone()),
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("XDG_DATA_HOME", home.join(".local/share")),
        ("SAM_TRUST_TOOLS_IN", PathBuf::from("/usr/bin:/bin")),
    ];
    let sam = |args: &[&str]| {
        let mut c = Command::new(&sam_bin);
        c.args(args).env("PATH", "/usr/bin:/bin");
        sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
        for (k, v) in &env {
            c.env(k, v);
        }
        c.stdin(Stdio::null()).output().unwrap()
    };
    let apprun = root.join("apprun");
    fs::write(
        &apprun,
        "#!/bin/sh\n: > \"$HOME/odd/proj/ran\" && echo WROTE=yes\n",
    )
    .unwrap();
    let img = root.join("Odd-1.0-x86_64.AppImage");
    let made = sam(&[
        "dev",
        "make-fixture",
        "--name",
        "Odd",
        "--apprun",
        apprun.to_str().unwrap(),
        img.to_str().unwrap(),
    ]);
    assert!(made.status.success(), "{}", text(&made));
    let added = sam(&["add", img.to_str().unwrap(), "--no-launcher", "--accept"]);
    assert!(added.status.success(), "{}", text(&added));
    let id = json(&sam(&["--json", "list"]))["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let proj = odd.join("proj");
    let set = sam(&[
        "set",
        &id,
        "filesystem.custom_write",
        proj.to_str().unwrap(),
        "--yes",
    ]);
    assert!(set.status.success(), "{}", text(&set));

    let run = on_overlay(
        &root.join("layers"),
        &odd,
        &[sam_bin.to_str().unwrap(), "run", &id],
        &env,
        &root.join("sam"),
    )
    .unwrap();
    let said = text(&run);
    // The folder lies on an overlay that made up its number.
    assert!(said.contains("FSTYPE=overlayfs"), "{said}");
    let numbers: Vec<&str> = said
        .lines()
        .find(|l| l.starts_with("OVERLAY_INO="))
        .unwrap_or_else(|| panic!("{said}"))
        .split(' ')
        .map(|w| w.split('=').nth(1).unwrap())
        .collect();
    assert_ne!(
        numbers[0], numbers[1],
        "the overlay shows the folder's own number, so it makes up none here: {said}"
    );
    // The check passed: the app ran and wrote into the granted folder.
    assert!(run.status.success(), "{said}");
    assert!(said.contains("WROTE=yes"), "{said}");
    let info = json(&sam(&["--json", "info", &id]));
    let last = &info["data"]["entry"]["last_launch"];
    assert_eq!(last["success"], true, "{info}");
    // The granted folder, the app's own home kept between starts and the
    // AppImage file.
    assert!(
        last["enforcement"]
            .as_str()
            .is_some_and(|e| e.contains("places: 3 checked")),
        "{info}"
    );
}
