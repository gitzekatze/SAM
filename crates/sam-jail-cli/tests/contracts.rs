//! The quick checks of SAM's contracts with the outside world must notice a
//! broken assumption, not only confirm a working one. Fake tools stand in
//! for real ones that changed: a Bubblewrap that lost an option and cannot
//! build a sandbox, a pasta without --splice-only, and missing programs.
//! `sam-jail doctor --contracts` must name exactly those contracts.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn fake(dir: &Path, name: &str, script: &str) {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
}

/// contract id -> state, from `sam-jail --json doctor --contracts` with only
/// the fake tools on PATH.
fn states(bin: &Path, root: &Path) -> BTreeMap<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_sam-jail"))
        .args(["--json", "doctor", "--contracts"])
        .env("PATH", bin)
        .env("SAM_TRUST_TOOLS_IN", bin)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("LC_ALL", "C")
        // A copy that mutation runs and the version report name for their
        // own tests (SAM_DBUS_PROXY) is not this test's: it checks where
        // the build itself looks.
        .env_remove("SAM_DBUS_PROXY")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap();
    v["data"]["contracts"]
        .as_array()
        .unwrap_or_else(|| panic!("no contracts in: {text}"))
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// [`states`] for the program `sam` instead of this build's sam-jail.
fn states_of(sam: &Path, bin: &Path, root: &Path) -> BTreeMap<String, String> {
    let out = Command::new(sam)
        .args(["--json", "doctor", "--contracts"])
        .env("PATH", bin)
        .env("SAM_TRUST_TOOLS_IN", bin)
        .env("SAM_CONFIG_DIR", root.join("config"))
        .env("SAM_DATA_DIR", root.join("data"))
        .env("SAM_APPLICATIONS_DIR", root.join("applications"))
        .env("LC_ALL", "C")
        // A copy that mutation runs and the version report name for their
        // own tests (SAM_DBUS_PROXY) is not this test's: it checks where
        // the build itself looks.
        .env_remove("SAM_DBUS_PROXY")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap();
    v["data"]["contracts"]
        .as_array()
        .unwrap_or_else(|| panic!("no contracts in: {text}"))
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn the_quick_checks_notice_a_broken_or_missing_tool() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    // A Bubblewrap from before --disable-userns, which cannot build a sandbox.
    fake(
        &bin,
        "bwrap",
        r#"case "$1" in
  --version) echo "bubblewrap 0.4.0" ;;
  --help) echo "usage: bwrap [OPTIONS...] [--] COMMAND"; echo "  --unshare-user"; echo "  --ro-bind SRC DEST" ;;
  *) echo "bwrap: setting up uid map: Permission denied" >&2; exit 1 ;;
esac"#,
    );
    // A pasta without --splice-only (it would give the app the internet).
    fake(
        &bin,
        "pasta",
        r#"echo "Usage: pasta [OPTION]... [COMMAND] [ARG]..."; echo "  -t, --tcp-ports SPEC""#,
    );
    let s = states(&bin, tmp.path());
    assert_eq!(
        s["bwrap-core"], "broken",
        "a Bubblewrap that cannot build a sandbox"
    );
    assert_eq!(
        s["bwrap-disable-userns"], "broken",
        "a Bubblewrap without --disable-userns"
    );
    assert_eq!(
        s["pasta-splice-only"], "broken",
        "a pasta without --splice-only"
    );
    // Programs that are not there at all.
    assert_eq!(s["updates-curl"], "absent", "no curl");
    assert_eq!(s["unpack-tools"], "absent", "no unsquashfs");
    // A developer build takes SAM's own copy from its build folder,
    // whatever PATH says (owner decision of 2026-11-30): this test's own
    // build folder holds it where the place that runs the tests built it.
    let own_copy = Path::new(env!("CARGO_BIN_EXE_sam-jail"))
        .with_file_name("sam-xdg-dbus-proxy")
        .is_file();
    let expected = if own_copy { "holds" } else { "absent" };
    assert_eq!(
        s["dbus-proxy-filter"], expected,
        "SAM's own copy, never PATH's"
    );
    assert_eq!(
        s["dbus-proxy-own-copy"], expected,
        "SAM's own copy, never PATH's"
    );
    // And never PATH's copy: the same sam-jail in a build folder of its own
    // without SAM's copy, with a stand-in xdg-dbus-proxy first on PATH that
    // SAM may run (SAM_TRUST_TOOLS_IN), finds no D-Bus filter and runs
    // none.
    let ran = tmp.path().join("path-proxy-ran");
    fake(
        &bin,
        "xdg-dbus-proxy",
        // The shell's own redirection: PATH holds only the stand-ins.
        &format!(": > '{}'\necho 'xdg-dbus-proxy 0.1.9'", ran.display()),
    );
    let build = tmp.path().join("target/debug");
    fs::create_dir_all(&build).unwrap();
    fs::write(build.join(".cargo-lock"), "").unwrap();
    let copied = build.join("sam-jail");
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), &copied).unwrap();
    let s = states_of(&copied, &bin, tmp.path());
    assert_eq!(s["dbus-proxy-filter"], "absent", "no xdg-dbus-proxy");
    assert_eq!(
        s["dbus-proxy-own-copy"], "absent",
        "no copy in its build folder, and never PATH's"
    );
    assert!(!ran.exists(), "SAM ran the xdg-dbus-proxy on PATH");
}
