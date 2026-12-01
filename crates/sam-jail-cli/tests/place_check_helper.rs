//! SAM's helper (`sam-jail-run`) checks the places a start binds as SAM
//! judged them before the app runs, also for an app whose kernel layers
//! are all off. Without the helper that check is a missing protection: the
//! start stops, says so and how to start anyway this one time, and a start
//! made anyway is recorded with the check missing. With the helper next to
//! SAM, the same start runs and its record says how many places were
//! checked. Skipped where Bubblewrap cannot run (fails where every test
//! must run).
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::PathBuf;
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

fn json(out: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// The German catalog compiled into `root/locale` and a locale other than
/// C (gettext needs one before it honours LANGUAGE), or `None` where this
/// computer has no such locale (then it does not apply here).
fn german_locale(root: &std::path::Path) -> Option<String> {
    let mo_dir = root.join("locale/de/LC_MESSAGES");
    fs::create_dir_all(&mo_dir).unwrap();
    let po = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../po/de.po");
    let Ok(built) = Command::new("msgfmt")
        .arg("-o")
        .arg(mo_dir.join("sam.mo"))
        .arg(&po)
        .status()
    else {
        sam_runner::contracts::skip("msgfmt (gettext) is not installed")
            .unwrap_or_else(|e| panic!("{e}"));
        return None;
    };
    assert!(built.success(), "po/de.po does not compile");
    let locales = Command::new("locale").arg("-a").output().unwrap();
    let found = String::from_utf8_lossy(&locales.stdout)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('C') && *l != "POSIX")
        .map(str::to_string);
    if found.is_none() {
        sam_runner::contracts::not_here("no locale other than C is installed");
    }
    found
}

/// A start with an extra writable folder and every kernel layer off stops
/// without SAM's helper and names the place check as the missing
/// protection; started anyway, its record names the check as missing, and
/// the warning names it in the person's language; with the helper, it runs
/// with the check and nothing is missing.
#[test]
fn a_start_with_places_to_check_stops_without_the_helper() {
    if !bwrap_works() {
        sam_runner::contracts::skip("bubblewrap cannot run here").unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // With SAM installed in /usr, sam-jail finds that helper on the PATH
    // below, so a start without the helper cannot be shown on this computer.
    if ["/usr/bin/sam-jail-run", "/bin/sam-jail-run"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
    {
        sam_runner::contracts::skip(
            "an installed SAM's helper is in /usr/bin, so a start without it cannot be shown here",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // Beside the test program, never below /tmp, where SAM refuses grants.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("place-helper-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    let home = root.join("home");
    let work = home.join("work");
    for d in [root.join("bin"), root.join("config"), work.clone()] {
        fs::create_dir_all(d).unwrap();
    }
    // sam-jail alone, without sam-jail-run next to it.
    let bin = root.join("bin");
    fs::copy(env!("CARGO_BIN_EXE_sam-jail"), bin.join("sam-jail")).unwrap();
    let env: Vec<(&str, PathBuf)> = vec![
        ("SAM_CONFIG_DIR", root.join("config")),
        ("SAM_DATA_DIR", root.join("data")),
        ("SAM_APPLICATIONS_DIR", root.join("applications")),
        ("HOME", home.clone()),
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("XDG_DATA_HOME", home.join(".local/share")),
    ];
    let sam = |args: &[&str]| {
        let mut c = Command::new(bin.join("sam-jail"));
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
        "#!/bin/sh\n: > \"$HOME/work/ran\" && echo RAN=yes\n",
    )
    .unwrap();
    let img = root.join("Checked-1.0-x86_64.AppImage");
    let made = sam(&[
        "dev",
        "make-fixture",
        "--name",
        "Checked",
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
    for (key, value) in [
        ("advanced.landlock", "false"),
        ("advanced.seccomp_baseline", "false"),
        ("advanced.seccomp_strict", "false"),
        ("advanced.room_service", "false"),
        ("filesystem.custom_write", work.to_str().unwrap()),
    ] {
        let set = sam(&["set", &id, key, value, "--yes"]);
        assert!(set.status.success(), "{key}: {}", text(&set));
    }
    let reviewed = sam(&["review", &id]);
    assert!(reviewed.status.success(), "{}", text(&reviewed));

    // Without the helper: the start stops, with its own code, and names
    // the place check and why it is missing.
    let refused = sam(&["--json", "run", &id]);
    assert!(
        !refused.status.success(),
        "the start stops: {}",
        text(&refused)
    );
    let answer = json(&refused);
    assert_eq!(answer["code"], "protection-missing", "{}", text(&refused));
    let why = answer["error"].as_str().unwrap_or_default();
    assert!(
        why.contains("granted folder and opened file") && why.contains("sam-jail-run"),
        "{why}"
    );
    assert!(!work.join("ran").exists(), "the app did not run");

    // Started anyway: the app runs, and its record names the check missing.
    let anyway = sam(&["run", "--start-anyway", &id]);
    assert!(work.join("ran").exists(), "{}", text(&anyway));
    assert!(
        text(&anyway).contains("this start ran without"),
        "{}",
        text(&anyway)
    );
    let last = json(&sam(&["--json", "info", &id]))["data"]["entry"]["last_launch"].clone();
    assert!(
        last["missing_layers"]
            .as_array()
            .is_some_and(|m| m.iter().any(|v| v == "place check")),
        "{last}"
    );
    fs::remove_file(work.join("ran")).unwrap();
    // In the person's language, the warning names the place check in it
    // (German from po/de.po), where this computer has a locale for it.
    if let Some(locale) = german_locale(&root) {
        let mut c = Command::new(bin.join("sam-jail"));
        c.args(["run", "--start-anyway", &id])
            .env("PATH", "/usr/bin:/bin");
        sam_runner::testenv::isolate_command(&mut c, &root.join("sam"));
        for (k, v) in &env {
            c.env(k, v);
        }
        c.env("SAM_LOCALE_DIR", root.join("locale"))
            .env("LC_ALL", &locale)
            .env("LANGUAGE", "de");
        let german = c.stdin(Stdio::null()).output().unwrap();
        assert!(
            text(&german).contains("Ortsprüfung") && !text(&german).contains("place check"),
            "{}",
            text(&german)
        );
        fs::remove_file(work.join("ran")).unwrap();
    }

    // With the helper next to SAM: the check is made and nothing is missing.
    fs::copy(env!("CARGO_BIN_EXE_sam-jail-run"), bin.join("sam-jail-run")).unwrap();
    let run = sam(&["run", &id]);
    assert!(run.status.success(), "{}", text(&run));
    assert!(work.join("ran").exists(), "{}", text(&run));
    let last = json(&sam(&["--json", "info", &id]))["data"]["entry"]["last_launch"].clone();
    // The granted folder, the app's own home kept between starts and the
    // AppImage file.
    assert_eq!(last["enforcement"], "places: 3 checked", "{last}");
    assert!(
        last["missing_layers"]
            .as_array()
            .is_none_or(|m| m.is_empty()),
        "{last}"
    );
}
