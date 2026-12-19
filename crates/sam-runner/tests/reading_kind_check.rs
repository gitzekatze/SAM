//! The sandbox check of the whole home's reading kind (spec of HOME-E,
//! section 3.7, the reading half of test T6): it passes a sandbox that
//! shows the home read-only at its place, the keys hidden, and the app's
//! own home writable at `/run/sam/home`, where `HOME` leads; it fails one
//! that shows the person's home there instead, or that leaves the app's
//! own home read-only. The broken sandboxes come from the stand-in
//! Bubblewrap of SAM's tests (`tests/stand-in-bwrap.sh`), which plants
//! mounts after SAM's own. In a file of its own: it puts the stand-in first
//! on `PATH` for the whole test process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::{Path, PathBuf};

use sam_core::permissions::*;
use sam_core::Paths;
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::ops::{AddOptions, Sam};

/// The stand-in Bubblewrap of SAM's tests.
const STAND_IN_BWRAP: &str = include_str!("../../../tests/stand-in-bwrap.sh");

/// Writes the stand-in Bubblewrap as `bwrap` into the folder `tools`: it
/// runs the real Bubblewrap `real`, and plants `words` into the start of
/// the check right before the read-only remounts that end SAM's options.
/// Returns the marker file it writes when it plants them; there is none
/// yet.
fn stand_in_bwrap(tools: &Path, real: &Path, words: &[String]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let quoted = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let marker = tools.join("planted");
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
    let bwrap = tools.join("bwrap");
    fs::write(&bwrap, text).unwrap();
    fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(&marker);
    marker
}

/// The check passes the reading kind: the home read-only, its own home
/// writable and named by `HOME`, the key folder hidden. With the person's
/// home planted writable at `/run/sam/home`, SAM's helper finds another
/// folder than the one SAM keeps for the app there and the check's sandbox
/// does not start; with the app's own home made read-only, the check fails
/// its probe of that home. Landlock is off in this test, so only the mounts
/// decide what the app may write.
#[test]
fn the_check_passes_the_reading_kind_and_fails_it_with_another_own_home() {
    let host = sam_core::HostInfo::probe();
    if host.tools.bwrap.is_none()
        || sam_runner::doctor::bwrap_functional(&host).is_err()
        || sam_runner::find_helper().is_none()
    {
        sam_runner::contracts::skip("bubblewrap or sam-jail-run not available")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("reading-check-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join("Documents")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".ssh/id_test"), "SECRET\n").unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));

    let img = root.join("ReadingCheck-1.0-x86_64.AppImage");
    build(&img, &FixtureSpec::hello("ReadingCheck")).unwrap();
    let app = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let id = app
        .add(
            &img,
            &AddOptions {
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    let real = sam_core::util::which("bwrap").unwrap();
    let tools = root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    stand_in_bwrap(&tools, &real, &[]);
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", tools.display()));
    std::env::set_var("SAM_TRUST_TOOLS_IN", &tools);

    let mut p = PermissionSet::strict_gui();
    p.filesystem.home = true;
    p.filesystem.home_access = Access::Ro;
    p.advanced.landlock = Some(false);
    app.set_permissions(&id, p).unwrap();
    let results = |out: &sam_runner::verify::Outcome| -> Vec<String> {
        out.report
            .results
            .iter()
            .map(|r| format!("{} {}={:?} ({})", r.id, r.title, r.ok, r.observed))
            .collect()
    };
    let passed = |out: &sam_runner::verify::Outcome, title: &str| {
        out.report
            .results
            .iter()
            .any(|r| r.title == title && r.ok == Some(true))
    };

    // The reading kind as SAM builds it: nothing fails.
    let out = app.verify(&id).unwrap();
    let shown = results(&out);
    assert!(out.report.failed().is_empty(), "{shown:#?}");
    for title in [
        "Your home folder",
        "The app's own home",
        "HOME names the app's own home",
        "SSH keys",
    ] {
        assert!(passed(&out, title), "{title} checked: {shown:#?}");
    }

    // The person's home writable at the app's own home: SAM's helper finds
    // another folder there than the one SAM keeps for the app, and the
    // check's sandbox does not start.
    let own = app.paths.app_home(&id);
    let h = home.display().to_string();
    let marker = stand_in_bwrap(&tools, &real, &["--bind".into(), h, "/run/sam/home".into()]);
    let out = app.verify(&id);
    assert!(marker.exists(), "the stand-in planted the home");
    match out {
        Err(e) => assert!(
            format!("{e:#}").contains("the sandbox did not start"),
            "{e:#}"
        ),
        Ok(out) => panic!(
            "the check passed a sandbox with the person's home at the app's own home: {:#?}",
            results(&out)
        ),
    }

    // The app's own home, the folder SAM keeps for it, made read-only: SAM's
    // helper finds the folder it chose there, and the check fails its probe
    // of the app's own home.
    assert!(own.is_dir(), "{}", own.display());
    let marker = stand_in_bwrap(
        &tools,
        &real,
        &["--remount-ro".into(), "/run/sam/home".into()],
    );
    let out = app.verify(&id);
    assert!(marker.exists(), "the stand-in made the own home read-only");
    let out = out.unwrap();
    let failed: Vec<String> = out
        .report
        .failed()
        .iter()
        .map(|r| r.title.clone())
        .collect();
    assert!(
        failed.iter().any(|t| t == "The app's own home"),
        "the read-only own home is reported: {:#?}",
        results(&out)
    );
    stand_in_bwrap(&tools, &real, &[]);
    std::env::set_var("PATH", &path);
}
