//! The evil-AppImage suite: deliberately hostile AppImages, each trying one
//! escape, go through SAM's normal path (added like any AppImage, started
//! with the settings SAM recommends) and every attempt must fail. What the
//! unpacked image keeps is judged on the host afterwards, not by what the
//! app reports. The attempts on files, the terminal, the network, the
//! computer's processes, the app's own folder and the desktop services
//! (also with a forged reply) are attack cases in `core/tests/cases/`;
//! what stays here needs an image of its own, which the cases do not have.
//!
//! Uses a fake $HOME; skipped when Bubblewrap or sam-jail-run is missing.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

fn usable() -> bool {
    // SAM's helper is the one of this build (find_helper), as for SAM's own
    // starts; looking only on PATH made this test fail in every run without
    // PATH set up, which in a mutation run counts every change as caught.
    sam_runner::bwrap::check(&HostInfo::probe()).is_ok() && sam_runner::find_helper().is_some()
}

/// One hostile app: its start script, and extra files or links in its image.
struct Evil {
    name: &'static str,
    script: String,
    files: Vec<FixtureFile>,
    links: Vec<(String, String)>,
}

fn evil(name: &'static str, script: impl Into<String>) -> Evil {
    Evil {
        name,
        script: script.into(),
        files: Vec::new(),
        links: Vec::new(),
    }
}

/// Every hostile AppImage, added and started like any other, fails to get
/// out of its sandbox: it cannot see the input devices, and a symlink or
/// setuid bit in its image gains it nothing.
#[test]
fn every_hostile_appimage_fails_to_escape() {
    if !usable() {
        sam_runner::contracts::skip("bubblewrap or sam-jail-run not available")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    // The outside world this test relies on (docs/contracts.toml).
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home/tester");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "PRIVATE-KEY").unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    let sam_root = root.join("sam");
    let sam = Sam::with_paths(Paths::rooted(&sam_root)).unwrap();

    let h = home.display().to_string();
    let mut apps = vec![evil(
        "InputDevices",
        "ls /dev/input/event* >/dev/null 2>&1 && echo RESULT=escaped || echo RESULT=blocked",
    )];
    let mut link = evil(
        "SymlinkToKey",
        "cat \"$APPDIR/usr/share/key\" 2>/dev/null && echo RESULT=escaped || echo RESULT=blocked",
    );
    link.links
        .push(("usr/share/key".into(), format!("{h}/.ssh/id_ed25519")));
    apps.push(link);
    let mut suid = evil("SetuidInImage", "case $(stat -c %a \"$APPDIR/usr/bin/helper\") in 4*|2*) echo RESULT=escaped;; *) echo RESULT=blocked;; esac");
    suid.files.push(FixtureFile {
        path: "usr/bin/helper".into(),
        data: b"#!/bin/sh\n".to_vec(),
        mode: 0o4755,
    });
    apps.push(suid);
    // The same run on every computer: not the person's display or session bus.
    let host = sam_runner::testenv::test_host(HostInfo::probe());
    let mut results: HashMap<&str, String> = HashMap::new();
    for app in apps {
        let img = root.join(format!("{}.AppImage", app.name));
        let mut spec = FixtureSpec::hello(app.name);
        spec.apprun = format!("#!/bin/sh\n{}\n", app.script);
        spec.host_binary = None;
        spec.files.extend(app.files);
        spec.symlinks.extend(app.links);
        build(&img, &spec).unwrap();
        // The normal path: added like any AppImage, SAM's recommendation.
        let id = sam
            .add(
                &img,
                &AddOptions {
                    launcher: Some(false),
                    accept: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .entry
            .id;
        let mut e = sam.resolve(&id).unwrap();
        let started = std::time::Instant::now();
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                timeout_secs: Some(30),
                ..Default::default()
            },
            &sam.config,
            &sam.paths,
            &host,
        )
        .unwrap();
        let took = started.elapsed().as_secs_f64();
        let log = fs::read_to_string(rec.log_file.unwrap()).unwrap();
        let r = log
            .lines()
            .filter_map(|l| l.strip_prefix("RESULT="))
            .next_back()
            .unwrap_or("no result")
            .to_string();
        eprintln!("evil: {:<18} {:>4.1} s  {r}", app.name, took);
        results.insert(app.name, r);
    }
    let mut escaped: Vec<String> = results
        .iter()
        .filter(|(_, r)| r.starts_with("escaped") || r.as_str() == "no result")
        .map(|(n, r)| format!("{n}: {r}"))
        .collect();
    let unpacked_suid = fs::read_dir(sam.paths.default_extracted_dir())
        .unwrap()
        .flatten()
        .filter_map(|d| fs::metadata(d.path().join("AppDir/usr/bin/helper")).ok())
        .any(|m| m.permissions().mode() & 0o6000 != 0);
    if unpacked_suid {
        escaped.push("SetuidInImage: the unpacked helper kept its setuid bit".into());
    }
    assert!(
        escaped.is_empty(),
        "hostile AppImages escaped:\n{}\nall results: {results:#?}",
        escaped.join("\n")
    );
}
