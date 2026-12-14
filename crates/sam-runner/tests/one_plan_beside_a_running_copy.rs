//! A start of an app runs beside a running copy of it only with the same
//! plan. A running copy can write the folders its sandbox shows writable;
//! a second start that makes a place there that the copy holds no mount at
//! (after a setting changed) would let the copy plant a link on the way
//! between SAM's look and Bubblewrap's setup, and a Bubblewrap before
//! 0.12.0 follows it. So that start stops before its Bubblewrap runs, with
//! its own code, naming the running copy, and the running copy is left as
//! it was. The stand-in Bubblewrap here holds the first start inside its
//! finished sandbox until the test lets it go, and is otherwise the
//! computer's own (the `bwrap-core` contract ties it to the real tool).
//!
//! Controls: a second start with the same settings runs beside the held
//! one, and the start that stopped runs once the copy has ended.
//!
//! In its own file because it sets `HOME` for the test process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sam_core::host::Tool;
use sam_core::permissions::{Access, PermissionSet};
use sam_core::{AppEntry, HostInfo, LaunchRecord, Paths};
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};
use sam_runner::same_plan::OTHER_COPY_RUNNING;

const APPRUN: &str = "#!/bin/sh\necho END=1\n";

/// A stand-in Bubblewrap at `at` that holds SAM's start inside the
/// finished sandbox, right before SAM's helper, until `sync/go` exists
/// (at most a minute), after it left `sync/ready`; everything else SAM
/// asks Bubblewrap goes straight to the computer's own at `real`.
fn bwrap_that_holds(at: &Path, real: &Path, sync: &Path) {
    fs::create_dir_all(sync).unwrap();
    fs::write(
        at,
        format!(
            r#"#!/usr/bin/python3
import os, sys
real = {real:?}
a = sys.argv[1:]
if a[:1] != ['--json-status-fd']:
    os.execv(real, [real] + a)
end = a.index('--')
wait = (': > /sync/ready; n=0; '
        'while [ ! -e /sync/go ] && [ $n -lt 6000 ]; do /usr/bin/sleep 0.01; n=$((n+1)); done; '
        'exec "$@"')
out = ['--bind', {sync:?}, '/sync'] + a[:end] + ['--', '/bin/sh', '-c', wait, 'sh'] + a[end + 1:]
os.execv(real, [real] + out)
"#,
            real = real.to_string_lossy(),
            sync = sync.to_string_lossy(),
        ),
    )
    .unwrap();
    fs::set_permissions(at, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Starts `e` through the Bubblewrap at `bwrap`.
fn start(sam: &Sam, e: &mut AppEntry, bwrap: &Path, home: &Path) -> anyhow::Result<LaunchRecord> {
    let mut host = sam_runner::testenv::test_host(HostInfo::probe());
    let version = host.tools.bwrap.as_ref().and_then(|t| t.version.clone());
    host.tools.bwrap = Some(Tool {
        path: bwrap.to_path_buf(),
        version,
    });
    let opts = LaunchOptions {
        quiet: true,
        owd: Some(home.to_path_buf()),
        timeout_secs: Some(90),
        ..Default::default()
    };
    run(e, &opts, &sam.config, &sam.paths, &host)
}

/// The launch log of a start.
fn log_of(rec: &LaunchRecord) -> String {
    fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap()
}

/// The start folders of app `id` (`l<process>-<n>`) that hold a plan.
fn planned_starts(sam: &Sam, id: &str) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(sam.paths.runtime_dir(id)) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("plan").is_file())
        .collect();
    out.sort();
    out
}

/// A copy of the app runs with the whole home writable and `~/.ssh` shown;
/// the person then hides `~/.ssh`, which gives the next start a cover in
/// the writable home that the running copy has no mount at. That start
/// stops before its Bubblewrap runs, with its own code and a message that
/// names the running copy (by SAM's process that started it) and says to
/// close it first; it is no failed start in the app's record. The running
/// copy keeps its start folder and its plan, and ends as it would have.
#[test]
fn a_start_with_another_plan_than_a_running_copy_stops_and_leaves_the_copy_running() {
    let host = HostInfo::probe();
    let real = match &host.tools.bwrap {
        Some(t) if sam_runner::doctor::bwrap_functional(&host).is_ok() => t.path.clone(),
        _ => {
            sam_runner::contracts::skip("bubblewrap is not functional here")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
    };
    let _guard = sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // Beside the test program, never below /tmp: SAM treats a place
    // reached through /tmp as one where programs outside listen.
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("one-plan-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join(".config")).unwrap();
    fs::create_dir_all(home.join(".local/share")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    for v in [
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "GNUPGHOME",
        "PASSWORD_STORE_DIR",
        "XDG_CONFIG_DIRS",
        "XDG_DATA_DIRS",
    ] {
        std::env::remove_var(v);
    }
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let img = root.join("Copies-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Copies");
    spec.apprun = APPRUN.into();
    build(&img, &spec).unwrap();
    let id = sam
        .add(
            &img,
            &AddOptions {
                accept: true,
                launcher: Some(false),
                ..Default::default()
            },
        )
        .unwrap()
        .entry
        .id;
    let mut shown = PermissionSet::strict_gui();
    shown.filesystem.home = true;
    shown.filesystem.home_access = Access::Rw;
    shown.filesystem.ssh = true;
    let entry = sam.set_permissions(&id, shown.clone()).unwrap();

    let sync = root.join("sync");
    let holding = root.join("bwrap-holds");
    bwrap_that_holds(&holding, &real, &sync);
    let go = sync.join("go");
    // Lets the held start go however this test ends.
    struct Release(PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, "");
        }
    }
    let _release = Release(go.clone());

    std::thread::scope(|s| {
        let held = s.spawn(|| {
            let mut a = entry.clone();
            start(&sam, &mut a, &holding, &home)
        });
        let until = Instant::now() + Duration::from_secs(60);
        while !sync.join("ready").exists() {
            assert!(
                Instant::now() < until && !held.is_finished(),
                "the first start never reached its sandbox"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let first = planned_starts(&sam, &id);
        assert_eq!(first.len(), 1, "{first:?}");
        let first_plan = fs::read_to_string(first[0].join("plan")).unwrap();

        // Control: the same settings run beside the held copy.
        let mut same = sam.registry().get(&id).unwrap().unwrap();
        let rec = match start(&sam, &mut same, &real, &home) {
            Ok(rec) => rec,
            Err(e) => panic!("a start with the same plan did not run: {e:#}"),
        };
        assert!(rec.success, "{}\n{}", rec.summary, log_of(&rec));
        assert!(log_of(&rec).contains("END=1"), "{}", log_of(&rec));

        // `~/.ssh` hidden from now on: another plan.
        let mut hidden = shown.clone();
        hidden.filesystem.ssh = false;
        let mut changed = sam.set_permissions(&id, hidden).unwrap();
        let err = match start(&sam, &mut changed, &real, &home) {
            Ok(rec) => panic!(
                "the start with another plan ran beside the copy: {}\n{}",
                rec.summary,
                log_of(&rec)
            ),
            Err(e) => e,
        };
        assert_eq!(
            sam_core::error::code_of(&err),
            Some(OTHER_COPY_RUNNING),
            "{err:#}"
        );
        let message = format!("{err:#}");
        assert!(
            message.starts_with("SAM did not start Copies: ")
                && message.contains(&format!("SAM's process {}", std::process::id()))
                && message.contains("Close that copy first"),
            "{message}"
        );
        // No failed start in the record: its last start is the control.
        let kept = sam.registry().get(&id).unwrap().unwrap();
        assert_eq!(
            kept.last_launch.as_ref().map(|l| l.started_at),
            Some(rec.started_at)
        );
        assert!(kept.last_launch.as_ref().is_some_and(|l| l.success));
        assert!(kept.stopped_try.is_none(), "{:?}", kept.stopped_try);
        // The running copy is as it was: still held, its start folder and
        // its plan in place, and the stopped start left no folder.
        assert!(!held.is_finished(), "the running copy ended");
        assert_eq!(planned_starts(&sam, &id), first);
        assert_eq!(
            fs::read_to_string(first[0].join("plan")).unwrap(),
            first_plan
        );
        assert!(home.join(".ssh").is_dir());

        fs::write(&go, "").unwrap();
        let a = held.join().unwrap();
        let a = match a {
            Ok(rec) => rec,
            Err(e) => panic!("the held copy did not end as it would have: {e:#}"),
        };
        assert!(a.success, "{}\n{}", a.summary, log_of(&a));
        assert!(log_of(&a).contains("END=1"), "{}", log_of(&a));
    });

    // Control: with the copy closed, the changed settings start.
    let mut changed = sam.registry().get(&id).unwrap().unwrap();
    let rec = match start(&sam, &mut changed, &real, &home) {
        Ok(rec) => rec,
        Err(e) => panic!("the changed settings did not start once the copy ended: {e:#}"),
    };
    assert!(rec.success, "{}\n{}", rec.summary, log_of(&rec));
}
