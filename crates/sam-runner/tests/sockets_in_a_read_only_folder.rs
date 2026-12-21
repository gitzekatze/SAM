//! A start whose sandbox shows `/tmp` (or the runtime folder) from the
//! computer read-only, with a display allowed, needs the display's socket
//! at a name the computer does not have there (`/tmp/.X11-unix/X99`, a
//! number the computer's X server never uses). Bubblewrap cannot make it on
//! the read-only folder and fails while it sets up the sandbox. SAM stops
//! such a start before Bubblewrap runs, naming the place and the folder,
//! and keeps it as a failed start. Control: the same settings without the
//! read-only `/tmp` start and run, through the same stand-in X11 socket.
//!
//! In its own file because it sets `HOME` for the test process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use sam_core::permissions::PermissionSet;
use sam_core::{HostInfo, LaunchRecord, Paths};
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

const APPRUN: &str = "#!/bin/sh\necho END=1\n";

/// The launch log of a start.
fn log_of(rec: &LaunchRecord) -> String {
    fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap()
}

/// With `/tmp` shown read-only and X11 allowed, SAM stops the start before
/// Bubblewrap runs, naming `/tmp/.X11-unix/X99` and `/tmp`; without that
/// grant the start runs.
#[test]
fn a_display_socket_in_a_read_only_tmp_stops_the_start_with_a_plain_message() {
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none() || sam_runner::doctor::bwrap_functional(&host).is_err() {
        sam_runner::contracts::skip("bubblewrap is not functional here")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("read-only-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    assert!(
        !Path::new("/tmp/.X11-unix/X99").exists(),
        "this computer uses the display number SAM gives the sandbox"
    );
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join(".config")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    let sam = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let img = root.join("Shown-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Shown");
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
    // A stand-in for the computer's X server: a socket nobody answers. In a
    // folder of its own below the runtime folder of the test's rooted
    // paths, which `Paths::rooted` keeps short: next to the test program
    // the path can pass the 108 characters a socket path may have (in a
    // deep build folder, as a mutation run's copies have). The folder and
    // its socket go when the test ends. The runtime folder is made private,
    // as SAM makes it, because the test needs it before the first start.
    let runtime = sam.paths.runtime_root.clone().unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&runtime)
        .unwrap();
    let x11 = tempfile::tempdir_in(&runtime).unwrap();
    let socket = x11.path().join("X0");
    let _server = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let mut host = sam_runner::testenv::test_host(HostInfo::probe());
    host.sockets.x11 = Some(socket.clone());
    host.sockets.x11_display = Some(":0".into());
    host.sockets.xauthority = None;
    let mut p = PermissionSet::strict_gui();
    p.display.wayland = false;
    p.display.x11 = true;
    let mut e = sam.set_permissions(&id, p).unwrap();
    let opts = LaunchOptions {
        quiet: true,
        owd: Some(home.clone()),
        timeout_secs: Some(60),
        ..Default::default()
    };

    // Control: X11 alone starts and runs.
    let rec = match run(&mut e, &opts, &sam.config, &sam.paths, &host) {
        Ok(rec) => rec,
        Err(e) => panic!("the start with X11 did not run: {e:#}"),
    };
    assert!(rec.success, "{}\n{}", rec.summary, log_of(&rec));
    assert!(log_of(&rec).contains("END=1"), "{}", log_of(&rec));

    // SAM no longer gives an app `/tmp`; a record saved before that still
    // has the grant, and its starts still show it.
    sam.registry()
        .update(&id, |e| {
            e.profile.permissions.filesystem.custom_read = vec!["/tmp".into()];
        })
        .unwrap();
    let mut e = sam.registry().get(&id).unwrap().unwrap();
    assert_eq!(e.profile.permissions.filesystem.custom_read, ["/tmp"]);
    let err = match run(&mut e, &opts, &sam.config, &sam.paths, &host) {
        Ok(rec) => panic!(
            "the start with /tmp read-only ran or failed in Bubblewrap: success {}, {}\n{}",
            rec.success,
            rec.summary,
            log_of(&rec)
        ),
        Err(e) => e,
    };
    let message = format!("{err:#}");
    assert!(
        message.starts_with("SAM did not start Shown: ")
            && message.contains("shows /tmp from this computer read-only")
            && message.contains("/tmp/.X11-unix/X99")
            && message.contains("Take /tmp away"),
        "{message}"
    );
    let kept = sam.registry().get(&id).unwrap().unwrap();
    let last = kept.last_launch.unwrap();
    assert!(
        !last.success && last.summary.contains("/tmp/.X11-unix/X99"),
        "{last:?}"
    );
}
