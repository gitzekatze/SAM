//! An extra socket in a folder the app may write cannot be turned into a
//! way to another socket, attacked from inside a real sandbox (review
//! 2026-11-23, SB-4): while the listed program is not running (no socket,
//! so nothing is bound there), the app puts a link in its place to a
//! socket in the real home (here a stand-in for a password manager's
//! agent), and at the next start SAM bound whatever the link named.
//! Newer Bubblewrap versions refuse to mount on a link, so there the start
//! failed instead; older ones followed it. Now SAM leaves such a socket
//! out with a note, and the app starts without it.
//!
//! The control: before the swap, the app reaches the listed socket, so a
//! connection through the link would have been seen.
//!
//! A link you list that leads to a key agent (here GnuPG's) is left out
//! at the start as well: what the app would get is rated, not the name it
//! was listed by (owner decision 11 of 2026-11-23). The control: listed by
//! its real name, the agent is reached.
//!
//! A socket listed in a folder the app cannot change, swapped by another
//! program for another program's socket while the start is prepared, ends
//! the start before the app runs: SAM's helper checks it like every place
//! SAM binds.
//!
//! In its own file because it sets `HOME` for the test process; the tests
//! take turns.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Mutex;

use sam_core::permissions::*;
use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureFile, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

/// `connect`: connect to the listed socket and say whether it worked.
/// `swap`: put a link where the listed socket was, to the agent's socket in
/// the real home (relative, so it leads there on the host).
const PROBE_PY: &str = r#"
import os, socket
listed = os.environ["SAM_TEST_LISTED"]
if os.environ.get("SAM_TEST_STEP") == "swap":
    os.symlink(os.environ["SAM_TEST_LINK"], listed)
    print("SWAPPED=" + os.readlink(listed))
else:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(listed); s.sendall(b"pwned"); print("CONNECT=ok")
    except OSError as e:
        print("CONNECT=" + str(e.errno))
print("END=1")
"#;

const APPRUN: &str = "#!/bin/sh\nexec python3 \"$APPDIR/usr/bin/probe.py\"\n";

/// Each test sets `HOME` for the process: they take turns.
static TURN: Mutex<()> = Mutex::new(());

fn parse(log: &Path) -> HashMap<String, String> {
    fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Whether anyone connected to `l` (it does not wait).
fn was_reached(l: &UnixListener) -> bool {
    l.set_nonblocking(true).unwrap();
    l.accept().is_ok()
}

#[test]
fn an_app_cannot_turn_its_extra_socket_into_a_link_to_another_one() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none()
        || sam_runner::doctor::bwrap_functional(&host).is_err()
        || sam_core::util::which("python3").is_none()
    {
        sam_runner::contracts::skip("bubblewrap is not functional here, or python3 is missing")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("home/tester");
    let shared = home.join("Shared");
    fs::create_dir_all(&shared).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    // The listed socket, in a folder the app may write, and a socket in
    // the real home that the app must never reach. Inside the sandbox the
    // home is the app's private one, so a link to `../agent.sock` leads
    // there (where Bubblewrap can make a place for a bind).
    let listed = shared.join("app.sock");
    let listed_l = UnixListener::bind(&listed).unwrap();
    let agent = home.join("agent.sock");
    let agent_l = UnixListener::bind(&agent).unwrap();

    let img = root.join("Links-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Links");
    spec.apprun = APPRUN.into();
    spec.host_binary = None;
    spec.files.push(FixtureFile {
        path: "usr/bin/probe.py".into(),
        data: PROBE_PY.as_bytes().to_vec(),
        mode: 0o644,
    });
    build(&img, &spec).unwrap();
    let app = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let id = app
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
    let test_host = sam_runner::testenv::test_host(HostInfo::probe());
    let start = |step: &str| {
        let mut p = PermissionSet::strict_gui();
        p.filesystem.custom_write = vec![shared.display().to_string()];
        p.sockets.custom = vec![listed.display().to_string()];
        for (k, v) in [
            ("SAM_TEST_STEP", step.to_string()),
            ("SAM_TEST_LISTED", listed.display().to_string()),
            ("SAM_TEST_LINK", "../agent.sock".to_string()),
        ] {
            p.environment.set.insert(k.into(), v);
        }
        let mut e = app.set_permissions(&id, p).unwrap();
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                ..Default::default()
            },
            &app.config,
            &app.paths,
            &test_host,
        )
        .unwrap();
        let log = rec.log_file.clone().unwrap();
        let r = parse(&log);
        assert_eq!(
            r.get("END").map(String::as_str),
            Some("1"),
            "{step}: the probe did not finish: {}\n{}",
            rec.summary,
            fs::read_to_string(&log).unwrap_or_default()
        );
        r
    };

    // Control: the listed socket is reached while it is one.
    let r = start("connect");
    assert_eq!(r["CONNECT"], "ok", "the listed socket is passed in");
    assert!(
        was_reached(&listed_l),
        "the listed socket's program was reached"
    );
    assert!(!was_reached(&agent_l));

    // The listed program stops (its socket goes), the app puts a link in
    // its place, and starts again.
    drop(listed_l);
    fs::remove_file(&listed).unwrap();
    let r = start("swap");
    assert_eq!(r["SWAPPED"], "../agent.sock");
    assert!(fs::symlink_metadata(&listed)
        .unwrap()
        .file_type()
        .is_symlink());
    let r = start("connect");
    assert_ne!(
        r["CONNECT"], "ok",
        "the app reached a socket through its link"
    );
    assert!(
        !was_reached(&agent_l),
        "the socket in the real home was reached through the app's link"
    );

    // A link listed by you, in a folder the app cannot change, that leads
    // to GnuPG's agent.
    fs::create_dir_all(home.join("gpg")).unwrap();
    fs::create_dir_all(home.join("links")).unwrap();
    let gpg = home.join("gpg/S.gpg-agent");
    let gpg_l = UnixListener::bind(&gpg).unwrap();
    let gpg_link = home.join("links/helper.sock");
    std::os::unix::fs::symlink(&gpg, &gpg_link).unwrap();
    let start_listing = |sock: &Path| {
        let mut p = PermissionSet::strict_gui();
        p.sockets.custom = vec![sock.display().to_string()];
        for (k, v) in [
            ("SAM_TEST_STEP", "connect".to_string()),
            ("SAM_TEST_LISTED", sock.display().to_string()),
        ] {
            p.environment.set.insert(k.into(), v);
        }
        let mut e = app.set_permissions(&id, p).unwrap();
        let rec = run(
            &mut e,
            &LaunchOptions {
                quiet: true,
                ..Default::default()
            },
            &app.config,
            &app.paths,
            &test_host,
        )
        .unwrap();
        let log = rec.log_file.clone().unwrap();
        let r = parse(&log);
        assert_eq!(
            r.get("END").map(String::as_str),
            Some("1"),
            "{}: the probe did not finish: {}\n{}",
            sock.display(),
            rec.summary,
            fs::read_to_string(&log).unwrap_or_default()
        );
        r
    };
    // Control: listed by its real name, the agent is passed in.
    let r = start_listing(&gpg);
    assert_eq!(r["CONNECT"], "ok", "the agent listed by its real name");
    assert!(was_reached(&gpg_l), "the agent was reached");
    let r = start_listing(&gpg_link);
    assert_ne!(
        r["CONNECT"], "ok",
        "the app reached GnuPG's agent through a link listed under another name"
    );
    assert!(
        !was_reached(&gpg_l),
        "GnuPG's agent was reached through a link listed under another name"
    );
}

/// An extra socket listed in a folder the app cannot change (here `~/run`,
/// which the app is not shown) is checked like every place SAM binds:
/// another program with its own access to that folder swaps it for
/// another program's socket (here a stand-in for a password manager's
/// agent, moved to the listed name) after SAM looked at it and before
/// Bubblewrap mounts it. The app would talk to that agent at the name it
/// was given. SAM's helper ends the start before the app runs, naming the
/// socket, and the agent is never reached. The control, through the same
/// stand-in Bubblewrap without the swap, reaches the listed socket. The
/// stand-in makes the swap right before the computer's own Bubblewrap
/// builds the app's sandbox, every time.
#[test]
fn an_extra_socket_swapped_for_another_programs_socket_is_refused() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let host = HostInfo::probe();
    let real_bwrap = match &host.tools.bwrap {
        Some(t)
            if sam_runner::doctor::bwrap_functional(&host).is_ok()
                && sam_core::util::which("python3").is_some() =>
        {
            t.clone()
        }
        _ => {
            sam_runner::contracts::skip("bubblewrap is not functional here, or python3 is missing")
                .unwrap_or_else(|e| panic!("{e}"));
            return;
        }
    };
    let _contracts =
        sam_runner::contracts::guard(&["bwrap-core"]).unwrap_or_else(|e| panic!("{e}"));
    // In the build folder's own folder for tests, with short names: a
    // socket's path must stay below 108 bytes, whatever folder the build
    // lies in, and never below /tmp, where SAM treats a place as one where
    // programs outside listen.
    let tmp = tempfile::Builder::new()
        .prefix("ss")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    assert!(!root.starts_with("/tmp"), "{}", root.display());
    sam_runner::testenv::isolate_this_process(&root);
    let home = root.join("h");
    fs::create_dir_all(home.join("run")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    let listed = home.join("run/app.sock");
    let agent = root.join("agent.sock");
    for socket in [&listed, &agent] {
        assert!(
            socket.as_os_str().len() < 100,
            "the build folder lies too deep for a socket's path (at most 107 bytes): {}",
            socket.display()
        );
    }
    let listed_l = UnixListener::bind(&listed).unwrap();
    let agent_l = UnixListener::bind(&agent).unwrap();

    let img = root.join("Swapped-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Swapped");
    spec.apprun = APPRUN.into();
    spec.host_binary = None;
    spec.files.push(FixtureFile {
        path: "usr/bin/probe.py".into(),
        data: PROBE_PY.as_bytes().to_vec(),
        mode: 0o644,
    });
    build(&img, &spec).unwrap();
    let app = Sam::with_paths(Paths::rooted(&root.join("sam"))).unwrap();
    let id = app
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
    let mut p = PermissionSet::strict_gui();
    p.sockets.custom = vec![listed.display().to_string()];
    for (k, v) in [
        ("SAM_TEST_STEP", "connect".to_string()),
        ("SAM_TEST_LISTED", listed.display().to_string()),
    ] {
        p.environment.set.insert(k.into(), v);
    }
    let mut e = app.set_permissions(&id, p).unwrap();
    // A stand-in Bubblewrap that runs `swap` right before the computer's
    // own builds the app's sandbox (SAM's start passes its status channel
    // first), and for nothing else SAM asks Bubblewrap.
    let start = |e: &mut sam_core::AppEntry, name: &str, swap: &str| {
        let at = root.join(name);
        fs::write(
            &at,
            format!(
                "#!/bin/sh\nif [ \"$1\" = --json-status-fd ]; then\n{swap}\nfi\nexec {} \"$@\"\n",
                real_bwrap.path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).unwrap();
        let mut host = sam_runner::testenv::test_host(HostInfo::probe());
        host.tools.bwrap = Some(sam_core::host::Tool {
            path: at,
            version: real_bwrap.version.clone(),
        });
        run(
            e,
            &LaunchOptions {
                quiet: true,
                ..Default::default()
            },
            &app.config,
            &app.paths,
            &host,
        )
    };

    let rec = start(&mut e, "bwrap-still", ":").unwrap();
    let r = parse(rec.log_file.as_ref().unwrap());
    assert_eq!(
        r.get("CONNECT").map(String::as_str),
        Some("ok"),
        "control: the listed socket is passed in: {}\n{}",
        rec.summary,
        fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap_or_default()
    );
    assert!(
        was_reached(&listed_l),
        "control: the listed socket's program"
    );
    assert!(!was_reached(&agent_l));

    let swap = format!(
        "mv {l} {l}.away && mv {a} {l}",
        l = listed.display(),
        a = agent.display()
    );
    let err = match start(&mut e, "bwrap-swaps", &swap) {
        Ok(rec) => panic!(
            "the start was not stopped: {}\n{}",
            rec.summary,
            fs::read_to_string(rec.log_file.as_ref().unwrap()).unwrap_or_default()
        ),
        Err(err) => err,
    };
    let mut failures = Vec::new();
    if fs::symlink_metadata(&agent).is_ok()
        || fs::symlink_metadata(home.join("run/app.sock.away")).is_err()
    {
        failures.push("the swap did not take place".to_string());
    }
    if was_reached(&agent_l) {
        failures.push("the other program's socket was reached at the listed name".into());
    }
    if sam_core::error::code_of(&err) != Some(sam_runner::launch::PLACE_CHANGED) {
        failures.push(format!("the ending has its own code: {err:#}"));
    }
    let message = format!("{err:#}");
    for words in ["~/run/app.sock", "SAM chose for this start", "Try again."] {
        if !message.contains(words) {
            failures.push(format!("the ending does not say {words:?}: {message}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
