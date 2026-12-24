//! What the attack cases of core/tests cannot show of today's sound: SAM's
//! relay is held in a sandbox of its own, which shows neither the home nor
//! SAM's folders; and only when the person allowed sound without the relay, a
//! permission the cases do not have, does the app get the sound server's
//! own connection, over which it loads a module into it (audit S-F1), with
//! a warning. That the app plays through the relay, loads no module and
//! gets no sound where the relay cannot run, the cases prove
//! (core/tests/cases/desktop-*-sound-*.toml), but only with PipeWire 1.2 or
//! newer. Not proven is what holds with an older one (Ubuntu 24.04), which
//! ignores the relay's setting: that a module the app asks for there loads
//! into the relay, not into the person's sound server.
//!
//! In its own file because it sets `HOME` and starts a sound server for the
//! test process.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sam_core::permissions::*;
use sam_core::{HostInfo, Paths};
use sam_intake::testkit::{build, FixtureSpec};
use sam_runner::launch::{run, LaunchOptions};
use sam_runner::ops::{AddOptions, Sam};

const ATTACK: &str = r#"#!/bin/sh
pactl info >/dev/null 2>&1 && echo SOUND=yes || echo SOUND=no
if pactl load-module module-null-sink sink_name=sam_attack >/dev/null 2>&1; then echo LOAD=done; else echo LOAD=refused; fi
echo END=1
"#;

/// The private sound servers, ended with the test.
struct Servers(Vec<Child>);
impl Drop for Servers {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn wait_for(path: &Path) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Modules named `sam_attack` loaded into the private sound server.
fn attack_modules(run: &Path) -> usize {
    let out = Command::new("pactl")
        .args([
            "-s",
            &format!("unix:{}", run.join("pulse/native").display()),
        ])
        .args(["list", "short", "modules"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains("sam_attack"))
        .count()
}

#[test]
fn only_sound_without_the_relay_reaches_the_sound_server_and_warns() {
    let host = HostInfo::probe();
    if host.tools.bwrap.is_none() || sam_runner::doctor::bwrap_functional(&host).is_err() {
        sam_runner::contracts::skip("bubblewrap is not functional here")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let have = |p: &str| {
        Command::new(p)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    };
    if !(have("pipewire") && have("pipewire-pulse") && have("pactl")) {
        sam_runner::contracts::skip("PipeWire, its PulseAudio server or pactl is not installed")
            .unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    sam_runner::testenv::isolate_this_process(root);
    let home = root.join("home/tester");
    fs::create_dir_all(home.join(".config")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
    std::env::set_var("XDG_DATA_HOME", home.join(".local/share"));
    std::env::set_var("XDG_STATE_HOME", home.join(".local/state"));
    std::env::remove_var("PIPEWIRE_REMOTE");
    std::env::remove_var("PULSE_SERVER");
    let run_dir = std::path::PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());

    // A private PipeWire and its PulseAudio server, in the test's own
    // runtime folder (never the person's).
    let quiet = |p: &str| {
        Command::new(p)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut servers = Servers(vec![quiet("pipewire")]);
    assert!(
        wait_for(&run_dir.join("pipewire-0")),
        "private PipeWire runs"
    );
    servers.0.push(quiet("pipewire-pulse"));
    assert!(
        wait_for(&run_dir.join("pulse/native")),
        "private PulseAudio server runs"
    );

    let img = root.join("Sound-1.0-x86_64.AppImage");
    let mut spec = FixtureSpec::hello("Sound");
    spec.apprun = ATTACK.into();
    build(&img, &spec).unwrap();
    let app = Sam::with_paths(Paths::rooted(&root.join("samroot"))).unwrap();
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
    // The relay is held in its own sandbox: what it may load sees none of
    // the home, nor SAM's folders.
    let probed = HostInfo::probe();
    let relay =
        sam_runner::sound_relay::SoundRelay::start(&probed, &run_dir.join("relay-check")).unwrap();
    assert!(relay.contained(&home), "the relay cannot see the home");
    assert!(relay.contained(&root.join("samroot")), "nor SAM's folders");
    drop(relay);

    // Sound without the relay, allowed by the person, where the relay cannot
    // run: the app reaches the sound server itself, so the module loads, and
    // the start warns.
    let mut p = PermissionSet::strict_gui();
    p.audio.enabled = true;
    p.audio.direct = true;
    let mut e = app.set_permissions(&id, p).unwrap();
    // The desktop stays out; the sound sockets are the test's own.
    let mut h = sam_runner::testenv::test_host(probed.clone());
    h.sockets.pipewire = probed.sockets.pipewire.clone();
    h.sockets.pulse = probed.sockets.pulse.clone();
    for s in [&h.sockets.pipewire, &h.sockets.pulse] {
        assert!(
            s.as_ref().is_some_and(|s| s.starts_with(&run_dir)),
            "the private sound server: {s:?}"
        );
    }
    h.tools.pipewire = None;
    let rec = run(
        &mut e,
        &LaunchOptions {
            quiet: true,
            owd: Some(home.clone()),
            ..Default::default()
        },
        &app.config,
        &app.paths,
        &h,
    )
    .unwrap();
    let log = fs::read_to_string(rec.log_file.unwrap()).unwrap();
    for said in ["SOUND=yes", "LOAD=done", "END=1"] {
        assert!(log.lines().any(|l| l == said), "{said}: {log}");
    }
    assert_eq!(attack_modules(&run_dir), 1, "the module is loaded");
    assert!(log.contains("sound-without-relay"), "{log}");
    drop(servers);
}
