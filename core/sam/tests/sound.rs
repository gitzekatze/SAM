#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// SAM's sound relay: it starts only where a PipeWire answers, in a box that
// shows nothing of the person's but that PipeWire's socket and the relay's
// folder, with both layers and no user namespace of its own, and ends when
// the start drops it. The app's box has SDL's silent sound where no relay
// runs, and only there, ALSA's settings where one does, and always those
// of PipeWire's package. What the app can do with the relay, the cases judge
// (core/tests/cases). This test runs
// Bubblewrap and PipeWire, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::{boxes, sound};
use std::fs;
use std::io::Read;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

// The number of the relay's PipeWire below this test's own process.
fn relay() -> Option<String> {
    let all = fs::read_dir("/proc").unwrap().flatten();
    let mut all = all.map(|p| p.file_name().into_string().unwrap());
    all.find(|pid| {
        let args = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        args.starts_with(b"/usr/bin/pipewire\0-c\0/run/sam/")
    })
}

#[test]
fn the_sound_relay_runs_in_a_box_that_shows_nothing_of_the_person() {
    let (root, host) = host("sound");
    let (inside, mine) = (Path::new(INSIDE), root.join("run/start"));
    fs::create_dir(&mine).unwrap();
    let bwrap = boxes::Bubblewrap::find().unwrap();
    // The relay, and whether the app's box has SDL's silent sound, ALSA's
    // settings and PipeWire's.
    let start = |allowed: bool| {
        let mut app = boxes::base(&bwrap, &host, |_| None, inside, false, false, false).unwrap();
        let relay = sound::relay(&mut app, allowed, &host, &bwrap, inside, &mine);
        let app = app.command(["app"]);
        let has = |name: &str| app.get_args().any(|a| a == name);
        let silent = has("SDL_AUDIODRIVER") && has("SDL_AUDIO_DRIVER");
        let settings = ["/etc/alsa", "/usr/share/pipewire"].map(has);
        (relay, silent, settings)
    };
    let silent = |allowed: bool| matches!(start(allowed), (None, true, [false, true]));
    assert!(silent(true), "no PipeWire");
    let pipewire = root.join("run/pipewire-0");
    drop(UnixListener::bind(&pipewire).unwrap());
    assert!(silent(true), "nobody answers");
    fs::remove_file(&pipewire).unwrap();
    let _pipewire = UnixListener::bind(&pipewire).unwrap();
    assert!(silent(false), "without the permission");
    // What a killed start of the same number left is no obstacle.
    fs::create_dir_all(mine.join("sound/native")).unwrap();
    let (held, silent, settings) = start(true);
    let mut held = held.unwrap();
    assert!(!silent, "SDL plays through the relay");
    assert_eq!(settings, [true, true]);
    let args = fs::read(format!("/proc/{}/cmdline", held.child.id())).unwrap();
    let own = args.split(|b| *b == 0).any(|a| a == b"--disable-userns");
    assert!(own, "the relay's box may make user namespaces");
    // The helper reports before it starts the relay.
    let mut said = [0; 64];
    let n = held.end.read(&mut said).unwrap();
    let said = String::from_utf8_lossy(&said[..n]);
    assert!(said.starts_with("landlock full"), "{said}");
    let pid = relay().unwrap();
    let shown = |at: &Path| fs::symlink_metadata(format!("/proc/{pid}/root{}", at.display()));
    let run = PathBuf::from(boxes::runtime_folder());
    let names = |at: &Path| {
        let all = fs::read_dir(format!("/proc/{pid}/root{}", at.display())).unwrap();
        let mut all: Vec<_> = all.map(|e| e.unwrap().file_name()).collect();
        all.sort();
        all
    };
    assert_eq!(names(&run), ["pipewire-0"]);
    assert_eq!(names(Path::new("/run/sam/sound")), ["native"]);
    for hidden in [host.home(), host.runtime(), &root, Path::new("/dev/snd")] {
        assert!(shown(hidden).is_err(), "the relay sees {hidden:?}");
    }
    let read = |file: &str| fs::read_to_string(format!("/proc/{pid}/{file}")).unwrap();
    let devices = read("net/dev");
    let devices: Vec<_> = devices.lines().skip(2).collect();
    assert!(matches!(devices[..], [lo] if lo.trim().starts_with("lo:")));
    let status = read("status");
    for held in ["Seccomp:\t2", "NoNewPrivs:\t1", "CapEff:\t0000000000000000"] {
        assert!(status.contains(held), "{held}: {status}");
    }
    drop(held);
    // The kernel ends the box right after Bubblewrap.
    let ended = |_| {
        std::thread::sleep(std::time::Duration::from_millis(50));
        relay().is_none()
    };
    assert!((0..100).any(ended), "the relay runs on");
}
