#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// SAM's sound relay: it starts only where a PipeWire answers, for which SAM
// waits 5 seconds at most, also when asked to close, in a box that shows
// nothing of the person's but that PipeWire's socket and the relay's
// folder, with both layers and no user namespace of its own, and ends when
// the start drops it. The app's box has SDL's silent sound where no relay
// runs, and only there, ALSA's settings where one does, and always those
// of PipeWire's package. What the app can do with the relay, the cases judge
// (core/tests/cases). This test runs
// Bubblewrap and PipeWire, so it runs in CI only, never on a desktop.

mod common;

use common::{host, INSIDE};
use sam::record::{AppId, Fingerprint, Record};
use sam::{boxes, sound};
use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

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
        let kind = boxes::Kind::App {
            nested_sandboxes: false,
            x86_32: false,
            network: false,
            all_of_usr: false,
        };
        let mut app = boxes::base(&bwrap, &host, |_| None, inside, kind).unwrap();
        let tell = &mut |_: &str| ();
        let relay = sound::relay(&mut app, allowed, &host, &bwrap, inside, &mine, tell);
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
    // One that hangs, its queue, here of one connection, full. It goes after
    // 40 seconds, so that a start without a limit fails this test instead of
    // waiting on; SAM's limit is 5 seconds.
    let hangs = UnixListener::bind(&pipewire).unwrap();
    // SAFETY: listen only sets how long the queue of `hangs` is.
    assert_eq!(unsafe { libc::listen(hangs.as_raw_fd(), 0) }, 0);
    let _queued = UnixStream::connect(&pipewire).unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(40));
        drop(hangs);
    });
    let limited = |begun: Instant| (5..10).contains(&begun.elapsed().as_secs());
    let begun = Instant::now();
    assert!(silent(true) && limited(begun), "PipeWire hangs");
    // Nor does a start wait on that is asked to close meanwhile: it ends at
    // the same limit, and its app, which has no start program, never runs.
    // While SAM still reads the AppImage, here one of 4 TiB, nearly all of it
    // a hole, it ends within 15 seconds, long before it could have read it.
    let id = AppId::new("app").unwrap();
    let folder = id.folder(host.home());
    fs::create_dir_all(folder.join("app")).unwrap();
    let permissions = "format = 1\ndesktop = { sound = true }\n";
    fs::write(folder.join("permissions.toml"), permissions).unwrap();
    let large = root.join("large");
    let mut fingerprint = Fingerprint::of(&fs::metadata(&root).unwrap());
    fingerprint.size = 1 << 42;
    fs::write(&large, common::appimage("")).unwrap();
    let hole = fs::File::options().append(true).open(&large).unwrap();
    hole.set_len(1 << 42).unwrap();
    let record = Record {
        format: 1,
        check: String::new(),
        id,
        appimage: large.clone(),
        fingerprint,
        x86_32: false,
        terminal: false,
        own_names: Default::default(),
        granted: Default::default(),
        name: Default::default(),
        adding: false,
        proposed: Default::default(),
        changed: Default::default(),
        removed: false,
    };
    record.write(&folder, permissions).unwrap();
    // SIGTERM after 2 seconds, and SIGKILL 15 seconds later.
    let mut sam = Command::new("timeout");
    sam.args("--preserve-status -k 15 2".split(' '));
    sam.args([env!("CARGO_BIN_EXE_sam-jail"), "run", "app"]);
    sam.env("HOME", host.home());
    sam.env("XDG_RUNTIME_DIR", host.runtime());
    let mut closed = || sam.status().unwrap().code() == Some(143);
    assert!(closed(), "SAM reads on");
    fs::remove_file(&large).unwrap();
    let begun = Instant::now();
    assert!(closed() && limited(begun), "asked to close meanwhile");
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
        std::thread::sleep(Duration::from_millis(50));
        relay().is_none()
    };
    assert!((0..100).any(ended), "the relay runs on");
}
