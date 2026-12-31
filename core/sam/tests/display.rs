#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The display and the graphics cards an app's box shows: nothing of either
// without its switch, though the session and the computer have all of it,
// and with one exactly what it gives. The compositor is a real one, sway
// without a screen: it keeps its privileged functions from the app's
// socket, and no longer listens there once SAM was killed. The X11 display,
// whose cookies xauth writes and reads, and a compositor that never answers
// are stand-ins, sockets alone, and so are the cards' device nodes and a
// driver's library folder, which `core/ci/cases.sh cards` makes, as CI's
// machines may have none; cards() is tried on a computer made of folders.
// It runs Bubblewrap, so it runs in CI only, never on a desktop. One test
// alone, as it sets this program's variables, and so that no other thread
// holds a program it writes open (ETXTBSY).

mod common;

use sam::record::{AppId, Fingerprint, Record};
use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

// Makes the test's folder, "$1", in which "$2" is the app's folder and "$3"
// its start program: the cookies of two displays here, one of another
// computer and one ("K") for any display of any, and a computer whose
// graphics card lies beside a disk.
const FOLDER: &str = r#"set -e; rm -rf "$1"; mkdir -p "$2/app"
cd "$2/app"; printf %s "$3" > AppRun; chmod +x AppRun; cd "$1"; mkdir run
for d in :7 :8 192.0.2.1:7; do xauth -f home/.Xauthority add $d . 0${d#*:}; done
echo ffff 0000 0000 0001 4b 0001 09 | xauth -f home/.Xauthority nmerge -
mkdir -p sys/devices/gpu/card0 sys/devices/disk sys/class/drm sys/dev/char sys/module/nvidia sys/bus/pci/devices
cd sys/class/drm; ln -s .. ../../devices/gpu/card0/device; ln -s ../../devices/gpu/card0 .; cd ../../dev/char; ln -s ../../devices/* .
cd ../../bus/pci/devices; ln -s ../../../devices/* .
"#;

// The app: what it finds, given the computer's IPC namespace; with a
// second argument it stays. Handed the compositor that never answers, it
// ends after 30 seconds, so that the test fails instead of waiting on.
const APP: &str = r#"#!/bin/sh
env | grep -E 'DISPLAY|QT_|SDL_VIDEO|XAUTHORITY|SESSION_TYPE' | sort
cd "$XDG_RUNTIME_DIR" && ls -d /dev/dri /dev/nvidia* /opt/* /tmp/.X11-unix/* * 2>/dev/null
cat /dev/dri/sam-test /dev/nvidia-sam-test 2>/dev/null && echo nodes open
[ "$(readlink /proc/self/ns/ipc)" = "$1" ] && echo shared IPC
[ "$XAUTHORITY" ] && xauth -i list 2>/dev/null | grep -o ':.*'
[ "$WAYLAND_DISPLAY" ] && timeout 30 wayland-info | grep -o "interface: '[^']*'"
[ "$2" ] && sleep 120
"#;

// Waits until `done`, a minute at most.
#[track_caller]
fn wait(done: impl Fn() -> bool) {
    let mut tries = 0..600;
    while !done() {
        tries.next().unwrap();
        sleep(Duration::from_millis(100));
    }
}

#[test]
fn an_app_gets_a_display_and_graphics_cards_only_by_their_switches() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("display");
    let [home, run, appimage] = ["home", "run", "App.AppImage"].map(|n| root.join(n));
    let id = AppId::new("app").unwrap();
    let folder = id.folder(&home);
    let mut made = Command::new("sh");
    made.args(["-c", FOLDER, "sh"])
        .args([&root, &folder])
        .arg(APP);
    assert!(made.status().unwrap().success());
    // Of /sys first, each card's own folder with what leads there.
    let want = [
        "devices/gpu",
        "bus/pci/devices/gpu",
        "class/drm/card0",
        "dev/char/gpu",
        "module/nvidia",
    ];
    let want = want.map(|p| root.join("sys").join(p));
    assert_eq!(sam::display::cards(&root)[..5], want);

    // An AppImage that is gone, so its fingerprint is never compared.
    let fingerprint = Fingerprint::of(&fs::metadata(&root).unwrap());
    let record = Record {
        format: 1,
        check: String::new(),
        id,
        appimage,
        fingerprint,
        x86_32: false,
        terminal: false,
        own_names: Default::default(),
        granted: vec!["/opt/sam-granted".into()],
        name: Default::default(),
        adding: false,
        proposed: Default::default(),
        changed: Default::default(),
        removed: false,
    };
    let _x11 = common::x_server(7);
    let _hangs = UnixListener::bind(run.join("hangs")).unwrap();
    std::env::set_var("HOME", home);
    std::env::set_var("XDG_RUNTIME_DIR", &run);
    std::env::set_var("DISPLAY", ":7.0");
    std::env::remove_var("XAUTHORITY");
    // sway ends with this test, also one that failed.
    let mut sway = Command::new("setpriv");
    sway.args(["--pdeathsig", "KILL", "sway", "--config", "/dev/null"]);
    let sway = sway
        .env("WLR_BACKENDS", "headless")
        .env("WLR_RENDERER", "pixman");
    let mut sway = sway.spawn().unwrap();
    wait(|| run.join("wayland-1").exists());

    let start = |switch: &str, compositor: &str, stay: Option<&str>| {
        let permissions = format!("format = 1\n[desktop]\n{switch}\n");
        record.write(&folder, &permissions).unwrap();
        fs::write(folder.join("permissions.toml"), permissions).unwrap();
        let mut sam = Command::new(env!("CARGO_BIN_EXE_sam-jail"));
        sam.args(["run", "app", "--"])
            .arg(fs::read_link("/proc/self/ns/ipc").unwrap());
        sam.args(stay).env("WAYLAND_DISPLAY", compositor);
        sam
    };
    let seen = |switch: &str, compositor: &str| {
        let out = start(switch, compositor, None).output().unwrap();
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };

    let nothing = "QT_QPA_PLATFORM=offscreen\nXDG_SESSION_TYPE=tty\n/opt/app\n";
    assert_eq!(seen("", "wayland-1"), nothing);
    let both = format!(
        "DISPLAY=:99\nXAUTHORITY={}/Xauthority\nXDG_SESSION_TYPE=x11\n/dev/dri\n\
         /dev/nvidia-sam-test\n/opt/app\n/opt/sam-granted\n/opt/sam-holds\n/opt/sam-test\n\
         /tmp/.X11-unix/X99\nXauthority\nnodes open\nshared IPC\n\
         :99  MIT-MAGIC-COOKIE-1  07\n:99  K  09\n",
        sam::boxes::runtime_folder(),
    );
    let granted = "x11 = true\ngpu = true\n[files]\n\
                   extra_folders = [{ path = '/opt/sam-granted', access = 'read-only' }]";
    assert_eq!(seen(granted, "wayland-1"), both);
    // With both displays Qt and SDL choose by themselves.
    let found = seen("wayland = true\nx11 = true", "wayland-1");
    let two = "DISPLAY=:99\nWAYLAND_DISPLAY=wayland-0\nXAUTHORITY=";
    assert!(found.starts_with(two), "{found}");
    let found = seen("wayland = true", "hangs");
    assert!(found.contains("no answer within 10 seconds"), "{found}");

    let found = seen("wayland = true", "gone");
    assert!(found.contains("switch desktop.x11"), "{found}");

    // Beside Wayland, X11 whose display is not there; SAM's errors hold what
    // the Wayland library says of its requests.
    std::env::set_var("DISPLAY", ":6");
    let mut both = start("wayland = true\nx11 = true", "wayland-1", None);
    let both = both.env("WAYLAND_DEBUG", "client").output().unwrap();
    let [found, said] = [both.stdout, both.stderr].map(|o| String::from_utf8(o).unwrap());
    let told = [
        "no X11 display",
        "set_sandbox_engine(Some(\"io.github.gitzekatze.SAM\"))",
        "set_app_id(Some(\"sam-app\"))",
        "set_instance_id(",
    ];
    assert_eq!(told.map(|t| said.contains(t)), [true; 4], "{said}");
    let wayland = "QT_QPA_PLATFORM=wayland\nSDL_VIDEODRIVER=wayland\n\
                   WAYLAND_DISPLAY=wayland-0\nXDG_SESSION_TYPE=wayland\n\
                   /opt/app\nwayland-0\ninterface: ";
    assert!(
        found.starts_with(wayland) && found.contains("'wl_compositor'"),
        "{found}"
    );
    // What the compositor keeps from the app: the clipboard in the background,
    // the screen, typing and pointing for the person, the other windows, and
    // security contexts. It offers each of them outside the box, or its absence
    // inside would show nothing. sway offers the two in NEW from 1.11 on: with
    // the 1.10 of Debian 13 they are missing outside too, which is demanded, so
    // there the older protocols for the same alone show that SAM's part works.
    const KEPT: [&str; 10] = [
        "'zwlr_data_control_manager",
        "'ext_data_control_manager",
        "'zwlr_screencopy_manager",
        "'zwlr_export_dmabuf_manager",
        "'ext_image_copy_capture_manager",
        "'zwp_virtual_keyboard_manager",
        "'zwlr_virtual_pointer_manager",
        "'zwlr_foreign_toplevel_manager",
        "'ext_foreign_toplevel_list",
        "'wp_security_context_manager",
    ];
    const NEW: [&str; 2] = [KEPT[1], KEPT[4]];
    let says = |program: &str, args: &[&str]| {
        let mut command = Command::new(program);
        let out = command.args(args).env("WAYLAND_DISPLAY", "wayland-1");
        String::from_utf8(out.output().unwrap().stdout).unwrap()
    };
    let version = says("sway", &["--version"]);
    let offered = says("timeout", &["30", "wayland-info"]);
    for kept in KEPT {
        let outside = !(NEW.contains(&kept) && version.starts_with("sway version 1.10"));
        assert_eq!(
            [offered.contains(kept), found.contains(kept)],
            [outside, false],
            "{kept}, outside and inside, with {version}{offered}\nand inside:\n{found}"
        );
    }
    // To another start the app's socket is a compositor without security
    // contexts, as sway keeps them from whoever connects there.
    let mut running = start("wayland = true", "wayland-1", Some("stay"));
    let mut running = running.spawn().unwrap();
    let socket = format!("{}/sam-jail/app/{}/wayland-0", run.display(), running.id());
    wait(|| UnixStream::connect(&socket).is_ok());
    let found = seen("wayland = true", &socket);
    assert!(
        found.starts_with(wayland) && found.contains("does not support"),
        "{found}"
    );
    running.kill().unwrap();
    running.wait().unwrap();
    wait(|| UnixStream::connect(&socket).is_err());
    // The killed start left its folder, with the socket, and no other did.
    assert!(Path::new(&socket).exists());
    assert_eq!(fs::read_dir(run.join("sam-jail/app")).unwrap().count(), 1);
    sway.kill().unwrap();
    sway.wait().unwrap();
}
