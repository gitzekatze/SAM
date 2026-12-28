#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The game controllers that an app's box shows, on every system, with other
// devices of the computer in their place: which SAM gives the app and why not
// the others, and that the app can change nothing there and no sandbox of its
// own shows them. pads.toml holds the script and what it shows. Then what goes
// and comes while an app runs. All run Bubblewrap or make namespaces, so they
// run in CI only, never on a desktop. Real devices, and what the kernel does
// once one goes, are in uinput.py.

mod common;

use sam::boxes::identity;
use sam::pads::Pad;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn an_app_gets_the_game_controllers_alone() {
    let (_, host) = common::host("pads");
    common::shell(&host, "pads", "format = 1\ndevices.game_controllers = true");
    common::shell(&host, "off", "format = 1");
    let test: BTreeMap<String, String> = toml::from_str(include_str!("pads.toml")).unwrap();
    assert_eq!(common::shown(&host, &test["script"]), test["shown"]);
}

// While an app runs, SAM takes out a controller that goes, so that nothing that
// the app kept of it opens it, and puts in one that comes, but no keyboard
// (stand_ins() of uinput.py, which says what it tries).
#[test]
fn controllers_go_and_come_while_an_app_runs() {
    let (_, host) = common::host("later");
    let may = "format = 1\ndevices.game_controllers = true\nengine.nested_sandboxes = true";
    common::shell(&host, "later", may);
    let script = concat!(
        "exec timeout 300 python3 -I '",
        env!("CARGO_MANIFEST_DIR"),
        "/tests/uinput.py' stand-ins \"$0\""
    );
    let shown = common::shown(&host, script);
    assert!(shown.ends_with("all as it must be\n"), "{shown}");
}

// SAM lays a node into the mounts of another process only where the node is the
// one it chose, and the place there is the empty file it made for it. That
// process is a shell in a mount namespace of its own, where the folder `own`
// lies at `real`, and it tells what the place holds. A file stands for the
// node.
#[test]
fn a_node_goes_only_where_it_and_its_place_are_the_ones_meant() {
    let (root, _) = common::host("pads-in");
    let [real, own, other] = ["real", "own", "other"].map(|name| root.join(name));
    for folder in [&real, &own, &other] {
        fs::create_dir(folder).unwrap();
    }
    let at = real.join("event0");
    fs::write(&at, "the node").unwrap();
    let script = r#"mount --bind "$1" "$0"
        while read -r _; do echo "holds: $(cat "$0/event0")"; done"#;
    let mut shell = Command::new("/usr/bin/unshare")
        .args(["-Urm", "/bin/sh", "-c", script])
        .args([&real, &own])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut asks, answers) = (shell.stdin.take().unwrap(), shell.stdout.take().unwrap());
    let mut answers = BufReader::new(answers).lines();
    let mut there = || {
        writeln!(asks).unwrap();
        answers.next().unwrap().unwrap()
    };
    // Once it answers, its mounts are there.
    assert_eq!(there(), "holds: ");
    let id = identity(&File::open(&at).unwrap()).unwrap().0;
    let mut put = |id, folder: &Path| {
        let (at, called) = (at.clone(), String::new());
        let space = File::open(format!("/proc/{}/ns/mnt", shell.id())).unwrap();
        let put = Pad { at, id, called }.put(&space, &folder.join("event0"));
        (put.map_err(|e| e.raw_os_error().unwrap()), there())
    };
    let nothing = String::from("holds: ");
    assert_eq!(
        put((id.0, id.1 + 1), &own),
        (Err(libc::ENODEV), nothing.clone())
    );
    assert_eq!(put(id, &other), (Err(libc::ESTALE), nothing));
    fs::remove_file(own.join("event0")).unwrap();
    assert_eq!(put(id, &own), (Ok(()), "holds: the node".into()));
    drop(asks);
    shell.wait().unwrap();
}
