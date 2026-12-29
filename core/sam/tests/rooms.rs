#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// A box that builds boxes of its own: SAM's own base with the filter for
// inner sandboxes, on the computer's network, in which SAM's Bubblewrap
// builds further boxes, here called rooms. The helper's fence (--fence) lets
// it, and still keeps the box and its rooms from abstract sockets and
// processes outside; the helper's file rules refuse every mount. rooms.toml
// holds the scripts and what they show with the fence and without, so the
// test sees what the fence does. These tests run Bubblewrap, so they run in
// CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};

fn tables() -> BTreeMap<String, BTreeMap<String, String>> {
    toml::from_str(include_str!("rooms.toml")).unwrap()
}

// With the fence alone, rooms can be built in the box, small ones and of its
// whole root, each closed to further user namespaces (--disable-userns) and
// with processes of its own, a room can add the helper's file rules, and the
// box can look into one that waits and read its mounts; neither the box nor
// a room reaches the abstract socket outside. Without a layer both reach it. With the
// helper's file rules, which let it write everywhere here, Bubblewrap fails
// at its first mount.
#[test]
fn a_fenced_box_builds_rooms_and_reaches_no_abstract_socket_outside() {
    let name = format!("sam-rooms-{}", std::process::id());
    let at = SocketAddr::from_abstract_name(&name).unwrap();
    let _listener = UnixListener::bind_addr(&at).unwrap();
    let bwrap = sam::boxes::Bubblewrap::find().unwrap();
    let tables = tables();
    let says = |layer: &String| {
        let (_, host) = common::host("rooms");
        let home = host.home();
        fs::write(home.join("kept"), "kept").unwrap();
        let kind = sam::boxes::Kind::App {
            nested_sandboxes: true,
            x86_32: false,
            network: true,
            all_of_usr: false,
        };
        let inside = common::INSIDE.as_ref();
        let mut b = sam::boxes::base(&bwrap, &host, |_| None, inside, kind).unwrap();
        b.args(["--share-net"]);
        b.place(File::open(home).unwrap().into(), home, true);
        let mut inside = Vec::new();
        if !layer.is_empty() {
            inside = b.helper(File::create("/dev/null").unwrap()).unwrap();
            inside.extend(layer.split(' ').chain(["--"]).map(OsString::from));
        }
        inside.extend(["/bin/sh", "-c", &tables["script"]["box"], "sh"].map(OsString::from));
        inside.extend([bwrap.path().into(), OsString::from(&name)]);
        let out = b.command(inside).output().unwrap();
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
    };
    let layers = tables["box"].keys();
    let said: BTreeMap<_, _> = layers.map(|l| (l.clone(), says(l))).collect();
    assert_eq!(said, tables["box"]);
}

// The fence alone also keeps a program from signalling a process outside,
// where no process namespace hides it.
#[test]
fn the_fence_alone_refuses_a_signal_to_a_process_outside() {
    let (tables, (_, host)) = (tables(), common::host("rooms-signal"));
    let shown = common::shown(&host, &tables["script"]["signal"]);
    assert_eq!(shown, tables["shown"]["signal"]);
}
