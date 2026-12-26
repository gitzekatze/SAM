#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The first program of a room (src/room.rs), which the build makes. Each row
// of room.toml starts it in a box of SAM's, which stands in for a room, so
// Bubblewrap loads SAM's filter as it does there, with an order and a
// request. These tests run Bubblewrap, so they run in CI only, never on a
// desktop.

mod common;

use sam::boxes::{self, Bubblewrap, Kind};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::process::Command;

// `before` makes the files of each row, from its home. A row is the box's
// filter ("strict", or "nested" where it lets inner sandboxes be built), the
// order and the program's part of the request, a line for each entry, and
// what is shown: the exit code, the report, and what the room prints.
#[derive(serde::Deserialize)]
struct Rows {
    before: String,
    rows: BTreeMap<String, [String; 4]>,
}

fn program() -> Vec<u8> {
    let made = option_env!("OUT_DIR").unwrap_or_default();
    fs::read(format!("{made}/sam-room")).unwrap()
}

// It names no loader, which a room could replace; SAM's other helper does,
// so this sees one.
#[test]
fn the_first_program_of_a_room_needs_no_loader() {
    let loader = |p: &[u8]| goblin::elf::Elf::parse(p).unwrap().interpreter.is_some();
    assert!(loader(&fs::read(common::INSIDE).unwrap()));
    assert!(!loader(&program()));
}

#[test]
fn a_room_starts_its_program_behind_every_layer_or_ends_with_1() {
    let (program, bwrap) = (program(), Bubblewrap::find().unwrap());
    let Rows { before, rows } = toml::from_str(include_str!("room.toml")).unwrap();
    let at = SocketAddr::from_abstract_name("sam-test-room").unwrap();
    let _listener = UnixListener::bind_addr(&at).unwrap();
    let shown = rows.iter().map(|(name, [filter, order, request, _])| {
        let (root, host) = common::host(&format!("room-{name}"));
        let home = host.home();
        let made = Command::new("/bin/sh")
            .args(["-ec", &before])
            .current_dir(home)
            .status();
        assert!(made.unwrap().success());
        let kind = Kind::App {
            nested_sandboxes: filter == "nested",
            x86_32: false,
            network: true,
        };
        let mut b = boxes::base(&bwrap, &host, |_| None, common::INSIDE.as_ref(), kind).unwrap();
        b.args(["--share-net"]);
        b.place(File::open(home).unwrap().into(), home, true);
        b.data("/.sam-room", "0555", &program).unwrap();
        let (report, end) = io::pipe().unwrap();
        let home = home.to_str().unwrap();
        let end = b.pass(end).to_string();
        let mut names = vec![("{home}", home.to_owned()), ("{report}", end)];
        for name in ["{kept}", "{own}", "{bad}", "{order}", "{request}"] {
            let file = File::open(root.join(name)).unwrap();
            names.push((name, b.pass(file).to_string()));
        }
        let text = |t: &str| {
            let t = t.replace('\n', "\0");
            names.iter().fold(t, |t, (name, is)| t.replace(name, is))
        };
        fs::write(root.join("{order}"), text(order)).unwrap();
        // The service's part comes first, 9 bytes here.
        fs::write(
            root.join("{request}"),
            "o--bind\0\0".to_owned() + &text(request),
        )
        .unwrap();
        let mut command = b.command(["/.sam-room", "{order}", "{request}"].map(text));
        boxes::on_closing(&mut command, libc::SIG_IGN);
        let out = command.output().unwrap();
        drop(command);
        let (code, report) = (out.status.code(), io::read_to_string(report).unwrap());
        let printed = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        format!("{code:?}, report {report:?}\n{printed}").replace(home, "{home}")
    });
    let shown: Vec<_> = shown.collect();
    let want: Vec<_> = rows.values().map(|row| &*row[3]).collect();
    assert_eq!(shown, want);
}
