#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The real picture loader, glycin, in an app of SAM's: GTK's gdk-pixbuf opens
// each picture through it, and it starts a program of its own for that, in a
// sandbox it asks `bwrap` for, so in a room (rooms.rs). Where it finds that no
// sandbox can be built, it may go on without one, and says "Glycin running
// without sandbox". loader.toml holds the scripts and what they show: with the
// Room service both pictures open, each in a room for its loader; beside it
// the same start whose service cannot start, where none does. A system without
// glycin, or whose gdk-pixbuf does not use it, fails here, but for the one
// named below. This test runs Bubblewrap, so it runs in CI only, never on a
// desktop.

mod common;

use std::fs;
use std::io::{self, Write};
use std::process::Command;

#[test]
fn the_real_picture_loader_opens_each_picture_in_a_room() {
    // Debian 13 has glycin 1.2.1, which its gdk-pixbuf, 2.42, does not use
    // yet: that reads pictures in the app's own process. So nothing here would
    // ask for a room. Once its glycin is a newer one, this fails.
    let system = fs::read_to_string("/etc/os-release").unwrap();
    if system.contains("VERSION_CODENAME=trixie") {
        let mut has = Command::new("dpkg-query");
        has.args(["-W", "glycin-loaders", "libgdk-pixbuf-2.0-0"]);
        let has = String::from_utf8(has.output().unwrap().stdout).unwrap();
        writeln!(io::stderr(), "left out on Debian 13, which has:\n{has}").unwrap();
        assert!(has.contains("glycin-loaders\t1.2.1"), "{has}");
        return;
    }
    common::beside(include_str!("loader.toml"));
}
