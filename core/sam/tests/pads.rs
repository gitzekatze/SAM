#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The game controllers that an app's box shows, on every system, with other
// devices of the computer in their place: which SAM gives the app and why not
// the others, and that the app can change nothing there and no sandbox of its
// own shows them. pads.toml holds the script and what it shows. It runs
// Bubblewrap, so it runs in CI only, never on a desktop. Real devices, and
// what the kernel does once one goes, are in uinput.py.

mod common;

use std::collections::BTreeMap;

#[test]
fn an_app_gets_the_game_controllers_alone() {
    let (_, host) = common::host("pads");
    common::shell(&host, "pads", "format = 1\ndevices.game_controllers = true");
    common::shell(&host, "off", "format = 1");
    let test: BTreeMap<String, String> = toml::from_str(include_str!("pads.toml")).unwrap();
    assert_eq!(common::shown(&host, &test["script"]), test["shown"]);
}
