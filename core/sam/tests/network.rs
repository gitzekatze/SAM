#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The files by which an app with the network finds names there, on every
// system, with an /etc of the script's own in the place of the computer's:
// that a running app follows each change of them, also where one is a link,
// that it cannot change them itself nor have SAM read another file, and what
// SAM says where it cannot follow. network.toml holds the script and what it
// shows. It runs Bubblewrap and makes namespaces, so it runs in CI only, never
// on a desktop.

mod common;

use std::collections::BTreeMap;

#[test]
fn a_running_app_follows_the_name_servers_to_another_network() {
    let (_, host) = common::host("network");
    common::shell(&host, "net", "format = 1\nnetwork.access = \"full\"\n");
    common::shell(&host, "off", "format = 1\n");
    let test: BTreeMap<String, String> = toml::from_str(include_str!("network.toml")).unwrap();
    let shown = common::shown(&host, &test["script"]);
    let shown = shown.replace(host.home().to_str().unwrap(), "{home}");
    assert_eq!(shown, test["shown"]);
}
