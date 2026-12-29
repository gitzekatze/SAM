#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The cameras that an app's box shows, on every system, with other devices of
// the computer in their place: which nodes SAM gives the app, and that no
// sandbox of its own and no app without the permission has one. cameras.toml
// holds the script and what it shows. It runs Bubblewrap and makes namespaces,
// so it runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;

#[test]
fn an_app_gets_the_cameras_alone() {
    let (_, host) = common::host("cameras");
    let apps = [
        ("camera", "devices.camera = true"),
        ("screen", "desktop.screen_sharing = true"),
        ("off", ""),
    ];
    for (app, may) in apps {
        common::shell(&host, app, &format!("format = 1\n{may}\n"));
    }
    let test: BTreeMap<String, String> = toml::from_str(include_str!("cameras.toml")).unwrap();
    assert_eq!(common::shown(&host, &test["script"]), test["shown"]);
}
