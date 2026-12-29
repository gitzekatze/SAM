#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// What SAM's D-Bus filter lets through for the camera and for the screen: that
// neither portal is there where WirePlumber hands out more than it should, and
// that an app which may share the screen but not use the camera gets the portal
// for it only where the desktop knows the app by a name (dbus.rs). sharing.toml
// holds the scripts and what they show, with programs of its own in place of
// systemd-run, WirePlumber and the filter, and then with the computer's own. It
// runs Bubblewrap, so it runs in CI only, never on a desktop. What the portal
// and PipeWire then do, no test here shows: that needs a desktop, a camera and
// a person who picks a screen.

mod common;

use sam::boxes::runtime_folder;
use std::collections::BTreeMap;

#[test]
fn an_app_shares_the_screen_without_the_camera_only_where_it_has_a_name() {
    let (_, host) = common::host("sharing");
    let apps = [
        ("neither", "desktop.dbus = true"),
        ("camera", "desktop.dbus = true\ndevices.camera = true"),
        (
            "both",
            "desktop.dbus = true\ndesktop.screen_sharing = true\ndevices.camera = true",
        ),
        (
            "screen-1",
            "desktop.dbus = true\ndesktop.screen_sharing = true",
        ),
        ("no-bus", "desktop.screen_sharing = true"),
    ];
    for (app, may) in apps {
        common::shell(&host, app, &format!("format = 1\n{may}\n"));
    }
    let test: BTreeMap<String, String> = toml::from_str(include_str!("sharing.toml")).unwrap();
    assert_eq!(common::shown(&host, &test["script"]), test["shown"]);
    // With the computer's own programs. cases.sh says whether the person has a
    // service manager there, by the memory group of the self-unpack test.
    let path = std::env::var("SAM_TEST_DWARFS").unwrap_or_default();
    let real = match path.split_once(", ") {
        Some((_, "group")) => "named",
        Some((_, "no group")) => "unnamed",
        _ => panic!("SAM_TEST_DWARFS names no path of the test: {path:?}"),
    };
    let script = test["real"].replace("{run}", &runtime_folder());
    assert_eq!(common::shown(&host, &script), test[real]);
}
