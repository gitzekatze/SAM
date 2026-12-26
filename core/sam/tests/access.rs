#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// An app with windows starts where it cannot have the bus of the desktop's
// screen readers: where the desktop names an address that is no socket in
// that bus's own place, it goes without, and where SAM's D-Bus filter fails
// with that bus, SAM says so and starts it with the session bus alone, or
// with none. access.toml holds the script and what it shows, with programs
// of its own in place of busctl and the filter. It runs Bubblewrap, so it
// runs in CI only, never on a desktop. That screen readers read an app, and
// what the app cannot do there, the cases show, on real buses.

mod common;

use std::collections::BTreeMap;

#[test]
#[ignore = "for one run alone, so that it reaches the cases"]
fn an_app_starts_without_the_screen_readers_bus_where_it_cannot_have_it() {
    let (_, host) = common::host("access");
    for (app, dbus) in [("windows", false), ("both", true)] {
        let permissions = format!("format = 1\ndesktop = {{ x11 = true, dbus = {dbus} }}");
        common::shell(&host, app, &permissions);
    }
    let test: BTreeMap<String, String> = toml::from_str(include_str!("access.toml")).unwrap();
    assert_eq!(common::shown(&host, &test["script"]), test["shown"]);
}
