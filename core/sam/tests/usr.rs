#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// All of /usr in an app's box, on every system, with programs and folders of
// the test's own laid over the computer's: what the app then sees, that it
// changes nothing there and starts nothing outside, and which /usr SAM never
// shows. usr.toml holds the script and what it shows. It runs Bubblewrap and
// makes namespaces, so it runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;

#[test]
fn an_app_sees_all_of_usr_only_with_the_permission_and_changes_nothing_there() {
    let (_, host) = common::host("usr");
    let usr = "files.all_of_usr = true";
    let cards = format!("{usr}\ndesktop.gpu = true");
    let changes = |at| {
        format!("files.extra_folders = [{{ path = \"/opt/{at}\", access = \"read-write\" }}]")
    };
    let both = format!("{cards}\n{}", changes("cuda"));
    let lays = format!("desktop.gpu = true\n{}", changes("mine"));
    for (app, may) in [
        ("usr", usr),
        ("cards", &cards),
        ("both", &both),
        ("lays", &lays),
        ("off", ""),
    ] {
        let may = format!("format = 1\nfiles.opened_files = \"read-only\"\n{may}\n");
        common::shell(&host, app, &may);
    }
    let test: BTreeMap<String, String> = toml::from_str(include_str!("usr.toml")).unwrap();
    let shown = common::shown(&host, &test["script"]);
    let home = host.home().to_str().unwrap();
    assert_eq!(shown.replace(home, "{home}"), test["shown"]);
}
