#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// An app leaves links to files of the person's in places it may change, and
// the person then opens these names with it (place rule 7). opened.toml holds
// the app's permissions, the script and what it shows. It runs Bubblewrap, so
// it runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;

#[test]
fn a_link_that_an_app_left_hands_it_no_file() {
    let (_, host) = common::host("opened");
    let home = host.home().to_str().unwrap();
    let test: BTreeMap<String, String> = toml::from_str(include_str!("opened.toml")).unwrap();
    common::shell(&host, "app", &test["permissions"].replace("{home}", home));
    let shown = common::shown(&host, &test["script"]);
    assert_eq!(shown.replace(home, "{home}"), test["shown"]);
}
