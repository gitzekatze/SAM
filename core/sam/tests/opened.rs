#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// An app leaves something of its own where SAM looks or mounts later: links to
// files of the person's in places it may change, which the person then opens
// with it (place rule 7), and a file or a link in its private home where SAM
// shows the person's fonts or theme files, or what the person lets it use, or
// where SAM names the folders that the app is granted, or a link on the way to a
// library folder of the graphics cards. In one row the box's own folder of the
// unpacked app is in the way, of its AppImage. opened.toml, left.toml, dirs.toml and
// cuda.toml hold the app's permissions, those of an `other` one, the script and
// what it shows, and way.toml rows. They run Bubblewrap, so they run in CI only,
// never on a desktop.

mod common;

use std::collections::BTreeMap;

#[test]
fn a_link_that_an_app_left_hands_it_no_file() {
    shows("opened", include_str!("opened.toml"));
}

#[test]
fn what_an_app_left_in_the_place_of_the_fonts_stops_no_start() {
    shows("left", include_str!("left.toml"));
}

#[test]
fn an_app_learns_where_the_folders_are_that_it_is_granted() {
    shows("dirs", include_str!("dirs.toml"));
}

#[test]
fn a_link_that_an_app_left_leads_no_app_to_another_library_folder() {
    shows("cuda", include_str!("cuda.toml"));
}

#[test]
fn sam_names_what_an_app_left_in_the_way_of_what_it_is_to_show() {
    common::rows("way", include_str!("way.toml"));
}

fn shows(name: &str, test: &str) {
    let (_, host) = common::host(name);
    let home = host.home().to_str().unwrap();
    let test: BTreeMap<String, String> = toml::from_str(test).unwrap();
    common::shell(&host, "app", &test["permissions"].replace("{home}", home));
    if let Some(may) = test.get("other") {
        common::shell(&host, "other", may);
    }
    let shown = common::shown(&host, &test["script"]);
    assert_eq!(shown.replace(home, "{home}"), test["shown"]);
}
