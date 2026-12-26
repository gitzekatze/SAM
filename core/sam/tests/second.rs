#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The second box beside an app's (run::start's `service`): it shows the
// app's view with folders in memory of its own, and may build boxes. Where
// Bubblewrap builds it otherwise, ends or hangs, or its program cannot start,
// nothing of it runs, and the app runs and ends as without it, its own box
// asked for in the same words. Nothing is left of either box. second.toml
// holds the scripts and what they show, so each fault stands beside the start
// without it. This test runs Bubblewrap, so it runs in CI only, never on a
// desktop.

mod common;

use sam::boxes::Bubblewrap;
use sam::run::{start, Start};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::process::Command;

#[test]
fn a_second_box_shows_the_apps_view_and_never_holds_the_app_up() {
    let tables: BTreeMap<String, BTreeMap<String, String>> =
        toml::from_str(include_str!("second.toml")).unwrap();
    let real = Bubblewrap::find().unwrap();
    let shows = |(name, service): (&String, &String)| {
        let (root, host) = common::host(name);
        common::shell(&host, "app", "format = 1\n");
        let shell = |script: &str| {
            let out = Command::new("/bin/sh")
                .args(["-c", &tables["script"][script]])
                .arg(real.path())
                .current_dir(&root)
                .output();
            String::from_utf8(out.unwrap().stdout).unwrap()
        };
        shell("before");
        let bwrap = Bubblewrap::at(&root.join("bwrap")).unwrap();
        let app = Start {
            id: "app",
            opened: &[],
            args: &["view", "app"].map(OsString::from),
            to_errors: false,
            portal: |_, _| Ok(()),
            lost: &|_| (),
        };
        let (log, mut told) = (Default::default(), String::new());
        let mut tell = |line: &str| told += line;
        let service: Vec<_> = service.split_whitespace().map(OsString::from).collect();
        let inside = common::INSIDE.as_ref();
        let ended = start(&host, &bwrap, inside, &app, &log, &mut tell, &service);
        let (code, after) = (ended.unwrap().code, shell("after"));
        (name.clone(), format!("{told}\nended with {code}\n{after}"))
    };
    let shown: BTreeMap<_, _> = tables["service"].iter().map(shows).collect();
    assert_eq!(shown, tables["shown"]);
}
