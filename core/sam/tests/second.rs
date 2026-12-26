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

#[test]
fn a_second_box_shows_the_apps_view_and_never_holds_the_app_up() {
    common::beside(include_str!("second.toml"));
}
