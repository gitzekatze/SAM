#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The sandboxes that SAM's Room service builds for an app's programs, here
// called rooms (rooms.rs): what a room holds, which one is refused by what
// Bubblewrap built, whatever its request says, and what ends it. built.toml
// holds the scripts and what they show. Each refusal stands beside a request
// that differs in one thing and is built, and each effect beside the app's
// own box, or beside a program of the test's in the place of one of SAM's,
// where it does not come; no protection is taken out of SAM's code. This test
// runs Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

#[test]
fn a_room_shows_what_the_app_may_have_and_ends_with_whoever_asked_for_it() {
    common::beside(include_str!("built.toml"));
}
