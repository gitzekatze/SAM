#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The Room service (rooms.rs), in the second box beside an app's, and `bwrap`
// in the app's box, by which a program asks it for a sandbox, a room. The
// service answers each request, whatever an app sends it, how many ask at
// once and whoever signals it: it builds the room, or says why there is none;
// and where it is not there or ends, a request ends too, and the program
// asked for never runs. A service of the test's own shows what a request
// holds and that its answer is the exit code. service.toml holds the scripts
// and what they show, each fault beside a request that differs in it alone.
// What a room holds is built.rs's subject. This test runs Bubblewrap, so it
// runs in CI only, never on a desktop; and alone in its process, whose open
// files it counts, as they are the launcher's.

mod common;

#[test]
fn the_room_service_answers_each_request_and_outlives_what_an_app_sends() {
    common::beside(include_str!("service.toml"));
}
