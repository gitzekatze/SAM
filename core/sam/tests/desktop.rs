#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// SAM's tests stop where a person may be at work (core/tests/desktop.sh): the
// library's, of which this file is one, and the window's. That they run where
// there is no screen, every other test shows.

mod common;

#[test]
fn no_test_starts_where_there_is_a_screen() {
    let window = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/window/flow.sh");
    for tests in [std::env::current_exe().unwrap(), window.into()] {
        let mut tests = std::process::Command::new(tests);
        tests.env_remove("SAM_TESTS_MAY_END_THIS_SESSION");
        tests.env("DISPLAY", ":0").arg("--list");
        assert_eq!(tests.status().unwrap().code(), Some(3));
    }
}
