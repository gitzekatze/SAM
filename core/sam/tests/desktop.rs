// A test: a panic is a failed test.
#![allow(clippy::unwrap_used)]

// SAM's tests stop where a person may be at work (core/tests/desktop.sh): the
// library's, of which this file is one, and the window's. That they run where
// there is no screen, every other test shows.

mod common;

const WINDOW: &str = "../tests/window/flow.sh";

#[test]
fn no_test_starts_where_there_is_a_screen() {
    for tests in [std::env::current_exe().unwrap(), WINDOW.into()] {
        let ended = std::process::Command::new(tests)
            .env_remove("SAM_TESTS_MAY_END_THIS_SESSION")
            .env("DISPLAY", ":0")
            .arg("--list")
            .status();
        assert_eq!(ended.unwrap().code(), Some(3));
    }
}
