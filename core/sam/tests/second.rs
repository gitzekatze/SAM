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

// This file's rows and those of all others with tables are compared by one
// function of common/mod.rs. A row that differs only at the end of a text of
// 100,000 characters fails, and the message is short, names that row alone and
// holds the difference.
#[test]
fn a_row_that_differs_is_named_with_what_differs() {
    let long = "a line\n".repeat(15_000);
    let row = |name: &str, end: &str| {
        [name, &long, &(long.clone() + end), "exit status: 0"].map(String::from)
    };
    common::compare(&[row("right", "")]);
    let rows = [row("right", ""), row("wrong", "one more")];
    let said = std::panic::catch_unwind(|| common::compare(&rows)).unwrap_err();
    let said = said.downcast::<String>().unwrap();
    let holds = [
        "1 of 2",
        "wrong, line 15001",
        "\"one more\"",
        "exit status: 0",
    ];
    assert!(holds.iter().all(|h| said.contains(h)), "{said}");
    assert!(!said.contains("right") && said.len() < 5_000, "{said}");
}

// A raw byte in what a script shows is not taken for the sign that SAM shows
// for one, which some rows want.
#[test]
fn a_raw_byte_is_not_taken_for_the_sign_shown_for_it() {
    let shows = |bytes: &[u8]| {
        let (status, stdout) = (Default::default(), bytes.to_vec());
        let out = std::process::Output {
            status,
            stdout,
            stderr: Vec::new(),
        };
        common::told(&out).0
    };
    assert_eq!(shows(b"n\xff."), "n<raw byte ff>.");
    assert_eq!(shows("n\u{fffd}.".as_bytes()), "n\u{fffd}.");
}
