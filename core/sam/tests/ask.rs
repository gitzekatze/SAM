#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// SAM's question through a program (`sam-jail --ask`): what the program gets
// to show, that the full word "yes" alone is a yes, and that it holds for what
// was shown; the page of a new app, on which the person may change its settings
// before the yes; a new version under another file name; two adds of one file;
// closing and removing an app in one step; keeping what it saved, and who may get
// that; and the words by which a program tells one refusal from another. The
// test runs Bubblewrap and mksquashfs, so it runs in CI only, never on a
// desktop.

mod common;

#[test]
fn a_program_asks_for_sam_and_only_the_full_word_is_a_yes() {
    common::rows("ask", include_str!("ask.toml"));
}
