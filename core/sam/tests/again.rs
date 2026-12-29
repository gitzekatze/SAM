#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// An AppImage that SAM knows by its path, added again: what SAM says and asks
// first, what stays of the app, and what a SAM stopped on the way leaves,
// each state between two of its steps made by hand; the same for an app that
// was removed, with its files kept. The test runs Bubblewrap and mksquashfs, so
// it runs in CI only, never on a desktop.

mod common;

#[test]
fn a_changed_appimage_keeps_its_settings_and_never_starts_half_taken() {
    common::rows("again", include_str!("again.toml"));
}
