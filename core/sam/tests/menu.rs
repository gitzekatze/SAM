#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The menu entry of an app: what goes in, what its command line starts, and
// what becomes of it with the app, with the person's own changes, and where
// SAM cannot write it. The test runs Bubblewrap and mksquashfs, so it runs in
// CI only, never on a desktop.

mod common;

#[test]
fn sams_menu_entry_starts_the_app_only_through_sam() {
    common::rows("menu", include_str!("menu.toml"));
}
